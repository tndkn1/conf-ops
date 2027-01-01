//! confops コマンド

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use confops::config::Config;
use confops::notify::{self, Report};
use confops::pipeline::{self, Opts};
use confops::rules::{self, Finding, sev_rank};
use confops::store::Store;
use confops::util::{load_env_file, local, loose_secret_mode, now_ts, setup_logging};
use confops::{host, notify::exit, software};

#[derive(Parser)]
#[command(
    name = "confops",
    version,
    about = "設定ファイルを版ごとの規則集で評価し、脆弱な設定と、更新で既定・推奨・書き方が変わる設定を通知する"
)]
struct Cli {
    /// 設定ファイル (既定: $CONFOPS_CONFIG、/etc/confops/config.yaml。どちらもなければ既定値)
    #[arg(short, long, global = true)]
    config: Option<String>,
    /// data_dir を上書きする
    #[arg(long, global = true)]
    data_dir: Option<String>,
    /// 詳細ログ
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 評価して状態 DB を更新し、通知する (毎日の実行)
    Run {
        /// 通知は送らず内容 (Slack の JSON) を表示する。通知済みにもしない
        #[arg(long)]
        dry_run: bool,
        /// 通知しない
        #[arg(long)]
        no_notify: bool,
        /// 調べるソフトウェアを絞る (例: openssh,nginx)
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
    },
    /// 今のホストを評価して表示する (状態 DB は使わない)
    Check {
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// 重大度の下限
        #[arg(long, default_value = "INFO")]
        min_severity: String,
        #[arg(long)]
        json: bool,
    },
    /// 版を上げたつもりで評価する。例: confops preview openssh 10.0
    Preview {
        software: String,
        version: String,
        #[arg(long)]
        json: bool,
    },
    /// 入っている版・次の版の候補・前回の版
    Versions,
    /// 状態 DB の未解消の検出
    Findings {
        /// 解消したもの・通知条件の外のものも
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// 直近の実行と、未解消の件数
    Status,
    /// 規則の一覧、または規則のファイルの検証 (`confops rules check FILE...`)
    Rules {
        #[arg(long)]
        software: Option<String>,
        /// check FILE...
        args: Vec<String>,
    },
    /// リリースノートを読み、規則の候補を作る (Claude API。notify.releases)
    Releases {
        /// 候補を表示するだけで、書かず、読んだことにもしない
        #[arg(long)]
        dry_run: bool,
    },
    /// Slack に届くか
    TestNotify {
        #[arg(long)]
        dry_run: bool,
    },
}

fn load_cfg(c: &Cli) -> Result<Config> {
    let path = c.config.clone().or_else(|| std::env::var("CONFOPS_CONFIG").ok()).or_else(|| {
        std::path::Path::new("/etc/confops/config.yaml").exists().then(|| "/etc/confops/config.yaml".to_string())
    });
    let mut cfg = match &path {
        Some(p) => Config::load(p)?,
        None => Config::default(),
    };
    if let Some(d) = &c.data_dir {
        cfg.data_dir = d.clone();
    }
    if let Ok(r) = std::env::var("CONFOPS_HOST_ROOT") {
        cfg.host_root = r;
    }
    host::set_root(&cfg.host_root);
    if !cfg.secrets_file.is_empty() {
        if let Some(m) = loose_secret_mode(&cfg.secrets_file) {
            log::warn!("{} を持ち主以外も読める ({m:o})。chmod 600 にする", cfg.secrets_file);
        }
        load_env_file(&cfg.secrets_file);
    }
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    setup_logging(cli.verbose);
    let code = match real_main(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("confops: {e:#}");
            exit::FAILED
        }
    };
    std::process::exit(code);
}

fn real_main(cli: &Cli) -> Result<i32> {
    let cfg = load_cfg(cli)?;
    match &cli.cmd {
        Cmd::Run { dry_run, no_notify, only } => {
            check_only(only)?;
            pipeline::run(&cfg, &Opts { dry_run: *dry_run, no_notify: *no_notify, only: only.clone() })
        }
        Cmd::Check { only, min_severity, json } => {
            check_only(only)?;
            let rules = rules::load(&cfg.rules.extra_dirs, &cfg.rules.disable)?;
            let mut warnings = vec![];
            let pkgs = host::packages().ok();
            let ts = pipeline::discover(&cfg, &pkgs, only, &mut warnings);
            let mut all: Vec<Finding> = ts.iter().flat_map(|t| pipeline::evaluate(&rules, t)).collect();
            all.retain(|f| sev_rank(&f.severity) <= sev_rank(min_severity));
            print_findings(&ts, &all, &warnings, *json)
        }
        Cmd::Preview { software: sw, version, json } => {
            check_only(std::slice::from_ref(sw))?;
            if !confops::version::valid(version) {
                bail!("版が不正: {version}");
            }
            let (ts, all, warnings) = pipeline::preview(&cfg, sw, version)?;
            if ts.is_empty() {
                bail!("{sw} の設定ファイルが見つからない (software.{sw}.files で指定する)");
            }
            let all: Vec<Finding> = all.into_iter().filter(|f| f.upcoming()).collect();
            if !json && all.is_empty() {
                println!("{version} に上げても、規則集で分かる設定の変化はない");
            }
            print_findings(&ts, &all, &warnings, *json)
        }
        Cmd::Versions => {
            let st = Store::open(&std::path::PathBuf::from(&cfg.data_dir).join("state.db"))?;
            println!("{:<56} {:<12} {:<12} {:<12} UPDATED", "INSTANCE", "VERSION", "CANDIDATE", "PREVIOUS");
            for v in st.versions()? {
                println!(
                    "{:<56} {:<12} {:<12} {:<12} {}",
                    v.instance,
                    dash(&v.version),
                    dash(&v.candidate),
                    dash(&v.previous),
                    v.changed_at.map(|t| local(t, "%Y-%m-%d %H:%M")).unwrap_or_else(|| "-".into())
                );
            }
            Ok(0)
        }
        Cmd::Findings { all, json } => {
            let st = Store::open(&std::path::PathBuf::from(&cfg.data_dir).join("state.db"))?;
            let rows = if *all { st.all_rows()? } else { st.open_rows()?.into_iter().filter(|r| r.eligible).collect() };
            if *json {
                let v: Vec<_> = rows
                    .iter()
                    .map(|r| {
                        serde_json::json!({"finding": r.f, "state": r.state, "class": r.class, "eligible": r.eligible,
                        "first_seen": r.first_seen, "last_seen": r.last_seen, "last_notified": r.last_notified})
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                for r in &rows {
                    print_one(&r.f);
                    if *all {
                        println!(
                            "       state={} class={} eligible={} first_seen={}",
                            r.state, r.class, r.eligible, r.first_seen
                        );
                    }
                }
                println!("{} 件", rows.len());
            }
            Ok(0)
        }
        Cmd::Status => {
            let st = Store::open(&std::path::PathBuf::from(&cfg.data_dir).join("state.db"))?;
            let open = st.open_rows()?;
            let mut by = std::collections::BTreeMap::new();
            for r in open.iter().filter(|r| r.eligible) {
                *by.entry(sev_rank(&r.f.severity)).or_insert(0) += 1;
            }
            let counts: Vec<String> = by.iter().map(|(k, n)| format!("{} {n}", rules::SEVERITIES[*k])).collect();
            println!("未解消 (通知条件内): {}", if counts.is_empty() { "なし".into() } else { counts.join(" / ") });
            println!("うち次の更新で変わること: {}", open.iter().filter(|r| r.eligible && r.f.upcoming()).count());
            println!("\n直近の実行:");
            for (s, f, r, sum) in st.last_runs(5)? {
                println!("  {s} 〜 {f}  {r:<14} {sum}");
            }
            Ok(0)
        }
        Cmd::Rules { software: sw, args } => {
            if args.first().map(String::as_str) == Some("check") {
                if args.len() < 2 {
                    bail!("confops rules check FILE...");
                }
                let mut bad = 0;
                for f in &args[1..] {
                    let text = std::fs::read_to_string(f).with_context(|| format!("{f} を読めない"))?;
                    match rules::parse_rules(&text, f) {
                        Ok(v) => println!("{f}: {} 件、形は正しい", v.len()),
                        Err(e) => {
                            println!("{f}: {e:#}");
                            bad += 1;
                        }
                    }
                }
                return Ok(if bad > 0 { exit::FAILED } else { exit::OK });
            }
            if !args.is_empty() {
                bail!("使い方: confops rules [--software X] / confops rules check FILE...");
            }
            for c in rules::load(&cfg.rules.extra_dirs, &cfg.rules.disable)? {
                if sw.as_deref().is_some_and(|s| s != c.rule.software) {
                    continue;
                }
                let mut kinds = vec![];
                if c.rule.defaults.len() > 1 {
                    kinds.push("既定の変化");
                }
                if !c.rule.insecure.is_empty() {
                    kinds.push("危ない値");
                }
                if c.rule.deprecated.is_some() {
                    kinds.push("非推奨・削除");
                }
                println!(
                    "{:<34} {:<11} {:<40} {}  ({})",
                    c.rule.id,
                    c.rule.software,
                    c.key_label(),
                    kinds.join("・"),
                    c.source
                );
            }
            Ok(0)
        }
        Cmd::Releases { dry_run } => {
            let st = Store::open(&std::path::PathBuf::from(&cfg.data_dir).join("state.db"))?;
            let now = now_ts() as i64;
            let notes = confops::releases::unread(&cfg, &st, now);
            println!("未読のリリースノート {} 件", notes.len());
            if notes.is_empty() {
                return Ok(0);
            }
            let client = confops::releases::client()?;
            let got = confops::releases::propose_with(&client, &notes)?;
            let cands: Vec<_> = got.iter().map(|(i, r)| (r.clone(), &notes[*i], false)).collect();
            let y = confops::releases::render_yaml(&cands)?;
            if *dry_run {
                print!("{y}");
                return Ok(0);
            }
            let file =
                std::path::PathBuf::from(cfg.candidates_dir()).join(format!("{}.yaml", local(now, "%Y-%m-%d-%H%M%S")));
            if !cands.is_empty() {
                confops::util::atomic_write(&file, y.as_bytes(), 0o640)?;
                println!("候補 {} 件を {} に書いた", cands.len(), file.display());
            }
            for n in &notes {
                st.mark_release(&n.item.link, &n.software, &n.item.title, now)?;
            }
            Ok(0)
        }
        Cmd::TestNotify { dry_run } => {
            let rp = Report {
                host: pipeline::host_label(&cfg),
                date: local(now_ts() as i64, "%Y-%m-%d"),
                warnings: vec!["confops のテスト通知 (この通知に対応は不要)".into()],
                ..Default::default()
            };
            let ns = notify::enabled(&cfg);
            if ns.is_empty() {
                bail!("有効な通知先がない (notify.slack.enabled)");
            }
            for n in ns {
                n.send(&rp, *dry_run)?;
                if !dry_run {
                    println!("{}: 送信した", n.name());
                }
            }
            Ok(0)
        }
    }
}

fn check_only(only: &[String]) -> Result<()> {
    for o in only {
        if software::get(o).is_none() {
            bail!("不明なソフトウェア: {o} (使えるもの: {})", software::ids().join(", "));
        }
    }
    Ok(())
}

fn dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

fn print_one(f: &Finding) {
    let val = if f.explicit && !f.value.is_empty() { format!(" = {}", f.value) } else { String::new() };
    println!("[{}] {:<20} {}  {}{val}", f.severity, f.code, f.rule, f.key);
    println!("       {}", f.location);
    println!("       {}", f.detail);
    if !f.fix.is_empty() {
        println!("       → {}", f.fix);
    }
}

fn print_findings(ts: &[pipeline::Target], all: &[Finding], warnings: &[String], json: bool) -> Result<i32> {
    if json {
        let v = serde_json::json!({
            "targets": ts.iter().map(|t| serde_json::json!({"instance": t.instance, "version": t.version,
                "candidate": t.candidate, "files": t.doc.files, "unreadable": t.doc.unreadable})).collect::<Vec<_>>(),
            "findings": all,
            "warnings": warnings,
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    for t in ts {
        println!(
            "# {} {}{}  ({} ファイル)",
            t.instance,
            t.version.as_deref().unwrap_or("(版が分からない)"),
            t.candidate.as_deref().map(|c| format!(" → {c}")).unwrap_or_default(),
            t.doc.files.len()
        );
    }
    let mut v: Vec<&Finding> = all.iter().collect();
    v.sort_by(|a, b| sev_rank(&a.severity).cmp(&sev_rank(&b.severity)).then_with(|| a.key().cmp(&b.key())));
    for f in v {
        println!();
        print_one(f);
    }
    for w in warnings {
        eprintln!("警告: {w}");
    }
    Ok(0)
}
