//! 日次の流れ: 対象を見つける (設定ファイル・入っている版・次の版の候補・前回の版) → 規則で評価 →
//! 状態 DB と突き合わせて新規 / 継続 / 解消を決める → 結果を書く → Slack に 1 通にまとめて送る

use crate::config::Config;
use crate::host;
use crate::notify::{self, Proposal, Report, VersionLine, exit};
use crate::parse::{self, Doc};
use crate::policy;
use crate::rules::{self, Compiled, Ctx, Finding};
use crate::software::{self, Def};
use crate::store::{Store, VersionRow};
use crate::util::{atomic_write, local_date, now_ts, parse_duration};
use crate::version;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;

/// 調べる対象 (ソフトウェア × 設定ファイル)
#[derive(Debug, Clone)]
pub struct Target {
    pub def: &'static Def,
    /// software:設定ファイル
    pub instance: String,
    /// 設定ファイル (ホスト上のパス)
    pub main: String,
    pub doc: Doc,
    /// (パッケージ名, パッケージの版)
    pub package: Option<(String, String)>,
    /// 上流の版
    pub version: Option<String>,
    pub candidate: Option<String>,
    /// 候補を調べるのに失敗した (候補がないのとは違い、更新の前の知らせがあるかは分からない)
    pub candidate_unknown: bool,
    pub previous: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub dry_run: bool,
    pub no_notify: bool,
    /// 調べるソフトウェアを絞る
    pub only: Vec<String>,
}

/// パッケージ管理 (dpkg / rpm) と入っているパッケージ
pub type Packages = Option<(String, Vec<(String, String)>)>;

/// 対象を見つける。版の履歴 (前回の版) は付けない
pub fn discover(cfg: &Config, pkgs: &Packages, only: &[String], warnings: &mut Vec<String>) -> Vec<Target> {
    let mut out = vec![];
    // 候補を調べられなかった (原因, パッケージ)。原因は同じことが多いので、警告は原因ごとに 1 つにまとめる
    let mut failed: Vec<(String, Vec<String>)> = vec![];
    for def in software::CATALOG {
        let sc = cfg.sw(def.id);
        if sc.enabled == Some(false) || (!only.is_empty() && !only.iter().any(|o| o == def.id)) {
            continue;
        }
        let pats: Vec<String> =
            if sc.files.is_empty() { def.files.iter().map(|s| s.to_string()).collect() } else { sc.files.clone() };
        let mut mains: Vec<String> = vec![];
        for p in &pats {
            for f in parse::expand(p, "/") {
                let hp = host::unhpath(&f);
                if f.is_file() && !mains.contains(&hp) {
                    mains.push(hp);
                }
            }
        }
        let any_pkg = pkgs.as_ref().and_then(|(_, l)| software::installed(def, l, None));
        if mains.is_empty() && def.optional_config && any_pkg.is_some() && sc.files.is_empty() {
            // 設定ファイルを置かずに既定値で動いている。既定値だけで評価する
            mains.push(def.files[0].to_string());
        }
        if mains.is_empty() {
            if any_pkg.is_some() || !sc.files.is_empty() {
                warnings.push(format!(
                    "{}: 設定ファイルが見つからない ({})。software.{}.files で場所を指定する",
                    def.name,
                    pats.join(", "),
                    def.id
                ));
            }
            continue;
        }
        for main in mains {
            let hint = software::path_hint(&main);
            let package = pkgs.as_ref().and_then(|(_, l)| software::installed(def, l, hint.as_deref()));
            let version = if !sc.version.is_empty() {
                Some(sc.version.clone())
            } else {
                package.as_ref().map(|(_, v)| version::upstream(v)).filter(|v| version::valid(v))
            };
            if version.is_none() {
                warnings.push(format!(
                    "{} ({main}): 版が分からない (パッケージが見つからない)。版によらない判定だけを行う。software.{}.version で指定できる",
                    def.name, def.id
                ));
            }
            let mut candidate_unknown = false;
            let candidate = if !sc.candidate.is_empty() {
                Some(sc.candidate.clone())
            } else if cfg.upgrades.check_candidates {
                match (pkgs, &package) {
                    (Some((mgr, _)), Some((name, pv))) => match host::candidate(mgr, name, pv) {
                        Ok(c) => c.map(|c| version::upstream(&c)),
                        Err(e) => {
                            candidate_unknown = true;
                            let why = format!("{e:#}");
                            match failed.iter_mut().find(|f| f.0 == why) {
                                Some(f) if f.1.contains(name) => {}
                                Some(f) => f.1.push(name.clone()),
                                None => failed.push((why, vec![name.clone()])),
                            }
                            None
                        }
                    },
                    _ => None,
                }
            } else {
                None
            };
            // 候補は今の版より新しいときだけ (ディストリの改訂だけの更新は上流の版が同じ)
            let candidate = candidate.filter(|c| version.as_deref().is_none_or(|v| version::lt(v, c)));
            let mut doc = parse::parse(def.kind, &main);
            if def.kind == parse::Kind::Sshd && cfg.checks.sshd_t {
                match host::sshd_t(&main) {
                    Some(Ok(t)) => warnings.extend(parse::sshd::cross_check(&doc, &t)),
                    // 待ち受けていない sshd では /run/sshd がなく -T が止まる (Ubuntu の ssh.socket など)。毎日の警告にしない
                    Some(Err(e)) if e.to_string().contains("privilege separation directory") => {
                        log::debug!("sshd -T を使えない: {e:#}")
                    }
                    Some(Err(e)) => {
                        warnings.push(format!("OpenSSH ({main}): sshd -T が失敗した ({e:#})。読んだ値だけで判定した"))
                    }
                    None => {}
                }
            }
            // ssh.socket が起動する sshd が読むのは既定の場所の設定だけ。読めないファイルがあれば求めるポートが分からない
            if def.kind == parse::Kind::Sshd
                && cfg.checks.ssh_socket
                && main == "/etc/ssh/sshd_config"
                && doc.unreadable.is_empty()
            {
                match host::ssh_socket() {
                    Some(Ok((units, net))) => {
                        let sockets = parse::sshd::active_sockets(&units);
                        parse::sshd::check_socket(&mut doc, &main, &sockets, &parse::sshd::listening(&net));
                    }
                    // 状態が分からないときに、前の検出を解消にしない
                    Some(Err(e)) => doc.unreadable.push(("ssh.socket の状態".into(), format!("{e:#}"))),
                    None => {}
                }
            }
            out.push(Target {
                def,
                instance: format!("{}:{main}", def.id),
                main,
                doc,
                package,
                version,
                candidate,
                candidate_unknown,
                previous: None,
            });
        }
    }
    for (why, names) in failed {
        warnings.push(format!(
            "次の版の候補を調べられない ({}: {why})。更新の前の知らせは、分かるまで前のままにする",
            names.join(", ")
        ));
    }
    out
}

pub fn evaluate(rules: &[Compiled], t: &Target) -> Vec<Finding> {
    let ctx = Ctx {
        doc: &t.doc,
        main: &t.main,
        instance: &t.instance,
        version: t.version.as_deref(),
        candidate: t.candidate.as_deref(),
        previous: t.previous.as_deref(),
    };
    let mut out: Vec<Finding> =
        rules.iter().filter(|r| r.rule.software == t.def.id).flat_map(|r| r.eval(&ctx)).collect();
    // 同じ検出 (同じ規則・種類・場所) は 1 つに
    let mut seen = HashSet::new();
    out.retain(|f| seen.insert(f.key()));
    out
}

fn packages(warnings: &mut Vec<String>) -> Packages {
    match host::packages() {
        Ok(p) => Some(p),
        Err(e) => {
            warnings.push(format!("パッケージの一覧を読めない (版が分からない): {e:#}"));
            None
        }
    }
}

/// 版を変えたつもりで評価する (`confops preview`)。状態 DB は使わない
pub fn preview(cfg: &Config, sw: &str, to: &str) -> Result<(Vec<Target>, Vec<Finding>, Vec<String>)> {
    let rules = rules::load(&cfg.rules.extra_dirs, &cfg.rules.disable)?;
    let mut warnings = vec![];
    let pkgs = packages(&mut warnings);
    // 版は引数で与えられるので、候補は調べない
    let mut cfg = cfg.clone();
    cfg.upgrades.check_candidates = false;
    let mut ts = discover(&cfg, &pkgs, &[sw.to_string()], &mut warnings);
    let mut all = vec![];
    for t in &mut ts {
        t.candidate = Some(to.to_string());
        all.extend(evaluate(&rules, t));
    }
    Ok((ts, all, warnings))
}

fn cleanup(dir: &std::path::Path, keep_days: u32, now: i64) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let limit = local_date(now - keep_days as i64 * 86400);
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let date = n.get(..10).unwrap_or("");
        if date.len() == 10 && date < limit.as_str() {
            let _ = if e.path().is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) };
        }
    }
}

pub fn run(cfg: &Config, opts: &Opts) -> Result<i32> {
    let now = now_ts() as i64;
    let data = PathBuf::from(&cfg.data_dir);
    if !opts.dry_run {
        crate::util::log_to_file(&data.join("logs").join(format!("run-{}.log", local_date(now))));
    }
    host::lower_priority(cfg.resources.nice, &cfg.resources.ionice_class);
    let store = Store::open(&data.join("state.db")).context("状態 DB を開けない")?;
    let run_id = store.start_run(now)?;
    let res = run_inner(cfg, opts, &store, now);
    let (result, code, summary) = match &res {
        Ok((code, s)) => (
            match *code {
                exit::OK => "ok",
                exit::NOTIFY_FAILED => "notify-failed",
                _ => "incomplete",
            },
            *code,
            s.clone(),
        ),
        Err(e) => ("failed", exit::FAILED, format!("{e:#}")),
    };
    store.finish_run(run_id, now_ts() as i64, result, &summary)?;
    if let Err(e) = res {
        // 実行そのものが失敗したことも、送れるなら送る
        let rp = Report {
            host: host_label(cfg),
            date: local_date(now),
            failed: Some(format!("{e:#}")),
            ..Default::default()
        };
        if !opts.no_notify {
            for n in notify::enabled(cfg) {
                let _ = n.send(&rp, opts.dry_run);
            }
        }
        return Err(e);
    }
    cleanup(&data.join("results"), cfg.retention.results_days, now);
    cleanup(&data.join("logs"), cfg.retention.logs_days, now);
    Ok(code)
}

pub fn host_label(cfg: &Config) -> String {
    if cfg.host_label.is_empty() { host::hostname() } else { cfg.host_label.clone() }
}

fn run_inner(cfg: &Config, opts: &Opts, store: &Store, now: i64) -> Result<(i32, String)> {
    let pol = &cfg.notify.policy;
    let rules = rules::load(&cfg.rules.extra_dirs, &cfg.rules.disable)?;
    let accepted = policy::load_accepted(&cfg.notify.suppress_file)?;
    let today = chrono::NaiveDate::parse_from_str(&local_date(now), "%Y-%m-%d").unwrap_or_default();
    let window = parse_duration(&cfg.upgrades.changed_window)?;
    let mut warnings = vec![];
    let pkgs = packages(&mut warnings);
    let mut targets = discover(cfg, &pkgs, &opts.only, &mut warnings);

    let mut items = vec![];
    let mut complete = vec![];
    let mut incomplete = false;
    let mut versions = vec![];
    let multi = |id: &str| targets.iter().filter(|t| t.def.id == id).count() > 1;
    let multis: Vec<bool> = targets.iter().map(|t| multi(t.def.id)).collect();
    for (t, m) in targets.iter_mut().zip(multis) {
        let vr = VersionRow {
            instance: t.instance.clone(),
            software: t.def.id.into(),
            package: t.package.as_ref().map(|p| p.0.clone()).unwrap_or_default(),
            version: t.version.clone().unwrap_or_default(),
            previous: String::new(),
            changed_at: None,
            candidate: t.candidate.clone().unwrap_or_default(),
        };
        t.previous = store.record_version(&vr, now, window)?;
        versions.push(VersionLine {
            name: if m { format!("{} ({})", t.def.name, t.main) } else { t.def.name.into() },
            instance: t.instance.clone(),
            version: vr.version.clone(),
            candidate: vr.candidate.clone(),
            previous: t.previous.clone().unwrap_or_default(),
        });
        for (f, why) in &t.doc.unreadable {
            warnings.push(format!("{}: {f} を読めない ({why})。この対象の検出は解消にしない", t.def.name));
        }
        if t.doc.unreadable.is_empty() {
            complete.push(t.instance.clone());
        } else {
            incomplete = true;
        }
        for f in evaluate(&rules, t) {
            let (class, w) = policy::classify(&f, &accepted, today);
            if let Some(w) = w
                && !warnings.contains(&w)
            {
                warnings.push(w);
            }
            let el = policy::eligible(&f, &class, &pol.min_severity, &pol.upcoming_min_severity);
            items.push((f, class, el));
        }
    }

    let mut present: HashSet<String> = items.iter().map(|(f, _, _)| f.key()).collect();
    // 候補が分からない対象の「次の更新で変わること」は、なくなったとは言えないので解消にしない
    let unknown: HashSet<&str> = targets.iter().filter(|t| t.candidate_unknown).map(|t| t.instance.as_str()).collect();
    if !unknown.is_empty() {
        let open = store.open_rows()?;
        present.extend(
            open.iter().filter(|r| r.f.upcoming() && unknown.contains(r.f.instance.as_str())).map(|r| r.f.key()),
        );
    }
    store.upsert(&items, now)?;
    let resolved_n = store.resolve_missing(&complete, &present, now)?;

    // 今日の結果
    let date = local_date(now);
    let out = serde_json::json!({
        "host": host_label(cfg),
        "generated": crate::util::iso(now),
        "targets": targets.iter().map(|t| serde_json::json!({
            "instance": t.instance, "software": t.def.id, "main": t.main, "files": t.doc.files,
            "unreadable": t.doc.unreadable, "package": t.package, "version": t.version,
            "candidate": t.candidate, "previous": t.previous,
        })).collect::<Vec<_>>(),
        "findings": items.iter().map(|(f, c, e)| serde_json::json!({"finding": f, "class": c, "eligible": e})).collect::<Vec<_>>(),
    });
    if !opts.dry_run {
        atomic_write(
            &PathBuf::from(&cfg.data_dir).join("results").join(&date).join("findings.json"),
            serde_json::to_string_pretty(&out)?.as_bytes(),
            0o640,
        )?;
    }

    // リリースノートからの規則の候補
    let mut proposals = vec![];
    if cfg.notify.releases.enabled {
        proposals = release_proposals(cfg, store, &targets, now, opts.dry_run, &mut warnings);
    }

    let due = store.due(pol.repeat == "until_fixed", parse_duration(&pol.remind_every)?, now)?;
    let resolved: Vec<_> = if pol.report_resolved { store.resolved_pending()? } else { vec![] };
    let rp = Report {
        host: host_label(cfg),
        date,
        items: due.clone(),
        resolved: resolved.iter().map(|r| r.f.clone()).collect(),
        warnings: if pol.notify_warnings { warnings.clone() } else { vec![] },
        versions,
        proposals,
        failed: None,
    };
    for w in &warnings {
        log::warn!("{w}");
    }
    let summary =
        format!("対象 {} / 検出 {} (通知 {}) / 解消 {resolved_n}", targets.len(), items.len(), rp.items.len());
    log::info!("{summary}");

    let mut code = if incomplete { exit::INCOMPLETE } else { exit::OK };
    if opts.no_notify || (rp.is_empty() && pol.quiet_when_empty) {
        if opts.dry_run && !opts.no_notify {
            log::info!("送る内容がない (quiet_when_empty)");
        }
        return Ok((code, summary));
    }
    let mut ok = true;
    for n in notify::enabled(cfg) {
        if let Err(e) = n.send(&rp, opts.dry_run) {
            log::error!("{} に送れない: {e:#}", n.name());
            ok = false;
        }
    }
    if !ok {
        code = exit::NOTIFY_FAILED;
    } else if !opts.dry_run {
        store.mark_notified(&due.iter().map(|(r, _)| r.f.key()).collect::<Vec<_>>(), now)?;
        store.mark_resolved_notified(&resolved.iter().map(|r| r.f.key()).collect::<Vec<_>>(), now)?;
    }
    Ok((code, summary))
}

fn release_proposals(
    cfg: &Config,
    store: &Store,
    targets: &[Target],
    now: i64,
    dry_run: bool,
    warnings: &mut Vec<String>,
) -> Vec<Proposal> {
    let notes = crate::releases::unread(cfg, store, now);
    if notes.is_empty() {
        return vec![];
    }
    let client = match crate::releases::client() {
        Ok(c) => c,
        Err(e) => {
            warnings.push(format!(
                "リリースノート: Claude API を使えない ({e:#})。secrets.env の ANTHROPIC_API_KEY を確かめる"
            ));
            return vec![];
        }
    };
    let got = match crate::releases::propose_with(&client, &notes) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("リリースノートを読めない (次回また読む): {e:#}"));
            return vec![];
        }
    };
    let mut cands = vec![];
    for (i, r) in got {
        let hit = Compiled::new(r.clone(), "candidate")
            .map(|c| {
                targets
                    .iter()
                    .filter(|t| t.def.id == r.software)
                    .any(|t| !evaluate(std::slice::from_ref(&c), t).is_empty())
            })
            .unwrap_or(false);
        cands.push((r, &notes[i], hit));
    }
    let file = PathBuf::from(cfg.candidates_dir()).join(format!("{}.yaml", crate::util::local(now, "%Y-%m-%d-%H%M%S")));
    if !cands.is_empty() && !dry_run {
        match crate::releases::render_yaml(&cands).and_then(|y| atomic_write(&file, y.as_bytes(), 0o640)) {
            Ok(()) => {}
            Err(e) => warnings.push(format!("規則の候補を書けない: {e:#}")),
        }
    }
    if !dry_run {
        for n in &notes {
            let _ = store.mark_release(&n.item.link, &n.software, &n.item.title, now);
        }
    }
    cands
        .iter()
        .map(|(r, n, hit)| Proposal {
            software: r.software.clone(),
            id: r.id.clone(),
            title: r.title.clone(),
            link: n.item.link.clone(),
            affects_host: *hit,
            file: file.display().to_string(),
        })
        .collect()
}
