//! 日次の流れ全体: 設定ファイルの評価 → 状態 DB → Slack (127.0.0.1 の偽の Webhook) → 更新の検知 → 解消。
//! 外へは接続しない (版と候補は設定で与え、パッケージ管理のキャッシュは見ない)

use confops::config::Config;
use confops::pipeline::{self, Opts};
use confops::store::Store;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// 受け取った本文を貯める偽の Slack。status を返す
fn fake_slack(status: u16) -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    let got = Arc::new(Mutex::new(vec![]));
    let g = got.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = vec![];
            let mut tmp = [0u8; 65536];
            let body = loop {
                let n = s.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(i) = text.find("\r\n\r\n") {
                    let len: usize = text[..i]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if buf.len() >= i + 4 + len {
                        break Some(String::from_utf8_lossy(&buf[i + 4..i + 4 + len]).to_string());
                    }
                }
            };
            if let Some(b) = body {
                g.lock().unwrap().push(serde_json::from_str(&b).unwrap());
            }
            let msg = if status == 200 { "ok" } else { "error" };
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}", msg.len());
        }
    });
    (url, got)
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn fixture(d: &Path) {
    write(
        &d.join("ssh/sshd_config"),
        "Include sshd_config.d/*.conf\nHostKey /etc/ssh/ssh_host_dsa_key\nPermitRootLogin yes\n",
    );
    write(&d.join("ssh/sshd_config.d/10-a.conf"), "PasswordAuthentication no\n");
    write(&d.join("mysql/my.cnf"), "[mysqld]\ndefault-authentication-plugin=mysql_native_password\n");
}

/// 試験からホストの sshd を動かさない (root で sshd がある機械では sshd -T の警告で通知の中身が変わる)
fn cfg(d: &Path, env: &str, ssh: (&str, &str), extra: &str) -> Config {
    let y = format!(
        r#"
host_label: test-01
data_dir: {data}
secrets_file: ""
resources: {{nice: 0, ionice_class: none}}
rules: {{extra_dirs: [{rules}]}}
upgrades: {{check_candidates: false}}
checks: {{sshd_t: false}}
notify:
  suppress_file: {acc}
  policy: {{min_severity: MEDIUM, upcoming_min_severity: LOW, repeat: until_fixed, remind_every: 7d}}
  slack: {{webhook_env: {env}, mention_on: [critical, upcoming]}}
software:
  openssh: {{files: [{d}/ssh/sshd_config], version: "{v}", candidate: "{c}"}}
  mysql: {{files: [{d}/mysql/my.cnf], version: "8.0.40", candidate: "8.4.3"}}
{extra}
"#,
        data = d.join("data").display(),
        rules = d.join("rules.d").display(),
        acc = d.join("accepted.tsv").display(),
        d = d.display(),
        v = ssh.0,
        c = ssh.1,
    );
    let c: Config = serde_yaml::from_str(&y).unwrap();
    c.validate().unwrap();
    c
}

fn only() -> Opts {
    Opts { only: vec!["openssh".into(), "mysql".into()], ..Default::default() }
}

fn texts(v: &Value) -> String {
    v["blocks"].as_array().unwrap().iter().filter_map(|b| b["text"]["text"].as_str()).collect::<Vec<_>>().join("\n")
}

#[test]
fn daily_flow_upgrade_and_resolution() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    fixture(d);
    let (url, got) = fake_slack(200);
    unsafe { std::env::set_var("CONFOPS_T1_HOOK", &url) };

    // 1 日目: 9.6 で、候補 10.0
    let c = cfg(d, "CONFOPS_T1_HOOK", ("9.6p1", "10.0p1"), "");
    assert_eq!(pipeline::run(&c, &only()).unwrap(), 0);
    let p1 = got.lock().unwrap()[0].clone();
    let s = texts(&p1);
    let now_i = s.find("*今の設定*").unwrap();
    let next_i = s.find("*次の更新の前に確認*").unwrap();
    assert!(now_i < next_i, "今の設定 → 次の更新 の順");
    assert!(s.contains("<!here>"), "upcoming で mention");
    assert!(s.contains("root での SSH ログイン") && s.contains("sshd_config:3`"), "{s}");
    assert!(s.contains("次の更新 (9.6p1 → 10.0p1) で削除される"), "{s}");
    assert!(s.contains("次の更新 (8.0.40 → 8.4.3) で: 未設定"), "MySQL 8.4 で mysql_native_password が既定で無効に");
    assert!(s.contains(":package: OpenSSH 9.6p1 → 候補 10.0p1"));
    assert!(!s.contains("PasswordAuthentication"), "Include で no にしている");

    // 2 日目: 何も変わらなければ送らない (until_fixed でも remind_every 内)
    assert_eq!(pipeline::run(&c, &only()).unwrap(), 0);
    assert_eq!(got.lock().unwrap().len(), 1, "quiet_when_empty");

    // 更新した: 10.0 になった。DSA は削除になり、PerSourcePenalties の既定が変わった
    let c = cfg(d, "CONFOPS_T1_HOOK", ("10.0p1", ""), "");
    assert_eq!(pipeline::run(&c, &only()).unwrap(), 0);
    let p2 = got.lock().unwrap()[1].clone();
    let s = texts(&p2);
    assert!(s.contains("10.0 で削除された (この版 10.0p1 では使えない)"), "{s}");
    assert!(s.contains("*更新で変わったこと*") && s.contains("前回の更新 (9.6p1 → 10.0p1) で"), "{s}");
    assert!(s.contains("*解消*"), "通知済みの upcoming-* が解消");
    assert!(s.contains("(前回 9.6p1 から更新)"));

    // 設定を直した: DSA の行と PermitRootLogin を消す → 解消
    write(&d.join("ssh/sshd_config"), "Include sshd_config.d/*.conf\nPerSourcePenalties yes\n");
    assert_eq!(pipeline::run(&c, &only()).unwrap(), 0);
    let p3 = got.lock().unwrap()[2].clone();
    let s = texts(&p3);
    assert!(s.contains(":white_check_mark: DSA のホスト鍵"), "{s}");
    assert!(s.contains(":white_check_mark: root での SSH ログイン"), "{s}");

    let st = Store::open(&d.join("data/state.db")).unwrap();
    let open: Vec<_> = st.open_rows().unwrap().into_iter().filter(|r| r.f.software == "openssh").collect();
    assert!(open.iter().all(|r| r.f.rule != "OPENSSH-DSA-HOSTKEY"));
    assert!(d.join("data/results").read_dir().unwrap().next().is_some(), "日ごとの結果を書く");
}

#[test]
fn notify_failure_retries_and_accepted_list() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    fixture(d);
    write(&d.join("accepted.tsv"), "OPENSSH-PERMITROOTLOGIN\t*sshd_config:3\t2099-12-31\t踏み台で必要\n");
    let (url, got) = fake_slack(500);
    unsafe { std::env::set_var("CONFOPS_T2_HOOK", &url) };
    let c = cfg(d, "CONFOPS_T2_HOOK", ("9.6p1", ""), "");
    assert_eq!(pipeline::run(&c, &only()).unwrap(), confops::notify::exit::NOTIFY_FAILED);
    let s = texts(&got.lock().unwrap()[0]);
    assert!(!s.contains("root での SSH ログイン"), "受容したものは通知しない");
    // 送れなかったので通知済みにしない
    let st = Store::open(&d.join("data/state.db")).unwrap();
    assert!(st.open_rows().unwrap().iter().all(|r| r.last_notified.is_none()));
    assert_eq!(pipeline::run(&c, &only()).unwrap(), confops::notify::exit::NOTIFY_FAILED);
    assert_eq!(got.lock().unwrap().len(), 2, "次回また送る");
}

#[test]
fn custom_rules_and_unreadable_files() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    fixture(d);
    write(
        &d.join("rules.d/local.yaml"),
        r#"
- id: LOCAL-SSH-PORT
  software: openssh
  key: Port
  title: 既定のポート
  defaults: [{from: "0", value: "22"}]
  insecure: [{match: "^22$", severity: HIGH, detail: 社内規定で 22 は使わない}]
  refs: [https://example.com/policy]
"#,
    );
    let (url, got) = fake_slack(200);
    unsafe { std::env::set_var("CONFOPS_T3_HOOK", &url) };
    let c = cfg(d, "CONFOPS_T3_HOOK", ("9.6p1", ""), "");
    assert_eq!(pipeline::run(&c, &only()).unwrap(), 0);
    let s = texts(&got.lock().unwrap()[0]);
    assert!(s.contains("社内規定で 22 は使わない"), "自作の規則");

    // 読めない設定ファイル (大きすぎる) があれば、その対象の検出は解消にせず、終了コード 3 で知らせる
    let big = d.join("ssh/sshd_config.d/20-big.conf");
    std::fs::write(&big, vec![b'#'; (confops::parse::MAX_FILE_BYTES + 1) as usize]).unwrap();
    assert_eq!(pipeline::run(&c, &only()).unwrap(), confops::notify::exit::INCOMPLETE);
    let s = texts(got.lock().unwrap().last().unwrap());
    assert!(s.contains("20-big.conf を読めない (大きすぎる"), "{s}");
    std::fs::remove_file(&big).unwrap();
}

#[test]
fn preview_without_state() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    fixture(d);
    let c = cfg(d, "CONFOPS_T4_HOOK", ("9.6p1", ""), "");
    let (ts, all, _) = pipeline::preview(&c, "openssh", "10.0").unwrap();
    assert_eq!(ts.len(), 1);
    let codes: Vec<_> = all.iter().filter(|f| f.upcoming()).map(|f| (f.rule.as_str(), f.code.as_str())).collect();
    assert!(codes.contains(&("OPENSSH-DSA-HOSTKEY", "upcoming-removed")), "{codes:?}");
    assert!(codes.contains(&("OPENSSH-PERSOURCEPENALTIES", "upcoming-default")), "{codes:?}");
    assert!(!d.join("data/state.db").exists(), "状態 DB を作らない");
}
