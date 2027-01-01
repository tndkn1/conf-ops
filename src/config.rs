//! 設定 (/etc/confops/config.yaml)。未知のキーはエラーにする (綴りの誤りを防ぐ)

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// 通知に出す名前 (既定: hostname)
    pub host_label: String,
    /// 調べるホストのルート (コンテナでホストの / を /host にマウントしたとき /host)
    pub host_root: String,
    pub data_dir: String,
    pub secrets_file: String,
    pub resources: Resources,
    /// ソフトウェアごとの上書き (鍵は openssh / nginx / apache / postgresql / mysql / docker / containerd / kubelet)
    pub software: BTreeMap<String, Software>,
    pub rules: Rules,
    pub upgrades: Upgrades,
    pub checks: Checks,
    pub notify: Notify,
    pub retention: Retention,
}

/// 読んだ値と、動いているものとの照らし合わせ
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Checks {
    /// root で動き、host_root を使っていないときに `sshd -T` の実効値と比べる (ADR 0009)
    pub sshd_t: bool,
    /// host_root を使わず systemd で動いているとき、ssh.socket の待ち受けのポートを sshd_config と比べる (ADR 0012)
    pub ssh_socket: bool,
}

impl Default for Checks {
    fn default() -> Self {
        Checks { sshd_t: true, ssh_socket: true }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Resources {
    pub nice: i32,
    pub ionice_class: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Software {
    /// false で調べない
    pub enabled: Option<bool>,
    /// 設定ファイル (glob)。書くと既定の場所の代わりに使う
    pub files: Vec<String>,
    /// 入っている版を指定する (パッケージで入れていないとき)
    pub version: String,
    /// 次の版の候補を指定する (パッケージ管理のキャッシュより優先。更新の計画を先に評価するとき)
    pub candidate: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rules {
    /// 自作の規則 (*.yaml) を置くディレクトリ。同じ id は組み込みのものを置き換える
    pub extra_dirs: Vec<String>,
    /// 使わない規則 (glob)
    pub disable: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Upgrades {
    /// apt-cache / dnf のキャッシュで次の版の候補を調べる (外へは接続しない)
    pub check_candidates: bool,
    /// 版が上がったあと「既定が変わった」を出し続ける期間
    pub changed_window: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Notify {
    pub suppress_file: String,
    pub policy: Policy,
    pub slack: Slack,
    pub releases: Releases,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub min_severity: String,
    /// 版の変化の知らせ (次の更新で変わること・前回の更新で変わったこと) の重大度の下限。既定は LOW
    pub upcoming_min_severity: String,
    /// until_fixed: 直るまで remind_every ごとに / once: 新規のときだけ
    pub repeat: String,
    pub remind_every: String,
    pub report_resolved: bool,
    pub quiet_when_empty: bool,
    pub notify_warnings: bool,
    pub max_items: usize,
    /// 末尾に版の一覧 (入っている版 → 候補) を載せる
    pub report_versions: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Slack {
    pub enabled: bool,
    pub webhook_env: String,
    pub mention: String,
    /// critical / new / upcoming / any
    pub mention_on: Vec<String>,
}

/// リリースノートを Claude API で読み、規則の候補を作る (規則には自動では入れない)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Releases {
    pub enabled: bool,
    /// ソフトウェア → RSS / Atom (https のみ)
    pub feeds: BTreeMap<String, Vec<String>>,
    /// この期間に公開された未読の記事だけ読む
    pub within: String,
    /// 1 回に読む記事の上限
    pub max_items: usize,
    /// 候補 (YAML) を書くディレクトリ (既定: data_dir/candidates)
    pub out_dir: String,
    /// フィード 1 件の取得の上限 (秒)
    pub timeout: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retention {
    pub results_days: u32,
    pub logs_days: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host_label: String::new(),
            host_root: "/".into(),
            data_dir: "/var/lib/confops".into(),
            secrets_file: "/etc/confops/secrets.env".into(),
            resources: Resources::default(),
            software: BTreeMap::new(),
            rules: Rules::default(),
            upgrades: Upgrades::default(),
            checks: Checks::default(),
            notify: Notify::default(),
            retention: Retention::default(),
        }
    }
}

impl Default for Resources {
    fn default() -> Self {
        Resources { nice: 19, ionice_class: "idle".into() }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Rules { extra_dirs: vec!["/etc/confops/rules.d".into()], disable: vec![] }
    }
}

impl Default for Upgrades {
    fn default() -> Self {
        Upgrades { check_candidates: true, changed_window: "14d".into() }
    }
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            suppress_file: "/etc/confops/accepted.tsv".into(),
            policy: Policy::default(),
            slack: Slack::default(),
            releases: Releases::default(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            min_severity: "MEDIUM".into(),
            upcoming_min_severity: "LOW".into(),
            repeat: "until_fixed".into(),
            remind_every: "7d".into(),
            report_resolved: true,
            quiet_when_empty: true,
            notify_warnings: true,
            max_items: 30,
            report_versions: true,
        }
    }
}

impl Default for Slack {
    fn default() -> Self {
        Slack {
            enabled: true,
            webhook_env: "SLACK_WEBHOOK_URL".into(),
            mention: "<!here>".into(),
            mention_on: vec!["critical".into()],
        }
    }
}

impl Default for Releases {
    fn default() -> Self {
        let f = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut feeds = BTreeMap::new();
        feeds.insert("nginx".into(), f(&["https://github.com/nginx/nginx/releases.atom"]));
        feeds.insert("openssh".into(), f(&["https://github.com/openssh/openssh-portable/tags.atom"]));
        feeds.insert("postgresql".into(), f(&["https://www.postgresql.org/news.rss"]));
        feeds.insert("containerd".into(), f(&["https://github.com/containerd/containerd/releases.atom"]));
        feeds.insert("docker".into(), f(&["https://github.com/moby/moby/releases.atom"]));
        feeds.insert("kubelet".into(), f(&["https://github.com/kubernetes/kubernetes/releases.atom"]));
        Releases { enabled: false, feeds, within: "7d".into(), max_items: 10, out_dir: String::new(), timeout: 20 }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Retention { results_days: 14, logs_days: 14 }
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("設定を読めない: {path}"))?;
        let c: Config = serde_yaml::from_str(&text).with_context(|| format!("設定の形式が不正: {path}"))?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        use crate::rules::SEVERITIES;
        for k in self.software.keys() {
            if crate::software::get(k).is_none() {
                bail!("software.{k} は不明 (使えるもの: {})", crate::software::ids().join(", "));
            }
        }
        for (k, s) in &self.software {
            for (f, v) in [("version", &s.version), ("candidate", &s.candidate)] {
                if !v.is_empty() && !crate::version::valid(v) {
                    bail!("software.{k}.{f} の版が不正: {v:?}");
                }
            }
        }
        for (f, v) in [
            ("min_severity", &self.notify.policy.min_severity),
            ("upcoming_min_severity", &self.notify.policy.upcoming_min_severity),
        ] {
            if !SEVERITIES.contains(&v.as_str()) {
                bail!("notify.policy.{f} は {} のどれか", SEVERITIES.join(" / "));
            }
        }
        if !["until_fixed", "once"].contains(&self.notify.policy.repeat.as_str()) {
            bail!("notify.policy.repeat は until_fixed / once");
        }
        crate::util::parse_duration(&self.notify.policy.remind_every).context("notify.policy.remind_every")?;
        crate::util::parse_duration(&self.upgrades.changed_window).context("upgrades.changed_window")?;
        crate::util::parse_duration(&self.notify.releases.within).context("notify.releases.within")?;
        for m in &self.notify.slack.mention_on {
            if !["critical", "new", "upcoming", "any"].contains(&m.as_str()) {
                bail!("notify.slack.mention_on は critical / new / upcoming / any");
            }
        }
        for (k, urls) in &self.notify.releases.feeds {
            if crate::software::get(k).is_none() {
                bail!("notify.releases.feeds.{k} は不明なソフトウェア");
            }
            for u in urls {
                if !crate::feed::is_https_url(u) {
                    bail!("notify.releases.feeds.{k} は https の URL にする: {u}");
                }
            }
        }
        if !["idle", "best-effort", "none"].contains(&self.resources.ionice_class.as_str()) {
            bail!("resources.ionice_class は idle / best-effort / none");
        }
        Ok(())
    }

    pub fn sw(&self, id: &str) -> Software {
        self.software.get(id).cloned().unwrap_or_default()
    }

    pub fn candidates_dir(&self) -> String {
        if self.notify.releases.out_dir.is_empty() {
            format!("{}/candidates", self.data_dir)
        } else {
            self.notify.releases.out_dir.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_loads() {
        let c: Config = serde_yaml::from_str(include_str!("../config/confops.example.yaml")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.notify.policy.min_severity, "MEDIUM");
    }

    #[test]
    fn rejects_unknown() {
        assert!(serde_yaml::from_str::<Config>("notfy: {}\n").is_err());
        let c: Config = serde_yaml::from_str("software: {sshd: {}}\n").unwrap();
        assert!(c.validate().is_err());
        let c: Config = serde_yaml::from_str("software: {openssh: {candidate: next}}\n").unwrap();
        assert!(c.validate().is_err());
    }
}
