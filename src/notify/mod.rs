//! 通知の内容 (Report) と通知先

pub mod slack;

use crate::config::Config;
use crate::rules::Finding;
use crate::store::Row;
use anyhow::Result;

/// 版の一覧の 1 行
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VersionLine {
    pub name: String,
    pub instance: String,
    pub version: String,
    pub candidate: String,
    /// 更新から changed_window 内なら前回の版
    pub previous: String,
}

/// リリースノートから作った規則の候補 (要確認)
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Proposal {
    pub software: String,
    pub id: String,
    pub title: String,
    pub link: String,
    /// このホストの設定に関係する (候補の規則で評価すると検出がある)
    pub affects_host: bool,
    /// 候補を書いたファイル
    pub file: String,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub host: String,
    pub date: String,
    /// (検出, "new" | "remind")。優先度順
    pub items: Vec<(Row, String)>,
    pub resolved: Vec<Finding>,
    pub warnings: Vec<String>,
    pub versions: Vec<VersionLine>,
    pub proposals: Vec<Proposal>,
    pub failed: Option<String>,
}

impl Report {
    /// 送る内容がない (quiet_when_empty で送らない)。版の一覧だけなら送らない
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.resolved.is_empty()
            && self.warnings.is_empty()
            && self.proposals.is_empty()
            && self.failed.is_none()
    }
}

/// 終了コード。systemd のユニットや監視で失敗と分かるよう、正常以外は 0 にしない
pub mod exit {
    pub const OK: i32 = 0;
    /// 通知を送れなかった (次回また送る)
    pub const NOTIFY_FAILED: i32 = 1;
    /// 実行そのものが失敗した (設定の誤り・状態 DB が開けないなど)
    pub const FAILED: i32 = 2;
    /// 読めない設定ファイルがある (その対象は前回の検出のまま、解消にしない)
    pub const INCOMPLETE: i32 = 3;
}

pub trait Notifier {
    fn name(&self) -> &'static str;
    fn render(&self, rp: &Report) -> serde_json::Value;
    fn send(&self, rp: &Report, dry_run: bool) -> Result<()>;
}

pub fn enabled(cfg: &Config) -> Vec<Box<dyn Notifier + '_>> {
    let mut v: Vec<Box<dyn Notifier>> = vec![];
    if cfg.notify.slack.enabled {
        v.push(Box::new(slack::Slack { cfg: &cfg.notify.slack, policy: &cfg.notify.policy }));
    }
    v
}
