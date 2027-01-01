//! confops: ホストの設定ファイル (sshd・nginx・Apache・PostgreSQL・MySQL・Docker・containerd・kubelet) を
//! 版ごとの規則集で評価し、脆弱な設定と、更新で既定値・推奨・書き方が変わる設定を早めに見つけて Slack に通知する。

pub mod config;
pub mod feed;
pub mod host;
pub mod notify;
pub mod parse;
pub mod pipeline;
pub mod policy;
pub mod releases;
pub mod rules;
pub mod software;
pub mod store;
pub mod util;
pub mod version;
