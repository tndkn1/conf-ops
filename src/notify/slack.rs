//! Slack Incoming Webhook への通知 (Block Kit)。
//! 並び: 今の設定 → 更新で変わったこと → 次の更新の前に確認 → 解消 → 規則の候補 → 版 → 警告

use super::{Notifier, Report};
use crate::config::{Policy, Slack as SlackCfg};
use crate::store::Row;
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

const MAX_TEXT: usize = 2900; // section の text は 3000 文字まで
const MAX_BLOCKS: usize = 48; // 1 メッセージ 50 ブロックまで

pub struct Slack<'a> {
    pub cfg: &'a SlackCfg,
    pub policy: &'a Policy,
}

pub fn sev_icon(s: &str) -> &'static str {
    match s {
        "CRITICAL" => ":red_circle:",
        "HIGH" => ":large_orange_circle:",
        "MEDIUM" => ":large_yellow_circle:",
        "LOW" => ":white_circle:",
        _ => ":information_source:",
    }
}

pub fn code_label(code: &str) -> &'static str {
    match code {
        "insecure" => "危ない設定",
        "deprecated" => "非推奨の書き方",
        "removed" => "削除された書き方",
        "upcoming-deprecated" => "次の版で非推奨",
        "upcoming-removed" => "次の版で削除",
        "upcoming-default" => "次の版で既定が変わる",
        "upcoming-insecure" => "次の版で危ない判定",
        "default-changed" => "更新で既定が変わった",
        "overridden" => "上書きされて効いていない設定",
        _ => "検出",
    }
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "…" }
}

fn code(s: &str) -> String {
    format!("`{}`", esc(&trunc(s, 100)).replace('`', "'"))
}

fn line(r: &Row, kind: &str) -> String {
    let f = &r.f;
    let tag = if kind == "remind" {
        format!("未対応 {}〜", r.first_seen.get(..10).unwrap_or(&r.first_seen))
    } else {
        ":new:".into()
    };
    let val = if f.value.is_empty() || !f.explicit { String::new() } else { format!(" = {}", code(&f.value)) };
    let mut s = format!(
        "{} *{}* {}{val}  _{}_  {tag}\n      {}\n      {}",
        sev_icon(&f.severity),
        esc(&f.title),
        code(&f.key),
        code_label(&f.code),
        esc(&trunc(&f.detail, 400)),
        code(&f.location)
    );
    if !f.fix.is_empty() {
        s += &format!("\n      :bulb: {}", esc(&trunc(&f.fix, 300)));
    }
    s
}

fn chunks(lines: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for l in lines {
        if !cur.is_empty() && cur.len() + l.len() + 1 > MAX_TEXT {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push('\n');
        }
        cur.push_str(&trunc(l, MAX_TEXT));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn section(t: &str) -> Value {
    json!({"type": "section", "text": {"type": "mrkdwn", "text": t}})
}

fn push_group(blocks: &mut Vec<Value>, head: &str, lines: Vec<String>) {
    if lines.is_empty() {
        return;
    }
    blocks.push(json!({"type": "divider"}));
    let mut all = vec![head.to_string()];
    all.extend(lines);
    for c in chunks(&all) {
        blocks.push(section(&c));
    }
}

impl Notifier for Slack<'_> {
    fn name(&self) -> &'static str {
        "slack"
    }

    fn render(&self, rp: &Report) -> Value {
        let new = rp.items.iter().filter(|(_, k)| k == "new").count();
        let rem = rp.items.len() - new;
        let upcoming = rp.items.iter().filter(|(r, _)| r.f.upcoming()).count();
        let title = format!("設定 {} {}", rp.host, rp.date);
        let mut summary = if let Some(f) = &rp.failed {
            format!(":x: ジョブ失敗: {f}")
        } else if !rp.items.is_empty() {
            format!("通知 {} 件 (新規 {new} / 継続 {rem})", rp.items.len())
        } else {
            "通知対象なし".into()
        };
        if upcoming > 0 {
            summary += &format!(" / うち次の更新で変わること {upcoming} 件");
        }
        if !rp.resolved.is_empty() {
            summary += &format!(" / 解消 {} 件", rp.resolved.len());
        }
        let on = &self.cfg.mention_on;
        let hit = rp.failed.is_some()
            || rp.items.iter().any(|(r, k)| {
                (on.iter().any(|m| m == "critical") && r.f.severity == "CRITICAL")
                    || (on.iter().any(|m| m == "new") && k == "new")
                    || (on.iter().any(|m| m == "upcoming") && r.f.upcoming())
                    || on.iter().any(|m| m == "any")
            });
        let mention =
            if !self.cfg.mention.is_empty() && hit { format!("{} ", self.cfg.mention) } else { String::new() };
        let mut blocks = vec![
            json!({"type": "header", "text": {"type": "plain_text", "text": trunc(&title, 150)}}),
            section(&(mention + &esc(&summary))),
        ];

        let maxn = self.policy.max_items.max(1);
        let mut shown = 0;
        let mut take = |pred: &dyn Fn(&Row) -> bool| -> Vec<String> {
            let mut v = vec![];
            for (r, k) in rp.items.iter().filter(|(r, _)| pred(r)) {
                if shown >= maxn {
                    break;
                }
                shown += 1;
                v.push(line(r, k));
            }
            v
        };
        let now = take(&|r| !r.f.upcoming() && r.f.code != "default-changed");
        let changed = take(&|r| r.f.code == "default-changed");
        let next = take(&|r| r.f.upcoming());
        push_group(&mut blocks, "*今の設定*", now);
        push_group(&mut blocks, "*更新で変わったこと* (既定に頼っている設定)", changed);
        push_group(&mut blocks, "*次の更新の前に確認* (パッケージの候補の版で評価)", next);
        if rp.items.len() > shown {
            blocks.push(section(&format!("…ほか {} 件 (`confops findings` で一覧)", rp.items.len() - shown)));
        }

        let mut rl: Vec<String> = rp
            .resolved
            .iter()
            .take(15)
            .map(|f| format!(":white_check_mark: {} {} {}", esc(&f.title), code(&f.key), code(&f.location)))
            .collect();
        if rp.resolved.len() > 15 {
            rl.push(format!("…ほか {} 件", rp.resolved.len() - 15));
        }
        push_group(&mut blocks, "*解消* (設定の変更・更新済み)", rl);

        let pl: Vec<String> = rp
            .proposals
            .iter()
            .take(10)
            .map(|p| {
                let mark = if p.affects_host { ":dart: このホストに該当" } else { "" };
                format!(
                    ":memo: *{}* {} <{}|リリースノート> {mark}\n      {}",
                    esc(&p.software),
                    esc(&trunc(&p.title, 150)),
                    p.link,
                    code(&p.file)
                )
            })
            .collect();
        push_group(&mut blocks, "*リリースノートからの規則の候補* (自動では使わない。確かめて rules.d に置く)", pl);

        if self.policy.report_versions {
            let vl: Vec<String> = rp
                .versions
                .iter()
                .map(|v| {
                    let mut s = format!(
                        ":package: {} {}",
                        esc(&v.name),
                        if v.version.is_empty() { "(版が分からない)".into() } else { esc(&v.version) }
                    );
                    if !v.candidate.is_empty() {
                        s += &format!(" → 候補 {}", esc(&v.candidate));
                    }
                    if !v.previous.is_empty() {
                        s += &format!("  (前回 {} から更新)", esc(&v.previous));
                    }
                    s
                })
                .collect();
            push_group(&mut blocks, "*版*", vl);
        }
        let w: Vec<String> = rp.warnings.iter().map(|w| format!(":warning: {}", esc(w))).collect();
        push_group(&mut blocks, "*警告*", w);

        if blocks.len() > MAX_BLOCKS {
            blocks.truncate(MAX_BLOCKS - 1);
            blocks.push(json!({"type": "context", "elements": [{"type": "mrkdwn", "text": "(長すぎるため省略)"}]}));
        }
        json!({"text": format!("{title}: {summary}"), "blocks": blocks})
    }

    fn send(&self, rp: &Report, dry_run: bool) -> Result<()> {
        let payload = self.render(rp);
        if dry_run {
            println!("{}", serde_json::to_string_pretty(&payload)?);
            return Ok(());
        }
        let env = if self.cfg.webhook_env.is_empty() { "SLACK_WEBHOOK_URL" } else { &self.cfg.webhook_env };
        let url = std::env::var(env).map_err(|_| anyhow!("Slack の Webhook URL がない (環境変数 {env})"))?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(20)))
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp =
            agent.post(&url).header("Content-Type", "application/json").send(payload.to_string().as_bytes())?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status != 200 || !(body.trim() == "ok" || body.trim().is_empty()) {
            bail!("Slack 応答: {status} {}", trunc(&body, 200));
        }
        Ok(())
    }
}
