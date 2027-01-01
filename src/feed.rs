//! RSS / Atom を読む (cbom-ops の news.rs と同じ読み方)。中身は外から来るものなので信用しない:
//! 大きさ・件数・時間に上限を持ち、DTD は受け付けず、リンクは http(s) で Slack の記法を壊す文字を含まないものだけを使う

use anyhow::{Context, Result, anyhow, bail};
use std::time::Duration;

/// 1 つのフィードの大きさの上限
pub const MAX_FEED_BYTES: u64 = 4 * 1024 * 1024;
/// 1 つのフィードから見る項目の上限
const MAX_ENTRIES: usize = 100;
/// 抜粋の長さ (文字)
const MAX_EXCERPT: usize = 4000;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FeedItem {
    pub source: String,
    pub title: String,
    pub link: String,
    pub published: i64,
    pub excerpt: String,
}

pub fn is_https_url(s: &str) -> bool {
    s.len() <= 2048 && s.starts_with("https://") && s.len() > "https://".len() && !s.chars().any(bad_url_char)
}

/// 記事のリンクとして使えるか。Slack の <url|text> を壊す文字や空白・制御文字を含むものは使わない
pub fn safe_link(s: &str) -> bool {
    s.len() <= 2048 && (s.starts_with("https://") || s.starts_with("http://")) && !s.chars().any(bad_url_char)
}

fn bad_url_char(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '|' | '"')
}

pub fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "…" }
}

/// HTML のタグを除き、よく使う文字参照を戻し、空白をまとめる
fn plain(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    let out = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#039;", "'")
        .replace("&amp;", "&");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// RFC 2822 (RSS 2.0) と RFC 3339 (Atom・dc:date)。秒のない形 (2026-12-18T15:31+09:00) も読む。
/// (時刻, 日付だけか) を返す。時刻が 00:00:00 ちょうどのものは日付だけの配信 (IPA など) とみなす
fn parse_date(s: &str) -> Option<(i64, bool)> {
    use chrono::Timelike;
    let s = s.trim();
    let z = s.strip_suffix('Z').map(|x| format!("{x}+00:00"));
    let s3339 = z.as_deref().unwrap_or(s);
    let d = chrono::DateTime::parse_from_rfc2822(s)
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(s3339))
        .or_else(|_| chrono::DateTime::parse_from_str(s3339, "%Y-%m-%dT%H:%M%:z"))
        .ok()?;
    let midnight = d.hour() == 0 && d.minute() == 0 && d.second() == 0;
    Some((d.timestamp(), midnight))
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == name)
}

/// RSS 2.0 / Atom を読む。日付・見出し・使えるリンクのない項目は捨てる
pub fn parse_feed(xml: &str) -> Result<Vec<FeedItem>> {
    // DTD は既定で受け付けない (実体の展開による膨張を避ける)
    let doc = roxmltree::Document::parse(xml).context("XML として読めない")?;
    let root = doc.root_element();
    let text = |n: Option<roxmltree::Node>| {
        n.map(|n| n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect::<String>())
            .unwrap_or_default()
    };
    let (container, entry_name, atom) = match root.tag_name().name() {
        "rss" => (child(root, "channel").ok_or_else(|| anyhow!("rss に channel がない"))?, "item", false),
        "feed" => (root, "entry", true),
        // RSS 1.0 (RDF): item は channel の外に並ぶ
        "RDF" => (root, "item", false),
        other => bail!("RSS / Atom でない (根の要素: {other})"),
    };
    let source = {
        let t = if atom || root.tag_name().name() == "rss" {
            text(child(container, "title"))
        } else {
            text(child(root, "channel").and_then(|c| child(c, "title")))
        };
        trunc(&plain(&t), 40)
    };
    let mut out = vec![];
    for e in container.children().filter(|c| c.is_element() && c.tag_name().name() == entry_name).take(MAX_ENTRIES) {
        let title = plain(&text(child(e, "title")));
        let link = if atom {
            e.children()
                .filter(|c| c.is_element() && c.tag_name().name() == "link")
                .find(|l| matches!(l.attribute("rel"), None | Some("alternate")))
                .and_then(|l| l.attribute("href"))
                .unwrap_or_default()
                .trim()
                .to_string()
        } else {
            text(child(e, "link")).trim().to_string()
        };
        let date = ["pubDate", "published", "updated", "date"]
            .iter()
            .find_map(|n| child(e, n).and_then(|d| parse_date(&text(Some(d)))));
        let excerpt = ["description", "summary", "content"]
            .iter()
            .map(|n| plain(&text(child(e, n))))
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        let (Some((published, date_only)), false, true) = (date, title.is_empty(), safe_link(&link)) else { continue };
        let _ = date_only;
        out.push(FeedItem {
            source: source.clone(),
            title: trunc(&title, 200),
            link,
            published,
            excerpt: trunc(&excerpt, MAX_EXCERPT),
        });
    }
    Ok(out)
}

pub fn fetch(url: &str, timeout: u64) -> Result<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout.max(1))))
        .max_redirects(3)
        .https_only(true)
        .build()
        .into();
    let mut resp = agent
        .get(url)
        .header("Accept", "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8")
        .header("User-Agent", concat!("confops/", env!("CARGO_PKG_VERSION")))
        .call()?;
    Ok(resp.body_mut().with_config().limit(MAX_FEED_BYTES).read_to_string()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atom_and_rss() {
        let atom = r#"<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Release notes from nginx</title>
<entry><title>release-1.29.0</title><link rel="alternate" href="https://github.com/nginx/nginx/releases/tag/release-1.29.0"/>
<updated>2026-12-01T10:00:00Z</updated><content type="html">&lt;p&gt;Change: the &lt;b&gt;ssl&lt;/b&gt; ...&lt;/p&gt;</content></entry>
<entry><title>bad</title><link href="javascript:x"/><updated>2026-12-01T10:00:00Z</updated></entry></feed>"#;
        let v = parse_feed(atom).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].title, "release-1.29.0");
        assert_eq!(v[0].excerpt, "Change: the ssl ...");
        assert!(parse_feed("<html/>").is_err());
        assert!(is_https_url("https://e.com/a.atom") && !is_https_url("http://e.com/a"));
    }
}
