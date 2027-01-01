//! 期限付きの受容リスト (/etc/confops/accepted.tsv) と、通知条件
//!
//! 受容リストの 1 行: `規則 (glob)<TAB>場所 (glob)<TAB>期限 (YYYY-MM-DD、空なら無期限)<TAB>理由`。
//! 場所は `ファイル:行` か `ファイル (未設定)`。`#` で始まる行と空行は読み飛ばす

use crate::rules::{Finding, sev_rank};
use crate::util::fnmatch;
use anyhow::{Result, bail};

#[derive(Debug, Clone, PartialEq)]
pub struct Accept {
    pub rule: String,
    pub location: String,
    pub until: Option<chrono::NaiveDate>,
    pub reason: String,
}

pub fn parse_accepted(text: &str) -> Result<Vec<Accept>> {
    let mut out = vec![];
    for (n, l) in text.lines().enumerate() {
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() < 2 {
            bail!("受容リストの {} 行目: 規則<TAB>場所<TAB>期限<TAB>理由 の形にする", n + 1);
        }
        let until = match c.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(d) => Some(
                chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d")
                    .map_err(|_| anyhow::anyhow!("受容リストの {} 行目: 期限は YYYY-MM-DD", n + 1))?,
            ),
            None => None,
        };
        out.push(Accept {
            rule: c[0].trim().into(),
            location: c[1].trim().into(),
            until,
            reason: c.get(3).map(|s| s.trim()).unwrap_or("").into(),
        });
    }
    Ok(out)
}

pub fn load_accepted(path: &str) -> Result<Vec<Accept>> {
    if path.is_empty() {
        return Ok(vec![]);
    }
    match std::fs::read_to_string(path) {
        Ok(t) => parse_accepted(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => bail!("受容リストを読めない: {path}: {e}"),
    }
}

/// (分類, 期限切れの受容の警告)。分類は active か suppressed:<理由>
pub fn classify(f: &Finding, acc: &[Accept], today: chrono::NaiveDate) -> (String, Option<String>) {
    for a in acc {
        if fnmatch(&f.rule, &a.rule) && (fnmatch(&f.location, &a.location) || fnmatch(&f.instance, &a.location)) {
            match a.until {
                Some(u) if u < today => {
                    return ("active".into(), Some(format!("受容の期限 ({u}) が切れた: {} {}", f.rule, f.location)));
                }
                _ => return (format!("suppressed:{}", if a.reason.is_empty() { "受容" } else { &a.reason }), None),
            }
        }
    }
    ("active".into(), None)
}

/// 通知条件: 受容していない、かつ重大度が下限以上 (版の変化の知らせは upcoming_min_severity)
pub fn eligible(f: &Finding, class: &str, min: &str, upcoming_min: &str) -> bool {
    let m = if f.version_change() { upcoming_min } else { min };
    class == "active" && sev_rank(&f.severity) <= sev_rank(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_list() {
        let acc =
            parse_accepted("# c\nOPENSSH-*\t/etc/ssh/*\t2027-01-31\t踏み台で必要\nPG-LISTEN-ALL\tpostgresql:*\t\t\n")
                .unwrap();
        let f = Finding {
            rule: "OPENSSH-PASSWORDAUTH".into(),
            location: "/etc/ssh/sshd_config:3".into(),
            ..Default::default()
        };
        let d = |s: &str| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
        assert_eq!(classify(&f, &acc, d("2027-01-01")).0, "suppressed:踏み台で必要");
        let (c, w) = classify(&f, &acc, d("2027-02-01"));
        assert_eq!(c, "active");
        assert!(w.unwrap().contains("期限"));
        let g = Finding {
            rule: "PG-LISTEN-ALL".into(),
            instance: "postgresql:/etc/postgresql/16/main/postgresql.conf".into(),
            location: "x".into(),
            ..Default::default()
        };
        assert_eq!(classify(&g, &acc, d("2030-01-01")).0, "suppressed:受容");
        assert!(parse_accepted(include_str!("../config/accepted.example.tsv")).unwrap().is_empty(), "例は全て注記");
        assert!(parse_accepted("only-one-column\n").is_err());
        assert!(parse_accepted("a\tb\t2027/01/01\n").is_err());
    }

    #[test]
    fn eligibility() {
        let mut f = Finding { severity: "LOW".into(), code: "insecure".into(), ..Default::default() };
        assert!(!eligible(&f, "active", "MEDIUM", "LOW"));
        f.code = "upcoming-default".into();
        assert!(eligible(&f, "active", "MEDIUM", "LOW"));
        assert!(!eligible(&f, "suppressed:x", "MEDIUM", "LOW"));
    }
}
