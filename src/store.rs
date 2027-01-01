//! 状態 DB (sqlite)。検出の初出・最終確認・通知日時・解消日時と、対象ごとの版の履歴 (前回の版・更新の日時) を持つ。

use crate::rules::Finding;
use crate::util::iso;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::Path;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS findings (
  key TEXT PRIMARY KEY,          -- instance|rule|code|location
  instance TEXT NOT NULL,
  rule TEXT NOT NULL,
  code TEXT NOT NULL,
  severity TEXT NOT NULL,
  class TEXT NOT NULL,           -- active | suppressed:<理由>
  eligible INTEGER DEFAULT 0,    -- 通知条件を満たすか (最新の評価)
  state TEXT NOT NULL,           -- open | resolved
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  resolved_at TEXT,
  last_notified TEXT,
  resolved_notified TEXT,        -- 解消を通知した日時。解消したが未送信なら NULL (次回また送る)
  data TEXT NOT NULL             -- Finding (JSON)
);
CREATE INDEX IF NOT EXISTS findings_instance ON findings(instance, state);
CREATE TABLE IF NOT EXISTS versions (
  instance TEXT PRIMARY KEY,     -- software:設定ファイル
  software TEXT NOT NULL,
  package TEXT,
  version TEXT,                  -- 上流の版
  previous TEXT,                 -- 1 つ前の版
  changed_at INTEGER,            -- 版が変わったのを見つけた時刻
  candidate TEXT,
  last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started TEXT,
  finished TEXT,
  result TEXT,
  summary TEXT
);
CREATE TABLE IF NOT EXISTS releases (
  link TEXT PRIMARY KEY,         -- 読んだリリースノートの URL
  software TEXT,
  title TEXT,
  seen_at INTEGER
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"#;

#[derive(Debug, Clone)]
pub struct Row {
    pub f: Finding,
    pub class: String,
    pub eligible: bool,
    pub state: String,
    pub first_seen: String,
    pub last_seen: String,
    pub last_notified: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VersionRow {
    pub instance: String,
    pub software: String,
    pub package: String,
    pub version: String,
    pub previous: String,
    pub changed_at: Option<i64>,
    pub candidate: String,
}

pub struct Store {
    pub db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=10000;")?;
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
    }

    pub fn memory() -> Result<Store> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
    }

    /// 版を記録し、changed_window 内に版が変わっていれば前回の版を返す
    pub fn record_version(&self, v: &VersionRow, now: i64, window: i64) -> Result<Option<String>> {
        let old: Option<(String, String, Option<i64>)> = self
            .db
            .query_row("SELECT version, previous, changed_at FROM versions WHERE instance = ?1", [&v.instance], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get(2)?,
                ))
            })
            .optional()?;
        let (previous, changed_at) = match old {
            Some((ver, _, _)) if !ver.is_empty() && !v.version.is_empty() && ver != v.version => (ver, Some(now)),
            Some((_, prev, at)) => (prev, at),
            None => (String::new(), None),
        };
        self.db.execute(
            "INSERT INTO versions (instance, software, package, version, previous, changed_at, candidate, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(instance) DO UPDATE SET software = ?2, package = ?3,
               version = CASE WHEN ?4 = '' THEN versions.version ELSE ?4 END,
               previous = ?5, changed_at = ?6, candidate = ?7, last_seen = ?8",
            params![v.instance, v.software, v.package, v.version, previous, changed_at, v.candidate, now],
        )?;
        Ok(match changed_at {
            Some(t) if !previous.is_empty() && now - t <= window => Some(previous),
            _ => None,
        })
    }

    pub fn versions(&self) -> Result<Vec<VersionRow>> {
        let mut st = self.db.prepare(
            "SELECT instance, software, package, version, previous, changed_at, candidate FROM versions ORDER BY instance",
        )?;
        let rows = st.query_map([], |r| {
            Ok(VersionRow {
                instance: r.get(0)?,
                software: r.get(1)?,
                package: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                version: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                previous: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                changed_at: r.get(5)?,
                candidate: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// 今回の検出を書く。新規のものの key を返す
    pub fn upsert(&self, items: &[(Finding, String, bool)], now: i64) -> Result<HashSet<String>> {
        let t = iso(now);
        let mut new = HashSet::new();
        for (f, class, eligible) in items {
            let k = f.key();
            let data = serde_json::to_string(f)?;
            let state: Option<String> =
                self.db.query_row("SELECT state FROM findings WHERE key = ?1", [&k], |r| r.get(0)).optional()?;
            match state.as_deref() {
                None => {
                    new.insert(k.clone());
                    self.db.execute(
                        "INSERT INTO findings (key, instance, rule, code, severity, class, eligible, state, first_seen, last_seen, data)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', ?8, ?8, ?9)",
                        params![k, f.instance, f.rule, f.code, f.severity, class, *eligible as i64, t, data],
                    )?;
                }
                Some(s) => {
                    // 解消していたものが再び現れたら、新規として数え直す (通知も最初から)
                    let reopened = s == "resolved";
                    if reopened {
                        new.insert(k.clone());
                    }
                    self.db.execute(
                        "UPDATE findings SET severity = ?2, class = ?3, eligible = ?4, state = 'open', last_seen = ?5, data = ?6,
                           first_seen = CASE WHEN ?7 THEN ?5 ELSE first_seen END,
                           last_notified = CASE WHEN ?7 THEN NULL ELSE last_notified END,
                           resolved_at = NULL, resolved_notified = NULL
                         WHERE key = ?1",
                        params![k, f.severity, class, *eligible as i64, t, data, reopened],
                    )?;
                }
            }
        }
        Ok(new)
    }

    /// 今回評価できた対象 (instances) で、今回の検出に含まれない未解消のものを解消にする
    pub fn resolve_missing(&self, instances: &[String], present: &HashSet<String>, now: i64) -> Result<usize> {
        let t = iso(now);
        let mut n = 0;
        for inst in instances {
            let keys: Vec<String> = {
                let mut st = self.db.prepare("SELECT key FROM findings WHERE instance = ?1 AND state = 'open'")?;
                st.query_map([inst], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
            };
            for k in keys.into_iter().filter(|k| !present.contains(k)) {
                n += self.db.execute(
                    "UPDATE findings SET state = 'resolved', resolved_at = ?2 WHERE key = ?1",
                    params![k, t],
                )?;
            }
        }
        Ok(n)
    }

    fn rows(&self, where_: &str) -> Result<Vec<Row>> {
        let sql = format!(
            "SELECT data, class, eligible, state, first_seen, last_seen, last_notified FROM findings WHERE {where_} ORDER BY key"
        );
        let mut st = self.db.prepare(&sql)?;
        let rows = st.query_map([], |r| {
            let data: String = r.get(0)?;
            Ok((data, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?;
        let mut out = vec![];
        for x in rows {
            let (data, class, eligible, state, first_seen, last_seen, last_notified) = x?;
            let f: Finding = serde_json::from_str(&data)?;
            out.push(Row { f, class, eligible, state, first_seen, last_seen, last_notified });
        }
        Ok(out)
    }

    pub fn open_rows(&self) -> Result<Vec<Row>> {
        self.rows("state = 'open'")
    }

    pub fn all_rows(&self) -> Result<Vec<Row>> {
        self.rows("1 = 1")
    }

    /// 通知するもの: 未解消・通知条件内で、未通知 (new) か、until_fixed で remind 秒以上前に通知したもの (remind)
    pub fn due(&self, until_fixed: bool, remind: i64, now: i64) -> Result<Vec<(Row, String)>> {
        let mut out = vec![];
        for r in self.rows("state = 'open' AND eligible = 1")? {
            match r.last_notified.as_deref().and_then(crate::util::parse_iso) {
                None => out.push((r, "new".to_string())),
                Some(t) if until_fixed && now - t >= remind => out.push((r, "remind".to_string())),
                _ => {}
            }
        }
        out.sort_by(|a, b| {
            crate::rules::sev_rank(&a.0.f.severity)
                .cmp(&crate::rules::sev_rank(&b.0.f.severity))
                .then_with(|| a.0.f.key().cmp(&b.0.f.key()))
        });
        Ok(out)
    }

    /// 通知済みのものが解消し、まだその解消を通知していないもの
    pub fn resolved_pending(&self) -> Result<Vec<Row>> {
        self.rows("state = 'resolved' AND last_notified IS NOT NULL AND resolved_notified IS NULL")
    }

    pub fn mark_notified(&self, keys: &[String], now: i64) -> Result<()> {
        for k in keys {
            self.db.execute("UPDATE findings SET last_notified = ?2 WHERE key = ?1", params![k, iso(now)])?;
        }
        Ok(())
    }

    pub fn mark_resolved_notified(&self, keys: &[String], now: i64) -> Result<()> {
        for k in keys {
            self.db.execute("UPDATE findings SET resolved_notified = ?2 WHERE key = ?1", params![k, iso(now)])?;
        }
        Ok(())
    }

    pub fn release_seen(&self, link: &str) -> Result<bool> {
        Ok(self.db.query_row("SELECT 1 FROM releases WHERE link = ?1", [link], |_| Ok(())).optional()?.is_some())
    }

    pub fn mark_release(&self, link: &str, software: &str, title: &str, now: i64) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO releases (link, software, title, seen_at) VALUES (?1, ?2, ?3, ?4)",
            params![link, software, title, now],
        )?;
        Ok(())
    }

    pub fn start_run(&self, now: i64) -> Result<i64> {
        self.db.execute("INSERT INTO runs (started) VALUES (?1)", [iso(now)])?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn finish_run(&self, id: i64, now: i64, result: &str, summary: &str) -> Result<()> {
        self.db.execute(
            "UPDATE runs SET finished = ?2, result = ?3, summary = ?4 WHERE id = ?1",
            params![id, iso(now), result, summary],
        )?;
        Ok(())
    }

    pub fn last_runs(&self, n: usize) -> Result<Vec<(String, String, String, String)>> {
        let mut st = self.db.prepare(
            "SELECT started, COALESCE(finished, ''), COALESCE(result, ''), COALESCE(summary, '') FROM runs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([n as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(code: &str) -> Finding {
        Finding {
            instance: "openssh:/etc/ssh/sshd_config".into(),
            rule: "R".into(),
            code: code.into(),
            severity: "HIGH".into(),
            location: "/x:1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn lifecycle() {
        let s = Store::memory().unwrap();
        let a = f("insecure");
        let new = s.upsert(&[(a.clone(), "active".into(), true)], 1000).unwrap();
        assert!(new.contains(&a.key()));
        let due = s.due(true, 86400, 1000).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1, "new");
        s.mark_notified(&[a.key()], 1000).unwrap();
        assert!(s.due(true, 86400, 2000).unwrap().is_empty());
        assert_eq!(s.due(true, 86400, 1000 + 86400).unwrap()[0].1, "remind");
        assert!(s.due(false, 86400, 1000 + 86400).unwrap().is_empty(), "once は再通知しない");
        let inst = vec![a.instance.clone()];
        assert_eq!(s.resolve_missing(&inst, &HashSet::new(), 3000).unwrap(), 1);
        assert_eq!(s.resolved_pending().unwrap().len(), 1);
        s.mark_resolved_notified(&[a.key()], 3000).unwrap();
        assert!(s.resolved_pending().unwrap().is_empty());
        // 再び現れたら新規
        assert!(s.upsert(&[(a.clone(), "active".into(), true)], 4000).unwrap().contains(&a.key()));
        assert_eq!(s.due(true, 86400, 4000).unwrap()[0].1, "new");
    }

    #[test]
    fn version_history() {
        let s = Store::memory().unwrap();
        let mut v = VersionRow {
            instance: "openssh:/etc/ssh/sshd_config".into(),
            software: "openssh".into(),
            package: "openssh-server".into(),
            version: "9.6".into(),
            previous: String::new(),
            changed_at: None,
            candidate: String::new(),
        };
        assert_eq!(s.record_version(&v, 100, 1000).unwrap(), None);
        assert_eq!(s.record_version(&v, 200, 1000).unwrap(), None);
        v.version = "10.0".into();
        assert_eq!(s.record_version(&v, 300, 1000).unwrap().as_deref(), Some("9.6"));
        assert_eq!(s.record_version(&v, 1200, 1000).unwrap().as_deref(), Some("9.6"), "期間内は出し続ける");
        assert_eq!(s.record_version(&v, 1400, 1000).unwrap(), None, "期間を過ぎたら出さない");
        assert_eq!(s.versions().unwrap()[0].previous, "9.6");
    }
}
