//! 設定ファイルを「鍵 = 値」の並び (`Doc`) に読む。Include を辿り、読んだファイルと読めなかったファイルを記録する。
//!
//! 値の意味は解釈しない (規則の正規表現で見る)。どの出現が効くか (最初・最後・全部) は `Semantics` で表す。

pub mod apache;
pub mod mysql;
pub mod nginx;
pub mod pg;
pub mod sshd;
pub mod structured;

use crate::host::{hpath, unhpath};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// 1 ファイルの大きさの上限 (これより大きいものは読まない)
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Include を辿る深さの上限
pub const MAX_DEPTH: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Setting {
    pub key: String,
    pub value: String,
    /// ホスト上のパス
    pub file: String,
    /// 1 から。0 は、書いていない設定 (既定値) から作った出現
    pub line: usize,
}

impl Setting {
    pub fn location(&self) -> String {
        if self.line == 0 { crate::rules::unset(&self.file) } else { format!("{}:{}", self.file, self.line) }
    }
}

/// 同じ鍵が何度も現れたときにどれが効くか
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Semantics {
    /// 最初の値が効く (sshd)
    FirstWins,
    /// 最後の値が効く (postgresql.conf / my.cnf)
    LastWins,
    /// 文脈ごとに効く。全ての出現を見る (nginx / Apache / JSON・TOML・YAML)
    All,
}

#[derive(Debug, Clone, Serialize)]
pub struct Doc {
    pub settings: Vec<Setting>,
    /// 読んだファイル (ホスト上のパス)
    pub files: Vec<String>,
    /// 読めなかったファイル (権限・大きすぎる・形式の誤り)。置いていないものは入れない
    pub unreadable: Vec<(String, String)>,
    pub semantics: Semantics,
    /// semantics によらず全ての出現を見る鍵 (pg_hba.conf の行など)
    pub multi: Vec<String>,
}

impl Doc {
    pub fn new(semantics: Semantics) -> Self {
        Doc { settings: vec![], files: vec![], unreadable: vec![], semantics, multi: vec![] }
    }

    pub fn push(&mut self, key: &str, value: &str, file: &str, line: usize) {
        self.settings.push(Setting { key: key.to_string(), value: value.trim().to_string(), file: file.into(), line });
    }

    /// 鍵が一致する全ての出現 (ファイルの順)
    pub fn occurrences<'a>(&'a self, m: &dyn Fn(&str) -> bool) -> Vec<&'a Setting> {
        self.settings.iter().filter(|s| m(&s.key)).collect()
    }

    /// 効いている出現。FirstWins / LastWins は鍵ごとに 1 つ、All と multi の鍵は全て
    pub fn effective<'a>(&'a self, m: &dyn Fn(&str) -> bool) -> Vec<&'a Setting> {
        let all = self.occurrences(m);
        let mut out: Vec<&Setting> = vec![];
        for s in all {
            let k = s.key.to_ascii_lowercase();
            if self.semantics == Semantics::All || self.multi.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                out.push(s);
                continue;
            }
            match out.iter().position(|o| o.key.eq_ignore_ascii_case(&k)) {
                Some(i) if self.semantics == Semantics::LastWins => out[i] = s,
                Some(_) => {}
                None => out.push(s),
            }
        }
        out
    }

    pub fn has(&self, key: &str) -> bool {
        self.settings.iter().any(|s| s.key.eq_ignore_ascii_case(key))
    }

    /// ファイルを読む。置いていないものは None (記録しない)。読めないものは記録して None
    pub fn read(&mut self, p: &Path) -> Option<String> {
        let hp = unhpath(p);
        if self.files.contains(&hp) {
            return None;
        }
        let md = match std::fs::metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                self.unreadable.push((hp, e.to_string()));
                return None;
            }
        };
        if md.is_dir() {
            return None;
        }
        if md.len() > MAX_FILE_BYTES {
            self.unreadable.push((hp, format!("大きすぎる ({} バイト)", md.len())));
            return None;
        }
        match std::fs::read(p) {
            Ok(b) => {
                self.files.push(hp);
                Some(String::from_utf8_lossy(&b).into_owned())
            }
            Err(e) => {
                self.unreadable.push((hp, e.to_string()));
                None
            }
        }
    }
}

/// どの読み方で読むか
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sshd,
    Nginx,
    Apache,
    Postgres,
    Mysql,
    Json,
    Toml,
    Yaml,
}

/// main (ホスト上のパス) から読む
pub fn parse(kind: Kind, main: &str) -> Doc {
    match kind {
        Kind::Sshd => sshd::parse(main),
        Kind::Nginx => nginx::parse(main),
        Kind::Apache => apache::parse(main),
        Kind::Postgres => pg::parse(main),
        Kind::Mysql => mysql::parse(main),
        Kind::Json | Kind::Toml | Kind::Yaml => structured::parse(kind, main),
    }
}

/// Include の対象 (相対なら base から) をホスト上のパスの glob として展開し、このプロセスから見えるパスにする。
/// 並びは名前の順 (sshd・nginx・Apache と同じ)
pub fn expand(pattern: &str, base: &str) -> Vec<PathBuf> {
    let pat = pattern.trim().trim_matches(['"', '\'']);
    let host = if pat.starts_with('/') { pat.to_string() } else { format!("{}/{pat}", base.trim_end_matches('/')) };
    let vis = hpath(&host);
    let vs = vis.to_string_lossy();
    if !vs.contains(['*', '?', '[']) {
        return vec![vis];
    }
    let mut v: Vec<PathBuf> = glob::glob(&vs).map(|g| g.flatten().collect()).unwrap_or_default();
    v.sort();
    v
}

/// ホスト上のパスの親ディレクトリ
pub fn dir_of(p: &str) -> String {
    Path::new(p).parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into())
}

/// `#` 以降を除く (引用符の中は除かない)
pub fn strip_comment(l: &str) -> &str {
    let mut q: Option<char> = None;
    for (i, c) in l.char_indices() {
        match (q, c) {
            (None, '"' | '\'') => q = Some(c),
            (Some(x), _) if x == c => q = None,
            (None, '#') => return &l[..i],
            _ => {}
        }
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_semantics() {
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("PermitRootLogin", "no", "/a", 1);
        d.push("permitrootlogin", "yes", "/a", 2);
        let m = |k: &str| k.eq_ignore_ascii_case("PermitRootLogin");
        assert_eq!(d.effective(&m)[0].value, "no");
        d.semantics = Semantics::LastWins;
        assert_eq!(d.effective(&m)[0].value, "yes");
        d.semantics = Semantics::All;
        assert_eq!(d.effective(&m).len(), 2);
        d.semantics = Semantics::LastWins;
        d.multi = vec!["permitrootlogin".into()];
        assert_eq!(d.effective(&m).len(), 2);
    }

    #[test]
    fn comments() {
        assert_eq!(strip_comment("a b # c"), "a b ");
        assert_eq!(strip_comment("a '#x' # c"), "a '#x' ");
    }
}
