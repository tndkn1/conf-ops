//! MySQL の my.cnf。サーバの区画 ([mysqld] / [server] / [mysqld-8.0] など) だけを読み、`!include` / `!includedir` を辿る。
//! 鍵は小文字にし `-` を `_` に、`loose_` を外す。値のない鍵は ON。最後の値が効く

use super::{Doc, Semantics, dir_of, expand};
use crate::host::{hpath, unhpath};
use std::path::Path;

pub fn parse(main: &str) -> Doc {
    let mut d = Doc::new(Semantics::LastWins);
    file(&hpath(main), &dir_of(main), &mut d, 0);
    d
}

fn server_section(s: &str) -> bool {
    let s = s.trim().to_ascii_lowercase();
    s == "server" || s == "mysqld" || s.starts_with("mysqld-")
}

fn file(p: &Path, base: &str, d: &mut Doc, depth: u32) {
    if depth > super::MAX_DEPTH {
        return;
    }
    let Some(text) = d.read(p) else { return };
    let hp = unhpath(p);
    let mut on = false;
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(rest) = l.strip_prefix("!includedir") {
            let dir = rest.trim();
            for f in expand(&format!("{}/*.cnf", dir.trim_end_matches('/')), base) {
                file(&f, base, d, depth + 1);
            }
            continue;
        }
        if let Some(rest) = l.strip_prefix("!include") {
            for f in expand(rest.trim(), base) {
                file(&f, base, d, depth + 1);
            }
            continue;
        }
        if let Some(sec) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            on = server_section(sec);
            continue;
        }
        if !on {
            continue;
        }
        let l = l.split(" #").next().unwrap_or(l).trim();
        let (k, v) = l.split_once('=').map(|(a, b)| (a.trim(), b.trim())).unwrap_or((l, "ON"));
        let k = k.to_ascii_lowercase().replace('-', "_");
        let k = k.strip_prefix("loose_").unwrap_or(&k).to_string();
        let v = v.trim_matches(['"', '\'']);
        d.push(&k, v, &hp, n + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_and_includes() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("conf.d")).unwrap();
        std::fs::write(
            r.join("my.cnf"),
            "[client]\nport=3306\n[mysqld]\ndefault-authentication-plugin = mysql_native_password\nskip-name-resolve\n!includedir conf.d/\n",
        )
        .unwrap();
        std::fs::write(r.join("conf.d/z.cnf"), "[mysqld]\nlocal_infile=0\nloose-query_cache_size=0\n").unwrap();
        let mut d = Doc::new(Semantics::LastWins);
        file(&r.join("my.cnf"), &r.display().to_string(), &mut d, 0);
        let v = |k: &str| d.effective(&|x| x == k).first().map(|s| s.value.clone());
        assert_eq!(v("default_authentication_plugin").as_deref(), Some("mysql_native_password"));
        assert_eq!(v("skip_name_resolve").as_deref(), Some("ON"));
        assert_eq!(v("local_infile").as_deref(), Some("0"));
        assert_eq!(v("query_cache_size").as_deref(), Some("0"));
        assert_eq!(v("port"), None, "[client] は読まない");
    }
}
