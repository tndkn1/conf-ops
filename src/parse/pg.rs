//! PostgreSQL。postgresql.conf (最後の値が効く。include / include_if_exists / include_dir を辿る) と、
//! hba_file (既定は同じディレクトリの pg_hba.conf) の各行を鍵 `hba` として読む

use super::{Doc, Semantics, dir_of, expand, strip_comment};
use crate::host::{hpath, unhpath};
use std::path::Path;

pub fn parse(main: &str) -> Doc {
    let mut d = Doc::new(Semantics::LastWins);
    d.multi = vec!["hba".into()];
    conf(&hpath(main), &dir_of(main), &mut d, 0);
    let hba = d
        .effective(&|k| k.eq_ignore_ascii_case("hba_file"))
        .first()
        .map(|s| s.value.clone())
        .unwrap_or_else(|| format!("{}/pg_hba.conf", dir_of(main)));
    let hba = if hba.starts_with('/') { hba } else { format!("{}/{hba}", dir_of(main)) };
    hba_file(&hpath(&hba), &mut d);
    d
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        v[1..v.len() - 1].replace("''", "'")
    } else {
        v.into()
    }
}

fn conf(p: &Path, base: &str, d: &mut Doc, depth: u32) {
    if depth > super::MAX_DEPTH {
        return;
    }
    let Some(text) = d.read(p) else { return };
    let hp = unhpath(p);
    for (n, line) in text.lines().enumerate() {
        let l = strip_comment(line).trim();
        if l.is_empty() {
            continue;
        }
        let (k, v) = match l.split_once('=') {
            Some((k, v)) if !k.trim().contains(char::is_whitespace) => (k.trim(), v.trim()),
            _ => l.split_once(char::is_whitespace).map(|(a, b)| (a, b.trim())).unwrap_or((l, "")),
        };
        let v = unquote(v);
        match k.to_ascii_lowercase().as_str() {
            "include" | "include_if_exists" => {
                for f in expand(&v, base) {
                    conf(&f, &dir_of(&unhpath(&f)), d, depth + 1);
                }
            }
            "include_dir" => {
                for f in expand(&format!("{}/*.conf", v.trim_end_matches('/')), base) {
                    conf(&f, &dir_of(&unhpath(&f)), d, depth + 1);
                }
            }
            _ => d.push(&k.to_ascii_lowercase(), &v, &hp, n + 1),
        }
    }
}

fn hba_file(p: &Path, d: &mut Doc) {
    let Some(text) = d.read(p) else { return };
    let hp = unhpath(p);
    for (n, line) in text.lines().enumerate() {
        let l = strip_comment(line).trim();
        if l.is_empty() || l.starts_with("include") {
            continue;
        }
        d.push("hba", &l.split_whitespace().collect::<Vec<_>>().join(" "), &hp, n + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_and_hba() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("conf.d")).unwrap();
        std::fs::write(
            r.join("postgresql.conf"),
            "password_encryption = md5   # c\nlisten_addresses = '*'\ninclude_dir 'conf.d'\n",
        )
        .unwrap();
        std::fs::write(r.join("conf.d/z.conf"), "password_encryption = 'scram-sha-256'\n").unwrap();
        std::fs::write(r.join("pg_hba.conf"), "# c\nlocal all all peer\nhost  all all 0.0.0.0/0   trust\n").unwrap();
        let main = r.join("postgresql.conf").display().to_string();
        let mut d = Doc::new(Semantics::LastWins);
        d.multi = vec!["hba".into()];
        conf(Path::new(&main), &r.display().to_string(), &mut d, 0);
        hba_file(&r.join("pg_hba.conf"), &mut d);
        assert_eq!(d.effective(&|k| k == "password_encryption")[0].value, "scram-sha-256");
        assert_eq!(d.effective(&|k| k == "listen_addresses")[0].value, "*");
        let hba = d.effective(&|k| k == "hba");
        assert_eq!(hba.len(), 2);
        assert_eq!(hba[1].value, "host all all 0.0.0.0/0 trust");
        assert_eq!(hba[1].line, 3);
    }
}
