//! Apache httpd。`Directive args` の行を読み、Include / IncludeOptional を ServerRoot から辿る。
//! `<VirtualHost>` などの区画ごとに効くので全ての出現を見る (Semantics::All)。区画の開閉の行は記録しない

use super::{Doc, Semantics, dir_of, expand, strip_comment};
use crate::host::{hpath, unhpath};
use std::path::Path;

pub fn parse(main: &str) -> Doc {
    let mut d = Doc::new(Semantics::All);
    // Debian は /etc/apache2/apache2.conf、RHEL は /etc/httpd/conf/httpd.conf (ServerRoot "/etc/httpd")
    let dir = dir_of(main);
    let mut root = if dir.ends_with("/conf") { dir_of(&dir) } else { dir };
    file(&hpath(main), &mut root, &mut d, 0);
    d
}

fn file(p: &Path, root: &mut String, d: &mut Doc, depth: u32) {
    if depth > super::MAX_DEPTH {
        return;
    }
    let Some(text) = d.read(p) else { return };
    let hp = unhpath(p);
    let mut buf = String::new();
    let mut start = 0;
    for (n, raw) in text.lines().enumerate() {
        if buf.is_empty() {
            start = n + 1;
        }
        // 行末の \ で次の行に続く
        if let Some(x) = raw.strip_suffix('\\') {
            buf.push_str(x);
            buf.push(' ');
            continue;
        }
        buf.push_str(raw);
        let line = std::mem::take(&mut buf);
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('<') {
            continue;
        }
        let l = strip_comment(l).trim();
        let (k, v) = l.split_once(char::is_whitespace).map(|(a, b)| (a, b.trim())).unwrap_or((l, ""));
        if k.eq_ignore_ascii_case("ServerRoot") {
            *root = v.trim_matches('"').to_string();
        }
        if k.eq_ignore_ascii_case("Include") || k.eq_ignore_ascii_case("IncludeOptional") {
            for f in expand(v, root) {
                if f.is_dir() {
                    let mut v: Vec<_> =
                        std::fs::read_dir(&f).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
                    v.sort();
                    for x in v {
                        file(&x, root, d, depth + 1);
                    }
                } else {
                    file(&f, root, d, depth + 1);
                }
            }
            continue;
        }
        d.push(k, &v.split_whitespace().collect::<Vec<_>>().join(" "), &hp, start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_include_and_sections() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("conf.d")).unwrap();
        std::fs::write(
            r.join("httpd.conf"),
            "ServerTokens OS\nIncludeOptional conf.d/*.conf\n<Directory /x>\n  Order allow,deny\n  Allow from all\n</Directory>\n",
        )
        .unwrap();
        std::fs::write(
            r.join("conf.d/ssl.conf"),
            "<VirtualHost *:443>\nSSLProtocol all \\\n  -SSLv3\n</VirtualHost>\n",
        )
        .unwrap();
        let mut d = Doc::new(Semantics::All);
        let mut root = r.display().to_string();
        file(&r.join("httpd.conf"), &mut root, &mut d, 0);
        let keys: Vec<_> = d.settings.iter().map(|s| (s.key.as_str(), s.value.as_str(), s.line)).collect();
        assert!(keys.contains(&("ServerTokens", "OS", 1)));
        assert!(keys.contains(&("Order", "allow,deny", 4)));
        assert!(keys.contains(&("SSLProtocol", "all -SSLv3", 2)), "{keys:?}");
    }
}
