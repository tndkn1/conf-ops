//! nginx.conf。`名前 引数...;` と `名前 引数 { ... }` を読み、include を辿る。文脈 (http / server / location) ごとに
//! 効くので全ての出現を見る (Semantics::All)

use super::{Doc, Semantics, dir_of, expand};
use crate::host::{hpath, unhpath};
use std::path::Path;

pub fn parse(main: &str) -> Doc {
    let mut d = Doc::new(Semantics::All);
    file(&hpath(main), &dir_of(main), &mut d, 0);
    d
}

/// 字句: (語, 行) と区切り (`;` `{` `}`)
#[derive(Debug, PartialEq)]
enum Tok {
    Word(String, usize),
    Semi,
    Open,
    Close,
}

fn lex(text: &str) -> Vec<Tok> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut start = 1;
    let mut line = 1;
    let mut chars = text.chars().peekable();
    let flush = |cur: &mut String, out: &mut Vec<Tok>, start: usize| {
        if !cur.is_empty() {
            out.push(Tok::Word(std::mem::take(cur), start));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\n' => {
                flush(&mut cur, &mut out, start);
                line += 1;
            }
            c if c.is_whitespace() => flush(&mut cur, &mut out, start),
            '#' if cur.is_empty() => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        line += 1;
                        break;
                    }
                }
            }
            '"' | '\'' if cur.is_empty() => {
                start = line;
                let q = c;
                let mut esc = false;
                for c in chars.by_ref() {
                    if c == '\n' {
                        line += 1;
                    }
                    if esc {
                        cur.push(c);
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == q {
                        break;
                    } else {
                        cur.push(c);
                    }
                }
                out.push(Tok::Word(std::mem::take(&mut cur), start));
            }
            ';' | '{' | '}' => {
                flush(&mut cur, &mut out, start);
                out.push(match c {
                    ';' => Tok::Semi,
                    '{' => Tok::Open,
                    _ => Tok::Close,
                });
            }
            _ => {
                if cur.is_empty() {
                    start = line;
                }
                cur.push(c);
            }
        }
    }
    flush(&mut cur, &mut out, start);
    out
}

fn file(p: &Path, base: &str, d: &mut Doc, depth: u32) {
    if depth > super::MAX_DEPTH {
        return;
    }
    let Some(text) = d.read(p) else { return };
    let hp = unhpath(p);
    let mut words: Vec<(String, usize)> = vec![];
    for t in lex(&text) {
        match t {
            Tok::Word(w, l) => words.push((w, l)),
            Tok::Semi | Tok::Open => {
                if let Some(((name, line), args)) = words.split_first() {
                    let v = args.iter().map(|(w, _)| w.as_str()).collect::<Vec<_>>().join(" ");
                    if name == "include" {
                        for (pat, _) in args {
                            for f in expand(pat, base) {
                                file(&f, base, d, depth + 1);
                            }
                        }
                    } else {
                        d.push(name, &v, &hp, *line);
                    }
                }
                words.clear();
            }
            Tok::Close => words.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_and_include() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("conf.d")).unwrap();
        std::fs::write(
            r.join("nginx.conf"),
            "user www-data; # c\nhttp {\n  include conf.d/*.conf;\n  server_tokens off;\n  server {\n    listen 443 ssl http2;\n    ssl on;\n    add_header X-A \"a; b\";\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(r.join("conf.d/a.conf"), "ssl_protocols TLSv1 TLSv1.2;\n").unwrap();
        let mut d = Doc::new(Semantics::All);
        file(&r.join("nginx.conf"), &r.display().to_string(), &mut d, 0);
        let get = |k: &str| d.settings.iter().find(|s| s.key == k).map(|s| (s.value.clone(), s.line));
        assert_eq!(get("listen"), Some(("443 ssl http2".into(), 6)));
        assert_eq!(get("ssl"), Some(("on".into(), 7)));
        assert_eq!(get("add_header"), Some(("X-A a; b".into(), 8)));
        assert_eq!(get("ssl_protocols"), Some(("TLSv1 TLSv1.2".into(), 1)));
        assert_eq!(get("server_tokens"), Some(("off".into(), 4)));
        assert_eq!(d.files.len(), 2);
    }
}
