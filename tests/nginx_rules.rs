//! nginx の組み込みの規則を、実際の nginx.conf の断片 × 版で全件確かめる。
//! 1 件の規則を変えたら、ここの当たる例・当たらない例も直す (規則の根拠と同じく仕様の一部)

use confops::parse::{self, Kind};
use confops::rules::{self, Compiled, Ctx, Finding};

struct Case {
    name: &'static str,
    /// http の区画の中身。nginx.conf の http { } の中で conf.d/*.conf を include する
    http: &'static str,
    /// conf.d/ に置くファイル (名前, 本文)
    dropins: &'static [(&'static str, &'static str)],
    version: Option<&'static str>,
    candidate: Option<&'static str>,
    previous: Option<&'static str>,
    /// 当たる (規則, 種類, 重大度)。ここに書いた規則の検出がこれと同じになること (他の規則の検出は見ない)
    expect: &'static [(&'static str, &'static str, &'static str)],
    /// この規則は当たらないこと
    none: &'static [&'static str],
}

const PROXY_HTTPS: &str =
    "server {\n  listen 443 ssl;\n  location / {\n    proxy_pass https://app.internal:8443;\n  }\n}\n";
const PROXY_HTTP: &str = "upstream app {\n  server 127.0.0.1:8080;\n}\nserver {\n  listen 80;\n  location / {\n    proxy_pass http://app;\n  }\n}\n";

const CASES: &[Case] = &[
    Case {
        name: "ssl on; は 1.15.0 から非推奨",
        http: "server {\n  listen 443;\n  ssl on;\n}\n",
        dropins: &[],
        version: Some("1.18.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-SSL-DIRECTIVE", "deprecated", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "ssl on; は次の更新 (1.25.1 以降) で削除される",
        http: "server {\n  listen 443;\n  ssl on;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: Some("1.26.3"),
        previous: None,
        expect: &[("NGINX-SSL-DIRECTIVE", "upcoming-removed", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "ssl on; は 1.25.1 から読み込めない",
        http: "server {\n  listen 443;\n  ssl on;\n}\n",
        dropins: &[],
        version: Some("1.26.3"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-SSL-DIRECTIVE", "removed", "HIGH")],
        none: &[],
    },
    Case {
        name: "ssl off; は見ない",
        http: "server {\n  listen 80;\n  ssl off;\n}\n",
        dropins: &[],
        version: Some("1.18.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-SSL-DIRECTIVE"],
    },
    Case {
        name: "listen ... http2 は 1.25.1 から非推奨",
        http: "server {\n  listen 443 ssl http2;\n}\n",
        dropins: &[],
        version: Some("1.26.3"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-LISTEN-HTTP2", "deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "http2 on; は非推奨ではない",
        http: "server {\n  listen 443 ssl;\n  http2 on;\n}\n",
        dropins: &[],
        version: Some("1.26.3"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-LISTEN-HTTP2"],
    },
    Case {
        name: "server_tokens 未設定は on",
        http: "",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-SERVER-TOKENS", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "server_tokens build も版を出す",
        http: "server_tokens build;\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-SERVER-TOKENS", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "server_tokens off; なら当たらない (conf.d で書いても)",
        http: "",
        dropins: &[("tokens.conf", "server_tokens off;\n")],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-SERVER-TOKENS"],
    },
    Case {
        name: "autoindex on;",
        http: "server {\n  listen 80;\n  location /files/ {\n    autoindex on;\n  }\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-AUTOINDEX", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "autoindex 未設定は off",
        http: "server {\n  listen 80;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-AUTOINDEX"],
    },
    Case {
        name: "merge_slashes off;",
        http: "server {\n  listen 80;\n  merge_slashes off;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-MERGE-SLASHES", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "merge_slashes 未設定は on",
        http: "server {\n  listen 80;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-MERGE-SLASHES"],
    },
    Case {
        name: "ssl_early_data on;",
        http: "server {\n  listen 443 ssl;\n  ssl_early_data on;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-SSL-EARLY-DATA", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "ssl_early_data 未設定は off",
        http: "server {\n  listen 443 ssl;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-SSL-EARLY-DATA"],
    },
    Case {
        name: "HTTPS の上流で proxy_ssl_verify 未設定は off",
        http: PROXY_HTTPS,
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-PROXY-SSL-VERIFY", "insecure", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "HTTPS の上流で proxy_ssl_verify on; なら当たらない",
        http: "proxy_ssl_verify on;\nproxy_ssl_trusted_certificate /etc/nginx/upstream-ca.pem;\n",
        dropins: &[("app.conf", PROXY_HTTPS)],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-PROXY-SSL-VERIFY"],
    },
    Case {
        name: "HTTP の上流には proxy_ssl_verify を求めない",
        http: PROXY_HTTP,
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-PROXY-SSL-VERIFY"],
    },
    Case {
        name: "proxy_http_version と upstream の keepalive は 1.29.7 で既定が変わる (更新の前)",
        http: PROXY_HTTP,
        dropins: &[],
        version: Some("1.28.0"),
        candidate: Some("1.30.0"),
        previous: None,
        expect: &[
            ("NGINX-PROXY-HTTP-VERSION", "upcoming-default", "LOW"),
            ("NGINX-UPSTREAM-KEEPALIVE", "upcoming-default", "LOW"),
        ],
        none: &[],
    },
    Case {
        name: "proxy_http_version と upstream の keepalive は 1.29.7 で既定が変わった (更新の後)",
        http: PROXY_HTTP,
        dropins: &[],
        version: Some("1.30.0"),
        candidate: None,
        previous: Some("1.28.0"),
        expect: &[
            ("NGINX-PROXY-HTTP-VERSION", "default-changed", "LOW"),
            ("NGINX-UPSTREAM-KEEPALIVE", "default-changed", "LOW"),
        ],
        none: &[],
    },
    Case {
        name: "proxy_http_version と keepalive を明示していれば既定の変化は関係しない",
        http: "proxy_http_version 1.1;\n",
        dropins: &[(
            "app.conf",
            "upstream app {\n  server 127.0.0.1:8080;\n  keepalive 16;\n}\nserver {\n  location / {\n    proxy_pass http://app;\n  }\n}\n",
        )],
        version: Some("1.28.0"),
        candidate: Some("1.30.0"),
        previous: None,
        expect: &[],
        none: &["NGINX-PROXY-HTTP-VERSION", "NGINX-UPSTREAM-KEEPALIVE"],
    },
    Case {
        name: "proxy_pass も upstream もなければ既定の変化は知らせない",
        http: "server {\n  listen 80;\n  root /var/www/html;\n}\n",
        dropins: &[],
        version: Some("1.28.0"),
        candidate: Some("1.30.0"),
        previous: None,
        expect: &[],
        none: &["NGINX-PROXY-HTTP-VERSION", "NGINX-UPSTREAM-KEEPALIVE"],
    },
    Case {
        name: "http2_push と http2_push_preload は 1.25.1 から効かない",
        http: "server {\n  listen 443 ssl;\n  http2_push /style.css;\n  http2_push_preload on;\n}\n",
        dropins: &[],
        version: Some("1.26.3"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-HTTP2-PUSH", "deprecated", "LOW"), ("NGINX-HTTP2-PUSH", "deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "http2_push は 1.25.1 より前なら知らせず、更新の前に知らせる",
        http: "server {\n  listen 443 ssl http2;\n  http2_push /style.css;\n}\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: Some("1.26.3"),
        previous: None,
        expect: &[("NGINX-HTTP2-PUSH", "upcoming-deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "http2_idle_timeout などは 1.19.7 から効かない",
        http: "http2_idle_timeout 5m;\nhttp2_max_header_size 32k;\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[("NGINX-HTTP2-OBSOLETE", "deprecated", "LOW"), ("NGINX-HTTP2-OBSOLETE", "deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "http2_chunk_size は今も使える",
        http: "http2_chunk_size 16k;\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: None,
        previous: None,
        expect: &[],
        none: &["NGINX-HTTP2-OBSOLETE", "NGINX-HTTP2-PUSH"],
    },
    Case {
        name: "TLS の版と暗号スイートは見ない (cbomops が見る)",
        http: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers HIGH:!aNULL:RC4;\nssl_prefer_server_ciphers off;\n",
        dropins: &[],
        version: Some("1.24.0"),
        candidate: Some("1.28.0"),
        previous: None,
        expect: &[],
        none: &[],
    },
];

/// cbomops が見る暗号の方式の鍵 (ADR 0008)。confops の規則はこれを見ない
const CRYPTO_KEYS: &[&str] =
    &["ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_dhparam", "ssl_conf_command"];

fn eval(rs: &[Compiled], c: &Case) -> Vec<Finding> {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("nginx");
    std::fs::create_dir_all(dir.join("conf.d")).unwrap();
    let main = dir.join("nginx.conf");
    let conf_d = dir.join("conf.d").join("*.conf");
    std::fs::write(
        &main,
        format!("user www-data;\nevents {{\n}}\nhttp {{\ninclude {};\n{}}}\n", conf_d.display(), c.http),
    )
    .unwrap();
    for (n, b) in c.dropins {
        std::fs::write(dir.join("conf.d").join(n), b).unwrap();
    }
    let main = main.to_string_lossy().into_owned();
    let doc = parse::parse(Kind::Nginx, &main);
    assert!(doc.unreadable.is_empty(), "{}: {:?}", c.name, doc.unreadable);
    let instance = format!("nginx:{main}");
    let ctx = Ctx {
        doc: &doc,
        main: &main,
        instance: &instance,
        version: c.version,
        candidate: c.candidate,
        previous: c.previous,
    };
    rs.iter().filter(|r| r.rule.software == "nginx").flat_map(|r| r.eval(&ctx)).collect()
}

#[test]
fn nginx_rule_cases() {
    let rs = rules::load(&[], &[]).unwrap();
    let mut failed = vec![];
    for c in CASES {
        let all = eval(&rs, c);
        for f in &all {
            if CRYPTO_KEYS.iter().any(|k| f.key.eq_ignore_ascii_case(k)) {
                failed.push(format!("{}: 暗号の方式の鍵 {} を見ている ({})", c.name, f.key, f.rule));
            }
        }
        let named: Vec<&str> = c.expect.iter().map(|x| x.0).collect();
        let got: Vec<(String, String, String)> = all
            .iter()
            .filter(|f| named.contains(&f.rule.as_str()) || c.none.contains(&f.rule.as_str()))
            .map(|f| (f.rule.clone(), f.code.clone(), f.severity.clone()))
            .collect();
        let mut want: Vec<(String, String, String)> =
            c.expect.iter().map(|(r, k, s)| (r.to_string(), k.to_string(), s.to_string())).collect();
        let mut g = got.clone();
        g.sort();
        want.sort();
        if g != want {
            failed.push(format!("{}\n  want {want:?}\n  got  {g:?}", c.name));
        }
        for n in c.none {
            if got.iter().any(|x| x.0 == *n) {
                failed.push(format!("{}: {n} は当たらないはず", c.name));
            }
        }
    }
    assert!(failed.is_empty(), "\n{}", failed.join("\n"));
}

#[test]
fn nginx_rules_have_cases() {
    // 組み込みの nginx の規則は、どれも少なくとも 1 つの例で当たる
    let rs = rules::load(&[], &[]).unwrap();
    let hit: Vec<&str> = CASES.iter().flat_map(|c| c.expect.iter().map(|x| x.0)).collect();
    let missing: Vec<&str> = rs
        .iter()
        .filter(|r| r.rule.software == "nginx" && !hit.contains(&r.rule.id.as_str()))
        .map(|r| r.rule.id.as_str())
        .collect();
    assert!(missing.is_empty(), "例のない規則: {missing:?}");
}

#[test]
fn nginx_rules_do_not_look_at_crypto_keys() {
    let rs = rules::load(&[], &[]).unwrap();
    for r in rs.iter().filter(|r| r.rule.software == "nginx") {
        for k in CRYPTO_KEYS {
            assert!(!r.key_matches(k), "{} が暗号の方式の鍵 {k} を見ている (ADR 0008)", r.rule.id);
        }
    }
}
