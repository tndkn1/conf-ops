//! OpenSSH の組み込みの規則を、実際の sshd_config の断片 × 版で全件確かめる。
//! 1 件の規則を変えたら、ここの当たる例・当たらない例も直す (規則の根拠と同じく仕様の一部)

use confops::parse::{self, Kind};
use confops::rules::{self, Compiled, Ctx, Finding};

struct Case {
    name: &'static str,
    /// sshd_config の本文。先頭で sshd_config.d/*.conf を Include する
    main: &'static str,
    /// sshd_config.d/ に置くファイル (名前, 本文)
    dropins: &'static [(&'static str, &'static str)],
    version: Option<&'static str>,
    candidate: Option<&'static str>,
    /// 当たる (規則, 種類, 重大度)。ここに書いた規則の検出がこれと同じになること (他の規則の検出は見ない)
    expect: &'static [(&'static str, &'static str, &'static str)],
    /// この規則は当たらないこと
    none: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        name: "PermitRootLogin yes を明示",
        main: "PermitRootLogin yes\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-PERMITROOTLOGIN", "insecure", "HIGH")],
        none: &["OPENSSH-PERMITROOTLOGIN-WITHOUT-PASSWORD"],
    },
    Case {
        name: "PermitRootLogin 未設定は 7.0 から prohibit-password",
        main: "",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-PERMITROOTLOGIN"],
    },
    Case {
        name: "PermitRootLogin without-password は旧名",
        main: "PermitRootLogin without-password\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-PERMITROOTLOGIN-WITHOUT-PASSWORD", "deprecated", "LOW")],
        none: &["OPENSSH-PERMITROOTLOGIN"],
    },
    Case {
        name: "PermitEmptyPasswords yes",
        main: "PermitEmptyPasswords yes\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-PERMITEMPTYPASSWORDS", "insecure", "HIGH")],
        none: &[],
    },
    Case {
        name: "ChallengeResponseAuthentication は 8.7 から旧名",
        main: "ChallengeResponseAuthentication no\n",
        dropins: &[],
        version: Some("8.9p1"),
        candidate: None,
        expect: &[("OPENSSH-CHALLENGERESPONSE", "deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "ChallengeResponseAuthentication は 8.7 より前なら知らせず、更新の前に知らせる",
        main: "ChallengeResponseAuthentication no\n",
        dropins: &[],
        version: Some("8.4p1"),
        candidate: Some("8.9p1"),
        expect: &[("OPENSSH-CHALLENGERESPONSE", "upcoming-deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "PubkeyAcceptedKeyTypes と HostbasedAcceptedKeyTypes は 8.5 から旧名",
        main: "PubkeyAcceptedKeyTypes +ssh-ed25519\nHostbasedAcceptedKeyTypes +ssh-ed25519\n",
        dropins: &[],
        version: Some("9.0p1"),
        candidate: None,
        expect: &[
            ("OPENSSH-PUBKEYACCEPTEDKEYTYPES", "deprecated", "LOW"),
            ("OPENSSH-HOSTBASEDACCEPTEDKEYTYPES", "deprecated", "LOW"),
        ],
        none: &[],
    },
    Case {
        name: "UseLogin と UsePrivilegeSeparation は書いても効かない",
        main: "UseLogin yes\nUsePrivilegeSeparation no\n",
        dropins: &[],
        version: Some("8.0p1"),
        candidate: None,
        expect: &[("OPENSSH-USELOGIN", "deprecated", "MEDIUM"), ("OPENSSH-USEPRIVSEP", "deprecated", "LOW")],
        none: &[],
    },
    Case {
        name: "ClientAliveCountMax 0 は 8.2 から切断しない",
        main: "ClientAliveInterval 300\nClientAliveCountMax 0\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-CLIENTALIVECOUNTMAX-ZERO", "insecure", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "ClientAliveCountMax 0 は 8.2 より前なら意味どおり。更新の前に知らせる",
        main: "ClientAliveInterval 300\nClientAliveCountMax 0\n",
        dropins: &[],
        version: Some("8.0p1"),
        candidate: Some("8.4p1"),
        expect: &[("OPENSSH-CLIENTALIVECOUNTMAX-ZERO", "upcoming-insecure", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "ClientAliveInterval 0 なら ClientAliveCountMax 0 は関係しない",
        main: "ClientAliveInterval 0\nClientAliveCountMax 0\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-CLIENTALIVECOUNTMAX-ZERO"],
    },
    Case {
        name: "drop-in が sshd_config の PasswordAuthentication を上書き (Ubuntu の cloud-init の例)",
        main: "PasswordAuthentication no\n",
        dropins: &[("50-cloud-init.conf", "PasswordAuthentication yes\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN-AUTH", "overridden", "HIGH"), ("OPENSSH-PASSWORDAUTH", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "drop-in と同じ値なら上書きではない",
        main: "PasswordAuthentication no\n",
        dropins: &[("50-local.conf", "PasswordAuthentication no\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-OVERRIDDEN-AUTH", "OPENSSH-PASSWORDAUTH"],
    },
    Case {
        name: "同じ意味の値 (2m と 120) は上書きではない",
        main: "LoginGraceTime 120\n",
        dropins: &[("10-a.conf", "LoginGraceTime 2m\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-OVERRIDDEN"],
    },
    Case {
        name: "違う値 (2m と 121) は上書き",
        main: "LoginGraceTime 121\n",
        dropins: &[("10-a.conf", "LoginGraceTime 2m\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN", "overridden", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "without-password と prohibit-password は同じ意味",
        main: "PermitRootLogin prohibit-password\n",
        dropins: &[("10-a.conf", "PermitRootLogin without-password\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-PERMITROOTLOGIN-WITHOUT-PASSWORD", "deprecated", "LOW")],
        none: &["OPENSSH-OVERRIDDEN-AUTH"],
    },
    Case {
        name: "旧名の ChallengeResponseAuthentication が新しい名前を上書きする (8.7 から同じ設定)",
        main: "KbdInteractiveAuthentication no\n",
        dropins: &[("10-a.conf", "ChallengeResponseAuthentication yes\n")],
        version: Some("8.7p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN-AUTH", "overridden", "HIGH")],
        none: &[],
    },
    Case {
        name: "新しい名前が旧名を上書きする",
        main: "ChallengeResponseAuthentication no\n",
        dropins: &[("10-a.conf", "KbdInteractiveAuthentication yes\n")],
        version: Some("9.9p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN-AUTH", "overridden", "HIGH")],
        none: &[],
    },
    Case {
        name: "SkeyAuthentication も 8.7 から別名",
        main: "KbdInteractiveAuthentication no\n",
        dropins: &[("10-a.conf", "SkeyAuthentication yes\n")],
        version: Some("10.2p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN-AUTH", "overridden", "HIGH")],
        none: &[],
    },
    Case {
        name: "旧名と新しい名前が同じ値なら上書きではない",
        main: "KbdInteractiveAuthentication no\n",
        dropins: &[("10-a.conf", "ChallengeResponseAuthentication no\n")],
        version: Some("9.9p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-OVERRIDDEN-AUTH"],
    },
    Case {
        name: "8.7 より前は旧名と新しい名前が別の設定 (RHEL 8 の 8.0)",
        main: "KbdInteractiveAuthentication no\n",
        dropins: &[("10-a.conf", "ChallengeResponseAuthentication yes\n")],
        version: Some("8.0p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-OVERRIDDEN-AUTH"],
    },
    Case {
        name: "8.7 より前でも、旧名どうしの上書きは知らせる",
        main: "ChallengeResponseAuthentication no\n",
        dropins: &[("10-a.conf", "ChallengeResponseAuthentication yes\n")],
        version: Some("8.0p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN-AUTH", "overridden", "HIGH")],
        none: &[],
    },
    Case {
        name: "版が分からなければ旧名と新しい名前を同じ設定とみなさない",
        main: "KbdInteractiveAuthentication no\n",
        dropins: &[("10-a.conf", "ChallengeResponseAuthentication yes\n")],
        version: None,
        candidate: None,
        expect: &[],
        none: &["OPENSSH-OVERRIDDEN-AUTH"],
    },
    Case {
        name: "認証以外の上書きは MEDIUM",
        main: "X11Forwarding no\n",
        dropins: &[("10-a.conf", "X11Forwarding yes\n")],
        version: Some("9.6p1"),
        candidate: None,
        expect: &[("OPENSSH-OVERRIDDEN", "overridden", "MEDIUM"), ("OPENSSH-X11FORWARDING", "insecure", "LOW")],
        none: &[],
    },
    Case {
        name: "PerSourcePenalties no は 9.8 から既定の守りを切る",
        main: "PerSourcePenalties no\n",
        dropins: &[],
        version: Some("9.9p1"),
        candidate: None,
        expect: &[("OPENSSH-PERSOURCEPENALTIES", "insecure", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "PerSourcePenalties 未設定で 9.8 に上げると既定が変わる",
        main: "",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: Some("9.9p1"),
        expect: &[("OPENSSH-PERSOURCEPENALTIES", "upcoming-default", "LOW")],
        none: &[],
    },
    Case {
        name: "LoginGraceTime 0 は修正前の版なら暫定対策 (LOW)、更新したら消す (MEDIUM)",
        main: "LoginGraceTime 0\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: Some("10.0p1"),
        expect: &[
            ("OPENSSH-LOGINGRACETIME-ZERO", "insecure", "LOW"),
            ("OPENSSH-LOGINGRACETIME-ZERO", "upcoming-insecure", "MEDIUM"),
        ],
        none: &[],
    },
    Case {
        name: "LoginGraceTime 0 が修正済みの版に残っている",
        main: "LoginGraceTime 0s\n",
        dropins: &[],
        version: Some("9.8p1"),
        candidate: None,
        expect: &[("OPENSSH-LOGINGRACETIME-ZERO", "insecure", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "LoginGraceTime 30 は当たらない",
        main: "LoginGraceTime 30\n",
        dropins: &[],
        version: Some("9.8p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-LOGINGRACETIME-ZERO"],
    },
    Case {
        name: "DSA のホスト鍵は 10.0 で削除",
        main: "HostKey /etc/ssh/ssh_host_dsa_key\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: Some("10.0p1"),
        expect: &[("OPENSSH-DSA-HOSTKEY", "upcoming-removed", "MEDIUM")],
        none: &[],
    },
    Case {
        name: "DSA のホスト鍵が 10.0 で残っている",
        main: "HostKey /etc/ssh/ssh_host_dsa_key\n",
        dropins: &[],
        version: Some("10.0p1"),
        candidate: None,
        expect: &[("OPENSSH-DSA-HOSTKEY", "removed", "HIGH")],
        none: &[],
    },
    Case {
        name: "ECDSA のホスト鍵は DSA ではない (RHEL 8 の sshd_config の既定)",
        main: "HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
        dropins: &[],
        version: Some("8.0p1"),
        candidate: Some("10.0p1"),
        expect: &[],
        none: &["OPENSSH-DSA-HOSTKEY"],
    },
    Case {
        name: "ECDSA のホスト鍵は 10.0 でも削除ではない",
        main: "HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
        dropins: &[],
        version: Some("10.0p1"),
        candidate: None,
        expect: &[],
        none: &["OPENSSH-DSA-HOSTKEY"],
    },
    Case {
        name: "名前が dsa_key で始まる DSA のホスト鍵にも当たる",
        main: "HostKey dsa_key\n",
        dropins: &[],
        version: Some("10.0p1"),
        candidate: None,
        expect: &[("OPENSSH-DSA-HOSTKEY", "removed", "HIGH")],
        none: &[],
    },
    Case {
        name: "暗号の方式は cbomops が見るので confops は当てない (ADR 0008)",
        main: "Ciphers aes128-cbc,3des-cbc\nMACs hmac-md5\nKexAlgorithms diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-rsa\n",
        dropins: &[],
        version: Some("9.6p1"),
        candidate: Some("10.0p1"),
        expect: &[],
        none: &["OPENSSH-WEAK-CIPHERS", "OPENSSH-WEAK-MACS", "OPENSSH-WEAK-KEX", "OPENSSH-SSH-RSA-SHA1"],
    },
];

/// cbomops が見る暗号の方式の鍵 (ADR 0008)。confops の規則はこれを見ない
const CRYPTO_KEYS: &[&str] =
    &["Ciphers", "MACs", "KexAlgorithms", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "CASignatureAlgorithms"];

fn eval(rs: &[Compiled], c: &Case) -> Vec<Finding> {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("ssh");
    std::fs::create_dir_all(dir.join("sshd_config.d")).unwrap();
    let main = dir.join("sshd_config");
    std::fs::write(&main, format!("Include sshd_config.d/*.conf\n{}", c.main)).unwrap();
    for (n, b) in c.dropins {
        std::fs::write(dir.join("sshd_config.d").join(n), b).unwrap();
    }
    let main = main.to_string_lossy().into_owned();
    let doc = parse::parse(Kind::Sshd, &main);
    assert!(doc.unreadable.is_empty(), "{}: {:?}", c.name, doc.unreadable);
    let instance = format!("openssh:{main}");
    let ctx =
        Ctx { doc: &doc, main: &main, instance: &instance, version: c.version, candidate: c.candidate, previous: None };
    rs.iter().filter(|r| r.rule.software == "openssh").flat_map(|r| r.eval(&ctx)).collect()
}

#[test]
fn openssh_rule_cases() {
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

/// (名前, sshd_config, systemd が読み込んだポート (空なら socket は動いていない), 実際の待ち受け, 値の先頭 (空なら当たらない))。
type SocketCase = (&'static str, &'static str, &'static [u16], &'static [u16], &'static str);

/// 1〜3 は Ubuntu 24.04 で Port を 22 から 2222 に変えたときの、操作ごとの状態
const SOCKET_CASES: &[SocketCase] = &[
    ("Port を変えただけ", "Port 2222\n", &[22], &[22], "未反映"),
    ("daemon-reload だけ", "Port 2222\n", &[2222], &[22], "再起動待ち"),
    ("daemon-reload と再起動", "Port 2222\n", &[2222], &[2222], ""),
    ("既定のまま", "", &[22], &[22, 80], ""),
    ("手書きの drop-in が別のポート", "Port 22\n", &[2200], &[2200], "未反映"),
    ("ポートを足したが片方だけ", "Port 22\nPort 2222\n", &[22], &[22], "未反映"),
    ("ssh.service が直接待ち受けている", "Port 2222\n", &[], &[22], ""),
];

/// 全てのアドレスで待ち受けるポート
fn any(ports: &[u16]) -> parse::sshd::Listen {
    let ports: std::collections::BTreeSet<u16> = ports.iter().copied().collect();
    parse::sshd::Listen { any: ports.clone(), ports }
}

/// (名前, sshd_config, systemctl show の Listen, /proc/net/tcp の local_address, 値の先頭 (空なら当たらない))
type AddressCase = (&'static str, &'static str, &'static [&'static str], &'static [&'static str], &'static str);

const ANY: &[&str] = &["0.0.0.0:22", "[::]:22"];
const NET_ANY: &[&str] = &["00000000:0016", "00000000000000000000000000000000:0016"];
const LO: &str = "ListenAddress 127.0.0.1\n";

const ADDRESS_CASES: &[AddressCase] = &[
    ("ListenAddress を足しただけ", LO, ANY, NET_ANY, "アドレス未反映"),
    ("daemon-reload だけ", LO, &["127.0.0.1:22"], NET_ANY, "アドレス再起動待ち"),
    ("daemon-reload と再起動", LO, &["127.0.0.1:22"], &["0100007F:0016"], ""),
    ("絞っていない", "", ANY, NET_ANY, ""),
    // Ubuntu 24.04 のジェネレーターは 0.0.0.0 だけのとき何も出さず、IPv6 でも待ち受けたまま
    ("0.0.0.0 は絞ったとみなさない", "ListenAddress 0.0.0.0\n", ANY, NET_ANY, ""),
    ("名前は絞ったか分からない", "ListenAddress localhost\n", ANY, NET_ANY, ""),
    ("片方が全てのアドレス", "ListenAddress 127.0.0.1\nListenAddress ::\n", ANY, NET_ANY, ""),
    ("ssh.service が直接待ち受けている", LO, &[], NET_ANY, ""),
];

#[test]
fn openssh_socket_address_cases() {
    let rs = rules::load(&[], &[]).unwrap();
    for (name, conf, loaded, net, want) in ADDRESS_CASES {
        let t = tempfile::tempdir().unwrap();
        let main = t.path().join("sshd_config").to_string_lossy().into_owned();
        std::fs::write(&main, conf).unwrap();
        let mut doc = parse::parse(Kind::Sshd, &main);
        let state = if loaded.is_empty() { "inactive" } else { "active" };
        let units = format!(
            "Id=ssh.socket\nActiveState={state}\n{}",
            loaded.iter().map(|l| format!("Listen={l} (Stream)\n")).collect::<String>()
        );
        let net: String = net.iter().map(|a| format!("   0: {a} 00000000:0000 0A 0:0\n")).collect();
        parse::sshd::check_socket(&mut doc, &main, &parse::sshd::active_sockets(&units), &parse::sshd::listening(&net));
        let ctx = Ctx {
            doc: &doc,
            main: &main,
            instance: "openssh:x",
            version: Some("9.6p1"),
            candidate: Some("10.0p1"),
            previous: None,
        };
        let got: Vec<Finding> =
            rs.iter().filter(|r| r.rule.id.starts_with("OPENSSH-SOCKET-")).flat_map(|r| r.eval(&ctx)).collect();
        if want.is_empty() {
            assert!(got.is_empty(), "{name}: {got:?}");
        } else {
            assert_eq!(got.len(), 1, "{name}: {got:?}");
            let f = &got[0];
            assert_eq!(
                (f.rule.as_str(), f.code.as_str(), f.severity.as_str()),
                ("OPENSSH-SOCKET-ADDRESS", "insecure", "HIGH"),
                "{name}"
            );
            assert!(f.value.starts_with(want), "{name}: {}", f.value);
        }
    }
}

#[test]
fn openssh_socket_cases() {
    let rs = rules::load(&[], &[]).unwrap();
    for (name, conf, loaded, listening, want) in SOCKET_CASES {
        let t = tempfile::tempdir().unwrap();
        let main = t.path().join("sshd_config").to_string_lossy().into_owned();
        std::fs::write(&main, conf).unwrap();
        let mut doc = parse::parse(Kind::Sshd, &main);
        let sockets = match loaded.is_empty() {
            true => vec![],
            false => vec![("ssh.socket".to_string(), any(loaded))],
        };
        parse::sshd::check_socket(&mut doc, &main, &sockets, &any(listening));
        // 候補の版があっても 1 件だけ (次の版の知らせと重ねない)
        let ctx = Ctx {
            doc: &doc,
            main: &main,
            instance: "openssh:x",
            version: Some("9.6p1"),
            candidate: Some("10.0p1"),
            previous: None,
        };
        let got: Vec<Finding> =
            rs.iter().filter(|r| r.rule.id == "OPENSSH-SOCKET-PORT").flat_map(|r| r.eval(&ctx)).collect();
        if want.is_empty() {
            assert!(got.is_empty(), "{name}: {got:?}");
        } else {
            assert_eq!(got.len(), 1, "{name}: {got:?}");
            assert_eq!((got[0].code.as_str(), got[0].severity.as_str()), ("insecure", "MEDIUM"), "{name}");
            assert!(got[0].value.starts_with(want), "{name}: {}", got[0].value);
        }
    }
}

/// RHEL 系のユニット名は sshd.socket / sshd.service。ssh.* だけの文面では、書かれたとおりに実行しても直せない
#[test]
fn openssh_socket_texts_name_rhel_units() {
    let rs = rules::load(&[], &[]).unwrap();
    let mut seen = 0;
    for r in rs.iter().filter(|r| r.rule.id.starts_with("OPENSSH-SOCKET-")) {
        for i in &r.rule.insecure {
            seen += 1;
            let fix = i.fix.as_deref().expect("fix");
            assert!(fix.contains("sshd.socket"), "{}: {fix}", r.rule.id);
            for text in [i.detail.as_str(), fix] {
                for (deb, rhel) in [("ssh.socket", "sshd.socket"), ("ssh.service", "sshd.service")] {
                    assert!(!text.contains(deb) || text.contains(rhel), "{}: {rhel} がない: {text}", r.rule.id);
                }
            }
        }
    }
    assert_eq!(seen, 4);
}

#[test]
fn openssh_rules_have_cases() {
    // 組み込みの OpenSSH の規則は、どれも少なくとも 1 つの例で当たる
    let rs = rules::load(&[], &[]).unwrap();
    let mut hit: Vec<String> = CASES.iter().flat_map(|c| c.expect.iter().map(|x| x.0.to_string())).collect();
    hit.push("OPENSSH-SOCKET-PORT".into()); // openssh_socket_cases で見る
    hit.push("OPENSSH-SOCKET-ADDRESS".into()); // openssh_socket_address_cases で見る
    let missing: Vec<&str> = rs
        .iter()
        .filter(|r| r.rule.software == "openssh" && !hit.contains(&r.rule.id))
        .map(|r| r.rule.id.as_str())
        .collect();
    assert!(missing.is_empty(), "例のない規則: {missing:?}");
}
