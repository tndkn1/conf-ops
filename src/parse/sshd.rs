//! sshd_config。最初に現れた値が効く。Include を辿り、Match 以降 (そのファイルの残り) は全体の設定ではないので読まない。
//!
//! 読んだ値は、使えるときだけ `sshd -T` の実効値と照らし合わせる (`cross_check`、ADR 0009)。判定は読んだ値で行い、
//! 食い違いは警告に載せるだけにする

use super::{Doc, Semantics, dir_of, expand, strip_comment};
use crate::host::{hpath, unhpath};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

pub fn parse(main: &str) -> Doc {
    let mut d = Doc::new(Semantics::FirstWins);
    file(&hpath(main), &dir_of(main), &mut d, 0);
    d
}

fn file(p: &Path, base: &str, d: &mut Doc, depth: u32) {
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
        let (k, v) = split(l);
        if k.eq_ignore_ascii_case("Match") {
            break;
        }
        if k.eq_ignore_ascii_case("Include") {
            for pat in v.split_whitespace() {
                for f in expand(pat, base) {
                    file(&f, base, d, depth + 1);
                }
            }
            continue;
        }
        d.push(k, v.trim_matches('"'), &hp, n + 1);
    }
}

/// `Key value` と `Key=value` の両方
fn split(l: &str) -> (&str, &str) {
    let i = l.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(l.len());
    let rest = l[i..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    (&l[..i], rest)
}

/// sshd -T と照らし合わせる鍵 (小文字)。値が 1 つで、sshd -T の出し方が読める鍵だけにする
/// (Port・ListenAddress・HostKey など何度も書ける鍵や、暗号の一覧のように並べ方が変わる鍵は見ない)
const CROSS_CHECK: &[&str] = &[
    "permitrootlogin",
    "passwordauthentication",
    "permitemptypasswords",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "x11forwarding",
    "allowtcpforwarding",
    "usepam",
    "maxauthtries",
    "clientalivecountmax",
    "clientaliveinterval",
    "logingracetime",
];

/// 時間の鍵 (sshd -T は秒で出す)
const TIME_KEYS: &[&str] = &["clientaliveinterval", "logingracetime"];

/// 旧名 → sshd -T が出す名前
fn canonical(key: &str) -> String {
    let k = key.to_ascii_lowercase();
    match k.as_str() {
        "challengeresponseauthentication" | "skeyauthentication" => "kbdinteractiveauthentication".into(),
        _ => k,
    }
}

/// 旧名が新しい名前の別名になった版。これより前は別の設定で、互いに上書きしない (ADR 0013)
const ALIAS_SINCE: &str = "8.7";

/// その版の sshd が同じ設定として扱う鍵なら同じ名前 (小文字) を返す。版が分からなければ旧名を寄せない
pub fn setting_name(key: &str, version: Option<&str>) -> String {
    match version {
        Some(v) if crate::version::ge(v, ALIAS_SINCE) => canonical(key),
        _ => key.to_ascii_lowercase(),
    }
}

/// sshd_config(5) の時間の書き方 (`90`、`2m`、`1h30m`) → 秒
fn seconds(v: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut num = String::new();
    for c in v.trim().chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        let mul = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(mul)?)?;
    }
    if !num.is_empty() {
        total = total.checked_add(num.parse().ok()?)?;
    }
    Some(total)
}

/// 同じ意味の値を同じ文字列に揃える (大文字小文字、時間の単位、PermitRootLogin の旧名)。key は小文字
fn normalize(key: &str, v: &str) -> String {
    let v = v.trim().to_ascii_lowercase();
    if TIME_KEYS.contains(&key)
        && let Some(s) = seconds(&v)
    {
        return s.to_string();
    }
    if key == "permitrootlogin" && v == "without-password" {
        return "prohibit-password".into();
    }
    v
}

/// 2 つの値が sshd にとって同じ意味か (鍵は大文字小文字・旧名を問わない)
pub fn same_value(key: &str, a: &str, b: &str) -> bool {
    let k = canonical(key);
    normalize(&k, a) == normalize(&k, b)
}

/// 読んだ実効値と `sshd -T` の出力を比べ、食い違いを警告の文にする (I/O なし)
pub fn cross_check(doc: &Doc, sshd_t: &str) -> Vec<String> {
    let mut t: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for l in sshd_t.lines() {
        let (k, v) = split(l.trim());
        if !k.is_empty() {
            t.entry(k.to_ascii_lowercase()).or_insert_with(|| v.to_string());
        }
    }
    // 旧名を別の設定として持つ版 (8.7 より前) は、旧名も出す
    let separate = t.contains_key("challengeresponseauthentication");
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for s in doc.effective(&|k| CROSS_CHECK.contains(&canonical(k).as_str())) {
        let k = if separate { s.key.to_ascii_lowercase() } else { canonical(&s.key) };
        // 旧名と新しい名前の両方があれば、先に書いた方だけが効く
        if !seen.insert(k.clone()) {
            continue;
        }
        let Some(tv) = t.get(&k) else { continue };
        if normalize(&k, &s.value) != normalize(&k, tv) {
            out.push(format!(
                "OpenSSH: {} の `{} {}` と、sshd -T の実効値 `{}` が違う (読めていない Include・ディストリの既定・ビルドの違いを確かめる)",
                s.location(),
                s.key,
                s.value,
                tv
            ));
        }
    }
    out
}

// ------------------------------------------------------------------ ssh.socket (ADR 0012)
/// socket の食い違いを入れる鍵 (sshd_config の鍵ではない。規則 OPENSSH-SOCKET-PORT が見る)
pub const SOCKET_KEY: &str = "ssh.socket";

/// 待ち受けのポートと、そのうち全てのアドレス (0.0.0.0 か ::) で待ち受けるもの
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listen {
    pub ports: BTreeSet<u16>,
    pub any: BTreeSet<u16>,
}

impl Listen {
    fn add(&mut self, port: u16, any: bool) {
        self.ports.insert(port);
        if any {
            self.any.insert(port);
        }
    }
}

/// sshd_config が求める待ち受け。sshd と同じく、ポートのない ListenAddress には全ての Port を当てる。
/// 読めないポートがあるときは None (推測で比べない)。IP アドレスとして読めない書き方 (名前など) は、
/// アドレスを絞っているか分からないので「全てのアドレス」とみなし、アドレスの違いを知らせない
pub fn wanted(doc: &Doc) -> Option<Listen> {
    let mut ports = BTreeSet::new();
    for s in doc.occurrences(&|k| k.eq_ignore_ascii_case("Port")) {
        ports.insert(port(&s.value)?);
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    let addrs = doc.occurrences(&|k| k.eq_ignore_ascii_case("ListenAddress"));
    if addrs.is_empty() {
        return Some(Listen { any: ports.clone(), ports });
    }
    let mut out = Listen::default();
    for s in addrs {
        // 後ろに `rdomain 名前` が付くことがある
        let a = s.value.split_whitespace().next()?;
        let (host, p) = match a.strip_prefix('[') {
            Some(rest) => rest.split_once(']').map(|(h, p)| (h, p.strip_prefix(':')))?,
            // `:` が 2 つ以上なら括弧のない IPv6 のアドレスで、ポートはない
            None if a.matches(':').count() == 1 => a.split_once(':').map(|(h, p)| (h, Some(p)))?,
            None => (a, None),
        };
        let any = host.parse::<IpAddr>().map_or(true, |ip| ip.is_unspecified());
        match p {
            Some(p) => out.add(port(p)?, any),
            None => ports.iter().for_each(|p| out.add(*p, any)),
        }
    }
    Some(out)
}

fn port(s: &str) -> Option<u16> {
    s.trim().parse().ok().filter(|p| *p != 0)
}

/// 動いている socket ユニットの (名前, systemd が読み込んでいる TCP の待ち受け)。
/// text は `systemctl show -p Id,ActiveState,Listen` の出力 (ユニットごとに空行で区切られる)
pub fn active_sockets(text: &str) -> Vec<(String, Listen)> {
    let mut out: Vec<(String, Listen)> = vec![];
    for unit in text.split("\n\n") {
        let (mut id, mut active, mut listen) = ("", false, Listen::default());
        for l in unit.lines() {
            match l.split_once('=') {
                Some(("Id", v)) => id = v.trim(),
                Some(("ActiveState", v)) => active = v.trim() == "active",
                // `0.0.0.0:22 (Stream)`・`[::]:22 (Stream)`。UNIX ソケットと vsock は数えない
                Some(("Listen", v)) => {
                    if let Some(a) = v.trim().strip_suffix(" (Stream)")
                        && !a.starts_with(['/', '@'])
                        && !a.starts_with("vsock:")
                        && let Some((host, p)) = a.rsplit_once(':')
                        && let Some(p) = port(p)
                    {
                        let host = host.trim_start_matches('[').trim_end_matches(']');
                        listen.add(p, host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()));
                    }
                }
                _ => {}
            }
        }
        if active && !listen.ports.is_empty() && !out.iter().any(|o| o.0 == id) {
            out.push((id.to_string(), listen));
        }
    }
    out
}

/// /proc/net/tcp・tcp6 の中身から、待ち受けている (状態 0A) もの
pub fn listening(proc_net: &str) -> Listen {
    let mut out = Listen::default();
    for l in proc_net.lines() {
        let mut f = l.split_whitespace().skip(1);
        if let (Some(local), Some("0A")) = (f.next(), f.nth(1))
            && let Some((addr, p)) = local.rsplit_once(':')
            && let Ok(p) = u16::from_str_radix(p, 16)
        {
            out.add(p, addr.bytes().all(|b| b == b'0'));
        }
    }
    out
}

/// sshd_config・読み込み済みの socket・実際の待ち受けを比べ、食い違いを SOCKET_KEY の値として doc に足す (I/O なし)。
/// 値の先頭の「未反映」「再起動待ち」「アドレス未反映」「アドレス再起動待ち」を規則が見る。
/// アドレスは、絞ったつもりのポートが全てのアドレスで待ち受けているときだけ知らせる (ADR 0014)
pub fn check_socket(doc: &mut Doc, main: &str, sockets: &[(String, Listen)], listening: &Listen) {
    if sockets.is_empty() {
        return;
    }
    let Some(wanted) = wanted(doc) else { return };
    let mut loaded = Listen::default();
    for (_, l) in sockets {
        loaded.ports.extend(&l.ports);
        loaded.any.extend(&l.any);
    }
    let names = sockets.iter().map(|s| s.0.as_str()).collect::<Vec<_>>().join(", ");
    let missing = &loaded.ports - &listening.ports;
    let open = &loaded.any - &wanted.any;
    let still_open = &(&listening.any & &loaded.ports) - &loaded.any;
    let (value, address) = if wanted.ports != loaded.ports {
        (format!("未反映: sshd_config は {}、{names} は {}", list(&wanted.ports), list(&loaded.ports)), false)
    } else if !missing.is_empty() {
        (format!("再起動待ち: {names} の {} で待ち受けていない", list(&missing)), false)
    } else if !open.is_empty() {
        (format!("アドレス未反映: {names} は {} を全てのアドレスで待ち受ける設定", list(&open)), true)
    } else if !still_open.is_empty() {
        (format!("アドレス再起動待ち: {names} の {} を全てのアドレスで待ち受けたまま", list(&still_open)), true)
    } else {
        return;
    };
    let at = doc
        .occurrences(&|k| k.eq_ignore_ascii_case("ListenAddress") || (!address && k.eq_ignore_ascii_case("Port")))
        .first()
        .map(|s| (s.file.clone(), s.line));
    let (file, line) = at.unwrap_or((main.to_string(), 0));
    doc.push(SOCKET_KEY, &value, &file, line);
}

fn list(ports: &BTreeSet<u16>) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn include_first_wins_and_match() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(
            r.join("etc/ssh/sshd_config"),
            "Include sshd_config.d/*.conf\nPermitRootLogin yes # c\nKexAlgorithms=curve25519-sha256\nMatch User x\n  PasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(r.join("etc/ssh/sshd_config.d/50-local.conf"), "PermitRootLogin no\n").unwrap();
        let p = r.join("etc/ssh/sshd_config");
        let mut d = Doc::new(Semantics::FirstWins);
        file(&p, &format!("{}/etc/ssh", r.display()), &mut d, 0);
        let eff = d.effective(&|k| k.eq_ignore_ascii_case("permitrootlogin"));
        assert_eq!(eff[0].value, "no", "Include が先に読まれる");
        assert!(eff[0].file.ends_with("50-local.conf"));
        assert_eq!(d.effective(&|k| k == "KexAlgorithms")[0].value, "curve25519-sha256");
        assert!(!d.has("PasswordAuthentication"), "Match 以降は読まない");
    }

    fn doc(lines: &[(&str, &str)]) -> Doc {
        let mut d = Doc::new(Semantics::FirstWins);
        for (i, (k, v)) in lines.iter().enumerate() {
            d.push(k, v, "/etc/ssh/sshd_config", i + 1);
        }
        d
    }

    #[test]
    fn ports_from_config() {
        let p = |l: &[(&str, &str)]| wanted(&doc(l)).map(|s| s.ports.into_iter().collect::<Vec<_>>());
        assert_eq!(p(&[]), Some(vec![22]));
        assert_eq!(p(&[("Port", "2222"), ("port", "22")]), Some(vec![22, 2222]), "Port は何度も書ける");
        // Ubuntu 24.04 の sshd-socket-generator で同じ結果になることを確かめた組 (2222 と 2200)
        let l = [("Port", "2222"), ("ListenAddress", "127.0.0.1"), ("ListenAddress", "10.0.0.1:2200")];
        assert_eq!(p(&l), Some(vec![2200, 2222]));
        assert_eq!(p(&[("Port", "2222"), ("ListenAddress", "[::1]:2200")]), Some(vec![2200]));
        assert_eq!(p(&[("ListenAddress", "[::1]")]), Some(vec![22]));
        assert_eq!(p(&[("ListenAddress", "fe80::1")]), Some(vec![22]), "括弧のない IPv6 にポートはない");
        assert_eq!(p(&[("ListenAddress", "10.0.0.1:2200 rdomain vrf1")]), Some(vec![2200]));
        for bad in ["0", "65536", "x", ""] {
            assert_eq!(p(&[("Port", bad)]), None, "{bad:?}");
        }
    }

    #[test]
    fn any_address_from_config() {
        let any = |l: &[(&str, &str)]| wanted(&doc(l)).unwrap().any.into_iter().collect::<Vec<_>>();
        assert_eq!(any(&[]), [22], "ListenAddress がなければ全てのアドレス");
        assert_eq!(any(&[("ListenAddress", "0.0.0.0")]), [22]);
        assert_eq!(any(&[("ListenAddress", "::")]), [22]);
        assert_eq!(any(&[("ListenAddress", "[::]:2200"), ("ListenAddress", "10.0.0.1")]), [2200]);
        assert!(any(&[("ListenAddress", "127.0.0.1"), ("ListenAddress", "::1")]).is_empty());
        assert!(any(&[("ListenAddress", "10.0.0.1:2200 rdomain vrf1")]).is_empty());
        for unknown in ["localhost", "*", "host.example:22", "fe80::1%eth0"] {
            assert_eq!(any(&[("ListenAddress", unknown)]), [22], "{unknown}: 分からなければ絞っていないとみなす");
        }
    }

    fn listen(ports: &[u16], any: &[u16]) -> Listen {
        Listen { ports: ports.iter().copied().collect(), any: any.iter().copied().collect() }
    }

    #[test]
    fn systemctl_show_and_proc_net() {
        let t = "Id=ssh.socket\nActiveState=active\nListen=0.0.0.0:2222 (Stream)\nListen=[::]:2222 (Stream)\nListen=/run/x.sock (Stream)\n\nId=sshd.socket\nActiveState=inactive\n";
        assert_eq!(active_sockets(t), vec![("ssh.socket".to_string(), listen(&[2222], &[2222]))]);
        let some = "Id=ssh.socket\nActiveState=active\nListen=127.0.0.1:22 (Stream)\nListen=[::1]:22 (Stream)\nListen=[::]:80 (Stream)\n";
        assert_eq!(active_sockets(some)[0].1, listen(&[22, 80], &[80]));
        let off = "Id=ssh.socket\nActiveState=inactive\nListen=[::]:22 (Stream)\n";
        assert!(active_sockets(off).is_empty(), "動いていない socket は見ない");
        assert!(active_sockets("Id=ssh.socket\nActiveState=active\nListen=/run/a:22 (Stream)\n").is_empty());
        assert!(active_sockets("").is_empty());
        let n = "  sl  local_address rem_address   st tx_queue\n   0: 00000000:08AE 00000000:0000 0A 0:0\n   1: 0100007F:0016 0100007F:9999 01 0:0\n   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0:0\nこわれた行\n";
        assert_eq!(listening(n), listen(&[80, 2222], &[80, 2222]), "接続済み (01) は数えない");
        let lo = "   0: 0100007F:0016 00000000:0000 0A 0:0\n   1: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 0:0\n";
        assert_eq!(listening(lo), listen(&[22], &[]));
    }

    #[test]
    fn socket_mismatch_location() {
        let s = [("ssh.socket".to_string(), listen(&[2200], &[2200]))];
        let mut d = doc(&[("UsePAM", "yes"), ("Port", "2222")]);
        check_socket(&mut d, "/etc/ssh/sshd_config", &s, &listen(&[2200], &[2200]));
        let x = d.settings.last().unwrap();
        assert_eq!((x.key.as_str(), x.line), (SOCKET_KEY, 2), "Port の行を示す");
        assert_eq!(x.value, "未反映: sshd_config は 2222、ssh.socket は 2200");
        let mut d = doc(&[]);
        check_socket(&mut d, "/etc/ssh/sshd_config", &s, &listen(&[2200], &[2200]));
        assert_eq!(d.settings[0].location(), "/etc/ssh/sshd_config (未設定)");
    }

    #[test]
    fn same_values() {
        assert!(same_value("LoginGraceTime", "2m", "120"));
        assert!(!same_value("LoginGraceTime", "2m", "121"));
        assert!(same_value("PermitRootLogin", "without-password", "prohibit-password"));
        assert!(same_value("PasswordAuthentication", "No", "no"));
        assert!(!same_value("PasswordAuthentication", "no", "yes"));
    }

    #[test]
    fn time_values() {
        assert_eq!(seconds("120"), Some(120));
        assert_eq!(seconds("2m"), Some(120));
        assert_eq!(seconds("1h30m"), Some(5400));
        assert_eq!(seconds("0"), Some(0));
        assert_eq!(seconds("x"), None);
    }

    #[test]
    fn cross_check_with_sshd_t() {
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("PasswordAuthentication", "no", "/etc/ssh/sshd_config", 57);
        d.push("LoginGraceTime", "2m", "/etc/ssh/sshd_config", 10);
        d.push("PermitRootLogin", "without-password", "/etc/ssh/sshd_config", 11);
        d.push("ChallengeResponseAuthentication", "no", "/etc/ssh/sshd_config", 12);
        d.push("Port", "2222", "/etc/ssh/sshd_config", 13);
        // 10.4 から sshd -G は大文字小文字を混ぜて出す。どちらでも読めるようにする
        let t = "port 22\npasswordauthentication yes\nLoginGraceTime 120\npermitrootlogin prohibit-password\nkbdinteractiveauthentication no\n";
        let w = cross_check(&d, t);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("/etc/ssh/sshd_config:57") && w[0].contains("`yes`"), "{}", w[0]);
        assert!(cross_check(&d, "").is_empty(), "sshd -T にない鍵は比べない");
    }

    #[test]
    fn cross_check_aliases() {
        // 9.9 (Rocky 9): 旧名と新しい名前は同じ設定で、先に書いた方だけを比べる
        let d = doc(&[("KbdInteractiveAuthentication", "no"), ("ChallengeResponseAuthentication", "yes")]);
        assert!(cross_check(&d, "kbdinteractiveauthentication no\n").is_empty(), "効かない旧名は比べない");
        let d = doc(&[("SkeyAuthentication", "yes"), ("KbdInteractiveAuthentication", "no")]);
        assert!(cross_check(&d, "kbdinteractiveauthentication yes\n").is_empty());
        assert_eq!(cross_check(&d, "kbdinteractiveauthentication no\n").len(), 1);
        // 8.0 (Rocky 8): 別の設定で、sshd -T は両方を出す
        let d = doc(&[("ChallengeResponseAuthentication", "no"), ("KbdInteractiveAuthentication", "yes")]);
        let t = "kbdinteractiveauthentication yes\nchallengeresponseauthentication no\n";
        assert!(cross_check(&d, t).is_empty(), "{:?}", cross_check(&d, t));
    }
}
