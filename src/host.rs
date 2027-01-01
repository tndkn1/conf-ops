//! ホストの情報 (ホスト名、パッケージと次の版の候補) と、host_root の扱い、低負荷化

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static ROOT: OnceLock<String> = OnceLock::new();

/// 調べるホストのルート (コンテナでホストの / を /host にマウントしたとき /host)
pub fn set_root(r: &str) {
    let r = r.trim_end_matches('/');
    let _ = ROOT.set(if r.is_empty() { "/".into() } else { r.into() });
}

pub fn root() -> &'static str {
    ROOT.get().map(String::as_str).unwrap_or("/")
}

/// ホスト上のパス → このプロセスから見えるパス
pub fn hpath(p: &str) -> PathBuf {
    match root() {
        "/" => PathBuf::from(p),
        r => PathBuf::from(format!("{r}/{}", p.trim_start_matches('/'))),
    }
}

/// このプロセスから見えるパス → ホスト上のパス
pub fn unhpath(p: &Path) -> String {
    let s = p.to_string_lossy();
    match root() {
        "/" => s.into_owned(),
        r => match s.strip_prefix(r) {
            Some("") => "/".into(),
            Some(rest) if rest.starts_with('/') => rest.into(),
            _ => s.into_owned(),
        },
    }
}

pub fn hostname() -> String {
    for p in [hpath("/etc/hostname"), PathBuf::from("/proc/sys/kernel/hostname")] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim();
            if !s.is_empty() {
                return s.into();
            }
        }
    }
    "localhost".into()
}

/// os-release の PRETTY_NAME
pub fn os_name() -> String {
    for p in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Ok(s) = std::fs::read_to_string(hpath(p)) {
            for l in s.lines() {
                if let Some(v) = l.strip_prefix("PRETTY_NAME=") {
                    return v.trim_matches('"').into();
                }
            }
        }
    }
    String::new()
}

/// 自分 (と以後の子プロセス) の CPU / IO の優先度を下げる
pub fn lower_priority(nice: i32, ionice: &str) {
    // SAFETY: 自プロセスの属性を変えるだけ
    unsafe {
        if nice > 0 {
            libc::setpriority(libc::PRIO_PROCESS, 0, nice.min(19));
        }
        let class = match ionice {
            "idle" => 3,
            "best-effort" => 2,
            _ => return,
        };
        // ioprio_set(IOPRIO_WHO_PROCESS, 0, class << 13 | data)
        let prio = (class << 13) | if class == 2 { 7 } else { 0 };
        libc::syscall(libc::SYS_ioprio_set, 1, 0, prio);
    }
}

// ------------------------------------------------------------------ パッケージ
/// インストール済みのパッケージ (名前, 版)。dpkg か rpm のどちらか
pub fn packages() -> Result<(String, Vec<(String, String)>)> {
    let root = root();
    let dpkg_dir = hpath("/var/lib/dpkg/status");
    if dpkg_dir.exists() && which("dpkg-query").is_some() {
        let mut c = Command::new("dpkg-query");
        if root != "/" {
            c.arg(format!("--admindir={}", hpath("/var/lib/dpkg").display()));
        }
        c.args(["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"]);
        let out = c.output()?;
        if !out.status.success() {
            bail!("dpkg-query が失敗: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let list = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split('\t');
                let st = it.next()?;
                let (n, v) = (it.next()?, it.next()?);
                st.starts_with("ii").then(|| (n.to_string(), v.to_string()))
            })
            .collect();
        return Ok(("dpkg".into(), list));
    }
    let rpmdb = ["/var/lib/rpm", "/usr/lib/sysimage/rpm"].iter().any(|p| hpath(p).exists());
    if rpmdb && which("rpm").is_some() {
        let mut c = Command::new("rpm");
        if root != "/" {
            c.args(["--root", root]);
        }
        c.args(["-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"]);
        let out = c.output()?;
        if !out.status.success() {
            bail!("rpm が失敗: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let list = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (n, v) = l.split_once('\t')?;
                Some((n.to_string(), v.trim_start_matches("0:").to_string()))
            })
            .collect();
        return Ok(("rpm".into(), list));
    }
    bail!("dpkg / rpm のパッケージ DB が見つからない")
}

pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.exists().then_some(p);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| {
            use std::os::unix::fs::PermissionsExt;
            p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
        })
    })
}

// ------------------------------------------------------------------ sshd -T
/// `sshd -T -f main` の出力 (実効値)。使えないとき (host_root でホストを見ている・root でない・sshd がない) は None。
/// sshd は絶対パスで呼ぶ (相対だと re-exec の確認で止まる)。10 秒で打ち切る
pub fn sshd_t(main: &str) -> Option<Result<String>> {
    // SAFETY: geteuid は引数がなく失敗しない
    if root() != "/" || unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let sshd = ["/usr/sbin/sshd", "/usr/local/sbin/sshd"].iter().map(PathBuf::from).find(|p| p.is_file())?;
    Some(run_with_timeout(
        Command::new(sshd).args(["-T", "-f", main]).env("LC_ALL", "C"),
        std::time::Duration::from_secs(10),
    ))
}

// ------------------------------------------------------------------ ssh.socket
/// ssh.socket / sshd.socket の状態 (`systemctl show`) と /proc/net/tcp・tcp6 の中身。
/// host_root でホストを見ているときと、systemd で動いていないときは None
pub fn ssh_socket() -> Option<Result<(String, String)>> {
    if root() != "/" || !Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    let ctl = ["/usr/bin/systemctl", "/bin/systemctl"].iter().map(PathBuf::from).find(|p| p.is_file())?;
    let get = || {
        // 入っていないユニットは ActiveState=inactive と出て、失敗にはならない
        let units = run_with_timeout(
            Command::new(ctl)
                .args(["show", "--no-pager", "-p", "Id,ActiveState,Listen", "ssh.socket", "sshd.socket"])
                .env("LC_ALL", "C"),
            std::time::Duration::from_secs(10),
        )?;
        let mut net = std::fs::read_to_string("/proc/net/tcp")?;
        // IPv6 を切ったカーネルには tcp6 がない
        match std::fs::read_to_string("/proc/net/tcp6") {
            Ok(s) => net.push_str(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok((units, net))
    };
    Some(get())
}

/// 出力を読んで保持する上限 (これを超えた分は読み捨てる。子がパイプへの書き込みで止まらないように最後まで読む)
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// パイプを別のスレッドで最後まで読み、先頭の limit バイトだけを送る (受け手は時間を切って待てる)
fn drain<R: std::io::Read + Send + 'static>(mut r: R, limit: usize) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = vec![];
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = limit.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        // 受け手が時間切れで先に抜けていることがある
        let _ = tx.send(kept);
    });
    rx
}

/// 子プロセスを動かし、stdout と stderr を起動直後から並行して読む。limit を過ぎたら止めて失敗にする
fn run_with_timeout(c: &mut Command, limit: std::time::Duration) -> Result<String> {
    use std::process::Stdio;
    let mut child = c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let out = drain(child.stdout.take().expect("stdout は piped"), MAX_OUTPUT_BYTES);
    let err = drain(child.stderr.take().expect("stderr は piped"), MAX_OUTPUT_BYTES);
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            // 孫プロセスがパイプを持っていると読み終わらないので、読み手は待たない
            bail!("{} 秒で終わらなかった", limit.as_secs());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // 子が終わっても孫プロセスがパイプを持っていると読み終わらないので、残り時間だけ待つ
    let read = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(limit.saturating_sub(start.elapsed()))
            .map_err(|_| anyhow::anyhow!("出力の読み取りが {} 秒で終わらなかった", limit.as_secs()))
    };
    let stdout = read(out)?;
    let stderr = read(err)?;
    if !status.success() {
        let e = String::from_utf8_lossy(&stderr);
        bail!("{}", e.lines().next().unwrap_or("").trim());
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

#[cfg(test)]
mod run_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn output_larger_than_the_pipe() {
        // パイプの容量 (Linux は 64 KiB) を超える正常な出力でも止まらない。保持は上限まで
        let out = run_with_timeout(
            Command::new("sh").args(["-c", "head -c 2097152 /dev/zero | tr '\\0' a"]),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(out.len(), MAX_OUTPUT_BYTES);
        let err = run_with_timeout(
            Command::new("sh").args(["-c", "head -c 2097152 /dev/zero >&2; echo ok"]),
            Duration::from_secs(5),
        );
        assert_eq!(err.unwrap().trim(), "ok", "stderr が大きくても止まらない");
    }

    #[test]
    fn stuck_child_times_out_and_failures_report_stderr() {
        let t = std::time::Instant::now();
        let e = run_with_timeout(Command::new("sh").args(["-c", "exec sleep 30"]), Duration::from_millis(300));
        assert!(e.unwrap_err().to_string().contains("終わらなかった"));
        assert!(t.elapsed() < Duration::from_secs(5));
        let e = run_with_timeout(Command::new("sh").args(["-c", "echo bad >&2; exit 1"]), Duration::from_secs(5));
        assert_eq!(e.unwrap_err().to_string(), "bad");
    }

    #[test]
    fn grandchild_holding_the_pipe_times_out() {
        // 子はすぐ終わるが、孫がパイプを開いたままにする。読み終わりを待つ時間も limit に含める
        let t = std::time::Instant::now();
        let e = run_with_timeout(Command::new("sh").args(["-c", "sleep 8 & echo ok"]), Duration::from_millis(500));
        assert!(e.unwrap_err().to_string().contains("終わらなかった"));
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}

// ------------------------------------------------------------------ 次の版の候補
/// パッケージの次の版の候補 (パッケージ管理のキャッシュだけを読み、外へは接続しない)。
/// 候補がない・今の版と同じときは None。調べる道具がない・失敗したら Err (候補がないのとは区別する)
pub fn candidate(manager: &str, pkg: &str, installed: &str) -> Result<Option<String>> {
    // dnf は他の dnf の終わりを待つことがある。ユニットの TimeoutStartSec (30 分) に全ての対象が収まる長さにする
    let limit = std::time::Duration::from_secs(120);
    let root = root();
    let cand = match manager {
        "dpkg" => {
            let apt = which("apt-cache").context("apt-cache が見つからない")?;
            let mut c = Command::new(apt);
            if root != "/" {
                c.arg("-o").arg(format!("Dir={root}"));
            }
            let text = run_with_timeout(c.args(["policy", pkg]).env("LC_ALL", "C"), limit)?;
            parse_apt_policy(&text)
        }
        "rpm" => {
            let dnf = which("dnf").or_else(|| which("yum")).context("dnf も yum も見つからない")?;
            // host_root のときは dnf が logdir も installroot の下に読み替えるので、変えない
            let logs = if root == "/" { Some(LogDir::new()?) } else { None };
            let args = dnf_args(root, logs.as_ref().map(|l| l.0.as_path()), pkg);
            let text = run_with_timeout(Command::new(dnf).args(args).env("LC_ALL", "C"), limit)?;
            text.lines().next().map(|l| l.trim().trim_start_matches("0:").to_string())
        }
        _ => None,
    };
    Ok(cand.filter(|c| !c.is_empty() && c != "(none)" && c != installed))
}

/// 次の版を調べる dnf の引数。dnf は -C の問い合わせでもログを書き、/var/log に書けないと止まる
/// (confops.service の ProtectSystem=strict) ので、書ける場所 (logdir) に向ける (ADR 0015)
fn dnf_args(root: &str, logdir: Option<&Path>, pkg: &str) -> Vec<String> {
    let mut a = vec![];
    if root != "/" {
        a.push(format!("--installroot={root}"));
    }
    if let Some(d) = logdir {
        a.push(format!("--setopt=logdir={}", d.display()));
    }
    let q =
        ["-C", "-q", "repoquery", "--upgrades", "--latest-limit", "1", "--qf", "%{epoch}:%{version}-%{release}\n", pkg];
    a.extend(q.map(String::from));
    a
}

/// dnf のログを書かせる自分だけの一時ディレクトリ (0700)。使い終わったら消す。
/// 作るだけで既にあるものは使わないので、/tmp に先回りして置かれたリンクは辿らない
struct LogDir(PathBuf);

impl LogDir {
    fn new() -> Result<LogDir> {
        use std::os::unix::fs::DirBuilderExt;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
        let d = std::env::temp_dir().join(format!("confops-dnf-{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&d)?;
        Ok(LogDir(d))
    }
}

impl Drop for LogDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `apt-cache policy` の Candidate: の行
pub fn parse_apt_policy(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("Candidate:").map(|v| v.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnf_logs_go_to_a_private_dir() {
        // /var/log は confops.service では読み取り専用。ここに書かせると候補が取れない
        let l = LogDir::new().unwrap();
        let a = dnf_args("/", Some(&l.0), "openssh-server");
        assert!(a.contains(&format!("--setopt=logdir={}", l.0.display())), "{a:?}");
        assert!(a.contains(&"-C".to_string()), "外へ接続しない: {a:?}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&l.0).unwrap().permissions().mode() & 0o777, 0o700);
        let p = l.0.clone();
        std::fs::write(p.join("dnf.log"), "x").unwrap();
        drop(l);
        assert!(!p.exists());
        assert_eq!(dnf_args("/host", None, "x")[0], "--installroot=/host");
    }

    #[test]
    fn unit_lets_dnf_lock_its_cache() {
        let unit = include_str!("../systemd/confops.service");
        assert!(unit.lines().any(|l| l == "ReadWritePaths=-/var/cache/dnf"));
        assert!(unit.lines().any(|l| l == "ProtectSystem=strict"));
    }

    #[test]
    fn apt_policy() {
        let t =
            "openssh-server:\n  Installed: 1:9.6p1-3ubuntu13.5\n  Candidate: 1:9.6p1-3ubuntu13.8\n  Version table:\n";
        assert_eq!(parse_apt_policy(t).as_deref(), Some("1:9.6p1-3ubuntu13.8"));
        assert_eq!(parse_apt_policy("x:\n  Installed: (none)\n  Candidate: (none)\n").as_deref(), Some("(none)"));
    }
}
