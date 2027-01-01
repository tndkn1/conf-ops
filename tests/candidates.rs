//! 次の版の候補を調べられないときの流れ (RHEL 系の dnf)。外へは接続しない。
//! PATH と host_root はプロセスで 1 つなので、試験はこのファイルに 1 つだけ置く

use confops::config::Config;
use confops::pipeline::{self, Opts};
use confops::store::Store;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn script(p: &Path, s: &str) {
    write(p, &format!("#!/bin/sh\n{s}"));
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn failed_lookup_warns_and_does_not_resolve() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let (root, bin, data) = (d.join("host"), d.join("bin"), d.join("data"));
    std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    // DSA のホスト鍵は 10.0 で削除されるので、候補が 10.0 なら upcoming-removed
    write(&root.join("etc/ssh/sshd_config"), "HostKey /etc/ssh/ssh_host_dsa_key\nPasswordAuthentication no\n");
    script(&bin.join("rpm"), "printf 'openssh-server\\t0:9.6p1-1.el9\\n'\n");
    let mode = d.join("mode");
    script(
        &bin.join("dnf"),
        &format!(
            "read m < {}\ncase $m in\n  ok) echo 0:10.0p1-1.el9 ;;\n  none) ;;\n  *) echo 'Config error: Read-only file system' >&2; exit 1 ;;\nesac\n",
            mode.display()
        ),
    );
    // SAFETY: このプロセスの試験はこれだけで、まだ他のスレッドは環境変数を読んでいない
    unsafe { std::env::set_var("PATH", &bin) };
    confops::host::set_root(root.to_str().unwrap());
    let cfg: Config = serde_yaml::from_str(&format!(
        "host_label: t\ndata_dir: {}\nsecrets_file: \"\"\nresources: {{nice: 0, ionice_class: none}}\nrules: {{extra_dirs: []}}\nnotify: {{suppress_file: \"\"}}\n",
        data.display()
    ))
    .unwrap();
    let opts = Opts { no_notify: true, only: vec!["openssh".into()], ..Default::default() };
    let upcoming = || {
        let s = Store::open(&data.join("state.db")).unwrap();
        s.open_rows().unwrap().iter().filter(|r| r.f.upcoming()).count()
    };
    let warnings = || {
        let mut w = vec![];
        let pkgs = Some(confops::host::packages().unwrap());
        pipeline::discover(&cfg, &pkgs, &opts.only, &mut w);
        w.into_iter().filter(|w| w.contains("候補")).collect::<Vec<_>>()
    };

    std::fs::write(&mode, "ok\n").unwrap();
    pipeline::run(&cfg, &opts).unwrap();
    let n = upcoming();
    assert!(n > 0);
    assert!(warnings().is_empty());

    // 失敗: 原因とパッケージが分かる警告を出し、前の知らせを解消にしない
    std::fs::write(&mode, "fail\n").unwrap();
    pipeline::run(&cfg, &opts).unwrap();
    assert_eq!(upcoming(), n, "候補が分からないときに解消にしない");
    let w = warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("openssh-server") && w[0].contains("Read-only file system"), "{w:?}");
    // 版を与える preview は候補を調べない
    let (_, all, w) = pipeline::preview(&cfg, "openssh", "10.0").unwrap();
    assert!(all.iter().any(|f| f.upcoming()) && w.iter().all(|w| !w.contains("候補")), "{w:?}");

    // 道具がない: 調べられていないので、失敗したときと同じに扱う
    std::fs::write(&mode, "ok\n").unwrap();
    std::fs::rename(bin.join("dnf"), d.join("dnf.away")).unwrap();
    pipeline::run(&cfg, &opts).unwrap();
    assert_eq!(upcoming(), n, "dnf が見つからないときに解消にしない");
    let w = warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("openssh-server") && w[0].contains("dnf"), "{w:?}");
    assert!(confops::host::candidate("dpkg", "openssh-server", "1").is_err(), "apt-cache がないときも同じ");
    std::fs::rename(d.join("dnf.away"), bin.join("dnf")).unwrap();

    // 調べられて候補がない: 解消にし、警告は出さない
    std::fs::write(&mode, "none\n").unwrap();
    pipeline::run(&cfg, &opts).unwrap();
    assert_eq!(upcoming(), 0);
    assert!(warnings().is_empty());
}
