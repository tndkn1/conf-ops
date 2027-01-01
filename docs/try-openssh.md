# OpenSSH の規則を Ubuntu 24.04 と RHEL 9 の実機で試す

confops は設定ファイルとパッケージ DB を読むだけで、ホストの設定は変えない。ここでは `/etc/confops` に何も入れず、
作業用のディレクトリだけで試す。試す規則の作りは [ADR 0008〜0010](adr/README.md)、当たる例は `tests/openssh_rules.rs`。

2026-12-25 に、Ubuntu 24.04 のコンテナ (openssh-server 1:9.6p1-3ubuntu13.20、systemd なし) で 2〜5 を流し、
4 の表のとおりに当たること、`sshd -T` との照らし合わせで誤った警告が出ないことを確かめた。

2026-12-27 に、systemd を動かしたコンテナと `confops.service` の制限 (CAP_DAC_READ_SEARCH だけ) で次を確かめた。
対象は Debian 12 (9.2p1-2+deb12u10)・Debian 13 (10.0p1-7+deb13u4)・Rocky 9 (9.9p1-17.el9_9)・Rocky 10 (9.9p1-34.el10_3)。

- sshd が直接待ち受けているとき、`sshd -T` が動き、食い違いの警告は出ない
- ssh.socket (Rocky は sshd.socket) が待ち受けているとき、`OPENSSH-SOCKET-PORT` と `OPENSSH-SOCKET-ADDRESS` が下の表のとおりに出る

| 状態 | Debian 12・13 | Rocky 9・10 |
|---|---|---|
| 既定のまま、または socket の drop-in を直して再起動した後 | 出ない | 出ない |
| `Port 2222` と書いただけ (daemon-reload と再起動をしても同じ) | PORT「未反映」 | PORT「未反映」 |
| drop-in を 2222 に直して daemon-reload だけ | PORT「再起動待ち」 | PORT「再起動待ち」 |
| `ListenAddress 127.0.0.1` と書いただけ | ADDRESS「アドレス未反映」 | ADDRESS「アドレス未反映」 |
| drop-in を 127.0.0.1:22 に直して daemon-reload だけ (SSH の接続なし) | PORT「再起動待ち」 | PORT「再起動待ち」 |
| 同じ操作を SSH の接続中にする | ADDRESS「アドレス再起動待ち」 | PORT「再起動待ち」 |

はじめのコンテナではマウントの制限 (`ProtectSystem` など) が効いていなかったので、Debian 13 と Rocky 9・10 は `--cap-add SYS_ADMIN` を付けて
効いた状態でも流し、接続中の行を除いて同じ結果になることを確かめた。Debian 12 は 2026-12-29 に、接続中の行も含めて効いた状態で流し、同じ結果になった
(`--cap-add SYS_ADMIN,DAC_READ_SEARCH`。podman は既定で `CAP_DAC_READ_SEARCH` を外すので、足さないとユニットの権限が本番より少なくなる)。

最後の行が違うのは、Debian では接続を受けた ssh.service が前の待ち受けを持ち続け、Rocky の sshd.socket (`Accept=yes`) では待ち受けがなくなるため。

同じ日に、Rocky 9.9 の仮想マシン (SELinux は Enforcing、openssh-server 9.9p1-16.el9_9) に `install.sh` で入れ、
`confops.service` の制限の下で次を確かめた。SELinux の拒否のログはなかった。

- `sshd -T` が動き、食い違いの警告は出ない
- 4 の表の「RHEL 9 (9.9)」の列のとおりに当たる
- sshd.socket が待ち受けているとき、`Port 2222` と書いただけで PORT「未反映」、`ListenAddress 127.0.0.1` と書いただけで ADDRESS「アドレス未反映」が出る
- 更新の候補は調べられなかった。dnf が /var に書けないためで、[ADR 0015](adr/0015-dnf-candidate-under-hardened-unit.md) で直した

2026-12-29 に、直した後の版を同じ条件 (Rocky 9.9 の仮想マシン、SELinux は Enforcing) に `install.sh` で入れ、
`confops.service` で次の版の候補を確かめた。SELinux の拒否のログはなかった。`upcoming-*` が出る状態は、設定に DSA のホスト鍵を書き、
中身が空の openssh-server 10.0p1 を置いたローカルのリポジトリを足して作った (インストールはしていない)。

| 状態 | 警告「次の版の候補を調べられない」 | `upcoming-removed` |
|---|---|---|
| dnf のキャッシュがない | 出る | (まだない) |
| 候補が 10.0p1 | 出ない | 出る |
| dnf も yum もない | 出る | 未解消のまま |
| ユニットから `/var/cache/dnf` の `ReadWritePaths` を外す | 出る | 未解消のまま |
| 本物のリポジトリだけ (候補は 9.9p1-17.el9_9 で、上流の版は同じ) | 出ない | 解消 |

| | Ubuntu 24.04 | RHEL 9 (Rocky / Alma でもよい) |
|---|---|---|
| openssh-server の版 | 1:9.6p1-3ubuntu13.x (上流 9.6) | マイナー版で違う。古い 9.x は 8.7p1-xx.el9、Rocky 9 の今の版は 9.9p1-17.el9_9 (2026-12-25 の CI) |
| 待ち受け | ssh.socket (22.10 から) | sshd.service |
| drop-in | `sshd_config.d/*.conf` を先頭で Include。cloud イメージでは `50-cloud-init.conf` があることがある | `sshd_config.d/50-redhat.conf` などを先頭で Include |
| Rust | `rustup` で 1.94.1 以上 | `rustup` で 1.94.1 以上 (dnf の cargo は古い) |

## 1. ビルド

```sh
git clone https://github.com/tndkn1/conf-ops && cd conf-ops
cargo build --release --locked
cp target/release/confops /tmp/confops
```

別の機械でビルドして `/tmp/confops` に置いてもよい (同じ CPU アーキテクチャ、glibc は対象の方が新しいこと)。

## 2. 作業用の設定

```sh
mkdir -p /tmp/confops-try
cat > /tmp/confops-try/config.yaml <<'YAML'
data_dir: /tmp/confops-try/data
secrets_file: ""
rules: {extra_dirs: []}
notify: {suppress_file: ""}
YAML
```

## 3. 今のホストの設定をそのまま評価する

```sh
sudo /tmp/confops -c /tmp/confops-try/config.yaml check --only openssh --min-severity INFO
sudo /tmp/confops -c /tmp/confops-try/config.yaml preview openssh 10.0
```

確かめること:

- 見出しの行に OpenSSH の版が出る (Ubuntu は 9.6p1、RHEL 9 は 8.7p1 か 9.9p1)
- `check` の末尾の警告に `sshd -T` の食い違いが出ないこと。出たら、その行と `sudo sshd -T | grep -i <鍵>` の結果を控える
  (confops の解析の誤りか、ディストリの既定の違い)
- Ubuntu で ssh.socket が待ち受けていて `/run/sshd` がないときは `sshd -T` を使わずに進む (警告は出ない。`-v` でログに出る)
- `sshd -T が失敗した` の警告が出たら、その文を控える。ホスト鍵がまだない (`no hostkeys available`) ときにも出る
  (2026-12-25 の CI の Rocky 9 のコンテナで出た。鍵のある実機では出ない見込み)

- Ubuntu で ssh.socket が待ち受けているとき、`OPENSSH-SOCKET-PORT` と `OPENSSH-SOCKET-ADDRESS` が出ないこと。出たら `systemctl show ssh.socket -p Listen` と
  `ss -Hltn` の結果を控える (ポートを変えて試すのは入れなくなるおそれがあるので、実機ではしない。systemd を動かした
  Ubuntu 24.04 のコンテナと `confops.service` の制限で、2026-12-27 に ADR 0012 の表の状態を確かめた)

## 4. 規則が当たることを、設定の写しで確かめる

本物の `/etc/ssh` は変えず、写しに試しの行を足して読ませる。

```sh
sudo rm -rf /tmp/confops-try/ssh && sudo cp -a /etc/ssh /tmp/confops-try/ssh
# 写しの Include を写しの drop-in に向ける
sudo sed -i 's#/etc/ssh/sshd_config.d#/tmp/confops-try/ssh/sshd_config.d#' /tmp/confops-try/ssh/sshd_config
sudo tee -a /tmp/confops-try/ssh/sshd_config >/dev/null <<'EOF'
PasswordAuthentication no
ClientAliveInterval 300
ClientAliveCountMax 0
LoginGraceTime 0
PerSourcePenalties no
EOF
echo 'PasswordAuthentication yes' | sudo tee /tmp/confops-try/ssh/sshd_config.d/00-confops-try.conf >/dev/null
cat >> /tmp/confops-try/config.yaml <<'YAML'
software:
  openssh: {files: [/tmp/confops-try/ssh/sshd_config]}
YAML
sudo /tmp/confops -c /tmp/confops-try/config.yaml check --only openssh --min-severity INFO
```

`PerSourcePenalties` は 9.8 で足された鍵なので、9.8 より前の sshd (Ubuntu 24.04 の 9.6、古い RHEL 9 の 8.7) は知らない鍵として
`sshd -T` を止める。その場合は「sshd -T が失敗した」の警告が出るのが正しい。
次の表のとおりに当たるかを見る (`sshd_config` に元から同じ鍵があると、そちらが先に効いて結果が変わる。そのときは元の行を控える)。

| 規則 | Ubuntu 24.04 (9.6) | RHEL 9 (8.7) | RHEL 9 (9.9) |
|---|---|---|---|
| `OPENSSH-OVERRIDDEN-AUTH` (sshd_config の `PasswordAuthentication no` が効いていない) | HIGH | HIGH | HIGH |
| `OPENSSH-PASSWORDAUTH` (実効値 yes) | LOW | LOW | LOW |
| `OPENSSH-CLIENTALIVECOUNTMAX-ZERO` | MEDIUM | MEDIUM | MEDIUM |
| `OPENSSH-LOGINGRACETIME-ZERO` | LOW (修正前の版の暫定対策) | LOW | MEDIUM (修正済みの版に残っている) |
| `OPENSSH-PERSOURCEPENALTIES` (`no`) | 当たらない (9.8 より前) | 当たらない | MEDIUM |

9.6 と 8.7 は上流の版では CVE-2024-6387 の修正前と判定されるが、Ubuntu も RHEL も修正を自分の版に取り込んでいる。
LoginGraceTime 0 の LOW の文面はそれを前提にしている (ADR 0004 の注意と同じ)。

続けて、更新したつもりの評価:

```sh
sudo /tmp/confops -c /tmp/confops-try/config.yaml preview openssh 10.0
```

- `OPENSSH-LOGINGRACETIME-ZERO` が「次の版で危ない判定」(MEDIUM) で出る
- `OPENSSH-PERSOURCEPENALTIES` が「次の版で危ない判定」(`no` を書いている) で出る

## 5. 毎日の実行を、通知を送らずに試す

```sh
sudo /tmp/confops -c /tmp/confops-try/config.yaml run --dry-run | python3 -c 'import json,sys; print(json.load(sys.stdin)["text"])'
```

Slack に送る本文が表示される (送らない。通知済みにもしない)。終了コード 3 は読めない設定ファイルがあったという意味。
状態 DB は作業用の `data_dir` にできるので、続けて版の記録と候補も見られる:

```sh
sudo /tmp/confops -c /tmp/confops-try/config.yaml versions
```

## 6. 片付け

```sh
sudo rm -rf /tmp/confops-try /tmp/confops
```

## 結果が違ったとき

次を [Issue](https://github.com/tndkn1/conf-ops/issues) で知らせてほしい。ホスト名・ユーザー名・アドレスは消すか、架空の値に置き換える。

- 3 と 4 の `check` の出力
- `sshd -T` の食い違い・失敗の警告があれば、その文
- 表と結果が違った行
