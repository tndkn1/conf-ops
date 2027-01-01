# 0012. ssh.socket の待ち受けのポートを `systemctl show` と /proc/net/tcp で調べ、sshd_config と違えば検出にする

- 状態: 採用
- 日付: 2026-12-27

## 背景

Ubuntu は 22.10 から ssh.socket が待ち受ける。24.04 では `sshd-socket-generator` が、`daemon-reload` のときに sshd_config の
Port / ListenAddress を ssh.socket の drop-in に変える。Port を 22 から 2222 に変えたときの状態を、systemd を動かした
Ubuntu 24.04 のコンテナ (openssh-server 1:9.6p1-3ubuntu13.20) で 2026-12-27 に確かめた。

| 操作 | `systemctl show` の Listen | 実際の待ち受け |
|---|---|---|
| 何もしない / ssh.service だけ再起動 | 22 | 22 |
| daemon-reload だけ | 2222 | 22 |
| daemon-reload の後に ssh.socket か ssh.service を再起動 | 2222 | 2222 |

`NeedDaemonReload` はどの状態でも `no` だった。Debian 13 の ssh.socket と Rocky 9 の sshd.socket は `ListenStream=22` の固定で、
sshd_config から作るジェネレーターは入っていなかった。閉じたつもりのポートが開いたままになり、次の再起動でポートが急に変わる。

ADR 0004 は版を聞くために各ソフトウェアのコマンドを動かすことを採らず、ADR 0009 は `sshd -T` の結果を検出にしないと決めている。

## 決定

- `systemctl show -p Id,ActiveState,Listen ssh.socket sshd.socket` (絶対パス、10 秒で打ち切り) と /proc/net/tcp・tcp6 を読み、
  動いている socket があるときだけ、sshd_config のポートと比べる (`checks.ssh_socket`、既定 true)
  - sshd_config と読み込み済みのポートが違う: 「未反映」
  - 読み込み済みのポートで待ち受けていない: 「再起動待ち」
- 食い違いは **検出** にする (OPENSSH-SOCKET-PORT、MEDIUM)。`sshd -T` の食い違い (ADR 0009) は confops の解析の誤りのこともあるが、
  こちらは運用者が直せる状態で、解消まで追う意味がある
- 食い違いは鍵 `ssh.socket` の出現として `Doc` に足し、普通の規則の `insecure` で判定する (pg_hba.conf の `hba` と同じ考え方)。
  場所は最初の Port / ListenAddress の行。規則の形・検出の種類・状態 DB は変えない
- 調べるのに失敗したら「読めなかったファイル」と同じに扱う。OpenSSH の検出を解消にせず、警告に載せる (終了コード 3)
- host_root を使うとき、systemd がないとき、設定が `/etc/ssh/sshd_config` でないときは調べない
- 比べるのはポートの番号だけにする

## 検討した他の案

- ジェネレーターの出力 (/run/systemd/generator/ssh.socket.d) だけを読む: daemon-reload だけした状態を見逃す。
  手書きの drop-in との合わせ方も自分で解釈することになる
- `NeedDaemonReload` を見る: 上のとおり変わらない
- 待ち受けのプロセスまで調べる (`ss -p` など): CAP_SYS_PTRACE などの権限が要る
- 警告に載せるだけにする: 受容リストと解消が使えない
- アドレスも比べる: ワイルドカード・IPv4/IPv6・ホスト名の扱いで誤りやすい。まずポートだけにする

## 結果

- 外部コマンド (`systemctl`) が 1 つ増える。読むだけで、systemd のユニットの権限は変えない
- `ListenAddress 127.0.0.1` と書いたのに全てのアドレスで待ち受けている状態は見逃す
- 同じポートで別のプログラムが待ち受けていると「再起動待ち」を見逃す
- ssh.service が直接待ち受けていて、再起動を忘れている状態は分からない
- わざと socket のポートを変えているホストでは、受容リストに入れるか `checks.ssh_socket: false` にする
