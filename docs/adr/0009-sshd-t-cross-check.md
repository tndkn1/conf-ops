# 0009. sshd の実効値は設定ファイルの解析で判定し、使えるときだけ `sshd -T` と照らし合わせる

- 状態: 採用
- 日付: 2026-12-25 (決めたのは 2026-12-21)

## 背景

sshd は同じ鍵を最初に得た値で使い、Include (8.2 から) で読むファイルの順や、ディストリが足す drop-in
(Ubuntu 24.04 の `sshd_config.d/50-cloud-init.conf` など) で、書いた値が効かないことがある。
confops は設定ファイルを自分で解析しているが、解析を誤ったり、ビルドやディストリのパッチで既定が違ったりすると、
解析の結果と実際の実効値がずれる。`sshd -T` は sshd 自身に設定を読ませて実効値を出すので、ずれを確かめられる。
ADR 0004 は「ソフトウェア自身のコマンドで版を聞く」ことを、出力の形がまちまちでコンテナで動かないという理由で採らなかった。

## 決定

- 判定 (検出) は **設定ファイルの解析だけ** で行う。`sshd -T` の結果は判定に使わない
- 次の全てを満たすときだけ `sshd -T -f <sshd_config>` を動かし、照らし合わせる (`checks.sshd_t`、既定 true)
  - host_root を使っていない (コンテナからホストを見ているときは、ホストの実行ファイルを動かさない)
  - 実効 UID が 0 (ホスト鍵を読めないと `sshd -T` は止まる)
  - `/usr/sbin/sshd` か `/usr/local/sbin/sshd` がある (相対パスでは re-exec の確認で止まるので絶対パスで呼ぶ)
- 照らし合わせるのは、値が 1 つで `sshd -T` の出し方が読める鍵だけ (PermitRootLogin・PasswordAuthentication・
  KbdInteractiveAuthentication・X11Forwarding・LoginGraceTime など 12 個)。時間は秒に直し、without-password は
  prohibit-password と同じに扱い、鍵は大文字小文字を区別しない (10.4 から `sshd -G` は大文字小文字を混ぜて出す)
- 食い違いは「警告」に載せる (通知の末尾。状態 DB の検出にはしない)。`sshd -T` の失敗も警告に載せる。
  ただし `privilege separation directory` が見つからない失敗 (ssh.socket で待ち受けていて /run/sshd がまだない) は
  毎日出ると邪魔なのでログだけにする
- 10 秒で打ち切る。Match は評価しない (`-C` を付けない。解析も Match の手前までしか読まない)

## 検討した他の案

- `sshd -T` を主にして解析をやめる: コンテナ版で使えず、root と sshd の実行ファイルが要る。
  未設定 (既定に頼っている) かどうかが `sshd -T` からは分からず、既定値の変化 (`upcoming-default`) を判定できない
- 食い違いを検出 (重大度付き) にする: 原因が confops の解析の誤りであることもあり、運用者が直せない検出が続くことになる
- 使わない: Include の順や drop-in の上書きを解析が誤っても気づけない

## 結果

- 新しい外部コマンド (`sshd`) を、条件を満たすときだけ動かす。README の「外部へ接続しない・読むだけ」は変わらない
  (`sshd -T` は設定を読んで表示するだけで、待ち受けない)
- systemd のユニットは CapabilityBoundingSet=CAP_DAC_READ_SEARCH のまま。ホスト鍵は読めるので `sshd -T` は動く見込みだが、
  実機で確かめる (docs/try-openssh.md)
- 照らし合わせる鍵を足すときは、`sshd -T` の出し方 (単位・旧名) を `parse/sshd.rs` の試験に足す
