# confops

[English](README.en.md) · [脆弱性の報告](SECURITY.md) · [変更の提案](CONTRIBUTING.md)

ホストの設定ファイルを **版ごとの規則集** で評価し、脆弱な設定と、**更新で既定値・推奨・書き方が変わる設定** を
早めに見つけて Slack に通知するツール。[sbom-ops](https://github.com/tndkn1/sbom-ops) / [cbomops](https://github.com/tndkn1/cbomops) と同じ運用の形
(状態 DB・パッチ適用や設定の修正で止まる通知・期限付きの受容リスト・低負荷) で、Rust の単一バイナリ。
Ubuntu / Debian と RHEL 系 (RHEL 8/9/10、Rocky、Alma) のどちらでも動く。

脆弱性 DB (CVE) は「どの版が危ないか」を教えてくれるが、「**その版に上げると自分の設定の意味が変わるか**」は教えてくれない。
`PermitRootLogin` を書いていないホストは、OpenSSH 7.0 で既定が変わったことで挙動が変わり、
MySQL 8.4 では何も書いていないだけで `mysql_native_password` のアカウントがログインできなくなる。
confops は「書いていない (既定に頼っている) 設定」も版ごとの既定値で評価するので、こうした変化を拾える。

- **対象**: OpenSSH (sshd_config、Include を辿る)・nginx (include を辿る)・Apache httpd (Include / IncludeOptional)・
  PostgreSQL (postgresql.conf の include と pg_hba.conf、クラスタごと)・MySQL (my.cnf の [mysqld]、!include / !includedir)・
  Docker Engine (daemon.json)・containerd (config.toml)・kubelet (KubeletConfiguration)
- **4 つの時点で見つける**
  1. **今の設定** (`insecure` / `deprecated` / `removed` / `overridden`): 明示した値か、未設定ならその版の既定値が危ない。
     今の版で非推奨・削除された書き方をしている。書いた値が、先に読まれる Include 先 (sshd の `sshd_config.d/*.conf` など) の
     別の値に上書きされて効いていない
  2. **更新の前** (`upcoming-*`): パッケージ管理のキャッシュ (`apt-cache policy` / `dnf repoquery`) にある **次の版の候補** で評価し、
     「次の更新で削除される」「既定値が変わる (この設定は既定に頼っている)」「危ないと判定されるようになる」を知らせる。
     unattended-upgrades が入れる前の朝に届くよう、タイマーは 05:15
  3. **更新の計画**: `confops preview openssh 10.0` や `software.postgresql.candidate: "18"` で、まだ候補に出ていない版でも評価する
  4. **更新の後** (`default-changed` / `removed`): 状態 DB の版の履歴で更新を検知し、既定に頼っていた設定の既定値が変わったことを
     `changed_window` (既定 14 日) のあいだ知らせる。削除された書き方は HIGH になる
- **規則集**: 組み込みの 55 件 (`rules/*.yaml`、全て根拠の URL 付き) と、自作の規則 (`/etc/confops/rules.d/*.yaml`。同じ id は置き換え)
- **リリースノートからの規則の候補 (任意)**: GitHub の releases.atom などを Claude API で読み、設定に関わる変更
  (既定値の変更・非推奨・削除・危ない値) を **規則の形の候補** にして `candidates/` に書く。候補でこのホストを評価し、
  該当すれば印を付けて通知する。**候補は自動では使わない** (人が確かめて `rules.d` に置く。ADR 0003)
- **止まる通知**: 次の評価で検出が消えれば「解消」として報告し、以後は通知しない。`repeat: until_fixed` なら直るまで
  `remind_every` (既定 7 日) ごとに催促。送れなかったものは次回また送る
- **低負荷・外へ接続しない**: 設定ファイルを読むだけ。自分と子プロセスを `nice 19` + `ionice idle` にする。
  外へ出るのは Slack と、有効にしたときのリリースノート・Claude API だけ

## 必要なもの

- Linux (x86_64 / arm64)、systemd
- パッケージ DB を読む `dpkg-query` か `rpm`、次の版の候補を調べる `apt-cache` か `dnf` (OS に入っている)
- 他のユーザーの設定ファイルを読むには root (systemd のユニットは CAP_DAC_READ_SEARCH だけに絞る)
- リリースノートを読むなら外向きの https と Claude API の鍵 (`secrets.env` の `ANTHROPIC_API_KEY`)
- ソースからビルドするなら Rust 1.94.1 以上 (`cargo`) と C のコンパイラ

## 外部との通信とデータの管理

| 送信先 | 通信する内容 |
|---|---|
| Slack | ホスト名、検出内容 (設定の値とファイルのパスを含む)、版、警告、解消、規則の候補 |
| リリースノートの配信元 (既定は無効) | 設定したフィードの取得要求 |
| Claude API (既定は無効) | リリースノートのソフトウェア名・見出し・抜粋。ホストの設定や検出結果は含めない |

`run --dry-run` は Slack に送らない。実際の設定、受容リスト、認証情報、状態 DB、結果や通知の出力はリポジトリの外で管理する。

## インストール

[リリース](https://github.com/tndkn1/conf-ops/releases) の書庫 (x86_64、glibc 2.28 以上) を使うか、ソースからビルドする。
書庫は、入れる前にチェックサムと来歴を確かめる (`v0.1.0` は使う版に置き換える)。

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify confops-v0.1.0-x86_64-linux.tar.gz --repo tndkn1/conf-ops
tar -xzf confops-v0.1.0-x86_64-linux.tar.gz
cd confops-v0.1.0-x86_64-linux
sudo ./install.sh ./confops           # この後は、下の sudoedit から同じ
```

ソースから入れるとき:

```sh
cargo build --release
sudo ./install.sh                     # target/release/confops を /opt/confops に入れる
sudoedit /etc/confops/config.yaml     # software と notify を確認
sudoedit /etc/confops/secrets.env     # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
sudo /usr/local/bin/confops check              # このホストを評価して表示 (状態 DB は使わない)
sudo /usr/local/bin/confops test-notify        # Slack に届くか
sudo /usr/local/bin/confops run --dry-run      # 通知は送らず内容を表示 (通知済みにもしない)
sudo systemctl enable --now confops.timer   # 毎日 05:15
```

| パス | 内容 |
|---|---|
| `/opt/confops/confops` | 本体 (`/usr/local/bin/confops` から symlink) |
| `/etc/confops/config.yaml` | 設定 ([例](config/confops.example.yaml)) |
| `/etc/confops/secrets.env` | Slack の Webhook URL と Claude API の鍵 (0600) |
| `/etc/confops/accepted.tsv` | 期限付きの受容リスト ([例](config/accepted.example.tsv)) |
| `/etc/confops/rules.d/` | 自作の規則 (*.yaml) |
| `/var/lib/confops/` | 状態 DB (`state.db`)、日ごとの結果 (`results/<日付>/findings.json`)、規則の候補 (`candidates/`)、ログ |

## 使い方

```sh
confops check [--only openssh,nginx] [--min-severity MEDIUM] [--json]   # 今のホストを評価 (状態 DB は使わない)
confops preview openssh 10.0 [--json]     # 版を上げたつもりで評価し、変わることだけを表示
confops run [--dry-run] [--no-notify] [--only ...]   # 毎日の実行
confops versions                          # 入っている版・次の版の候補・前回の版・更新の日時
confops findings [--all] [--json]         # 状態 DB の未解消の検出
confops status                            # 未解消の件数と直近の実行
confops rules [--software nginx]          # 規則の一覧
confops rules check FILE...               # 規則のファイル (自作・候補) の形を確かめる
confops releases [--dry-run]              # リリースノートを読んで規則の候補を作る (notify.releases)
confops test-notify [--dry-run]
```

`run` の終了コード: `0` 正常、`1` 通知を送れなかった (次回また送る)、`2` 実行そのものの失敗 (設定の誤りなど)、
`3` 読めない設定ファイルがある (その対象の検出は解消にしない)。

設定ファイルは `-c`、`$CONFOPS_CONFIG`、`/etc/confops/config.yaml` の順に探し、どれもなければ既定値で動く。
コンテナでホストの / を /host にマウントしたときは `CONFOPS_HOST_ROOT=/host`。

通知の例:

```
設定 web-01 2026-12-21
<!here> 通知 6 件 (新規 6 / 継続 0) / うち次の更新で変わること 3 件
── 今の設定
🔴 TLS なしの TCP での待ち受け `hosts` = `["unix:///var/run/docker.sock","tcp://0.0.0.0:2375"]`  危ない設定 🆕
      Docker の API を TLS の検証なしに TCP で公開している (接続できれば root と同じことができる)
      `/etc/docker/daemon.json:1`
      💡 unix ソケットだけにするか、tlsverify と証明書を設定する
── 更新で変わったこと (既定に頼っている設定)
⚪ 送信元ごとの罰則 (PerSourcePenalties) `PerSourcePenalties`  更新で既定が変わった 🆕
      前回の更新 (9.6p1 → 10.0p1) で: 未設定 (既定に頼っている) なので、既定値が `(この版にはない)` (9.6p1) → `有効` (10.0p1) に変わった。…
── 次の更新の前に確認 (パッケージの候補の版で評価)
🟠 mysql_native_password のプラグイン `mysql_native_password`  次の版で既定が変わる 🆕
      次の更新 (8.0.40 → 8.4.3) で: 未設定 (既定に頼っている) なので、既定値が `ON` (8.0.40) → `OFF` (8.4.3) に変わる。
      mysql_native_password で認証するアカウントがログインできなくなる (8.4 で既定で無効、9.0 で削除)。
      💡 更新の前に SELECT user, host FROM mysql.user WHERE plugin = 'mysql_native_password' で確かめ、caching_sha2_password に移す
🟡 default_authentication_plugin `default_authentication_plugin` = `mysql_native_password`  次の版で削除 🆕
      次の更新 (8.0.40 → 8.4.3) で削除される (8.4 から)。8.4 で削除され、起動時に未知の変数としてエラーになる。…
── 版
📦 OpenSSH 10.0p1  (前回 9.6p1 から更新)
📦 MySQL 8.0.40 → 候補 8.4.3
```

## 規則の書き方

`/etc/confops/rules.d/*.yaml` に置く (形は組み込みの `rules/*.yaml` と同じ。未知のキーはエラー)。

```yaml
- id: LOCAL-NGINX-CLIENT-MAX-BODY      # 英数字と - _
  software: nginx                      # openssh / nginx / apache / postgresql / mysql / docker / containerd / kubelet
  key: client_max_body_size            # 鍵 (大文字小文字は区別しない)。正規表現なら key_regex
  # match: "^on$"                      # この規則が見る出現を、値が一致するものに絞る
  title: アップロードの上限
  # since: "1.25"  until: "2.0"        # 規則を使う版の範囲 [since, until)
  defaults:                            # 版ごとの既定値 (from の昇順)。未設定のとき、その版の既定値で評価する
    - {from: "0", value: "1m"}
  # default_change: {severity: MEDIUM, detail: ..., fix: ...}   # 既定値が版で変わるときの説明
  insecure:                            # 実効値 (明示した値か既定値) が match に一致し not_match に一致しないとき
    - match: "^0$"
      severity: MEDIUM                 # CRITICAL / HIGH / MEDIUM / LOW / INFO
      detail: 上限なし
      fix: client_max_body_size 100m;
      # explicit_only: true            # 明示した値だけを見る
      # since: "1.27"                  # この版から危ないと判定する
      # until: "1.29"                  # この版より前だけ危ないと判定する ([since, until))
  # deprecated: {since: "1.25.1", removed: "1.27.0", replacement: ..., severity: LOW, detail: ..., fix: ...}
  # overridden: {severity: HIGH, detail: ..., fix: ...}   # 同じ鍵の別の出現に上書きされて効いていない値を知らせる
  #                                  (最初・最後の値が効く読み方だけ。sshd / postgresql.conf / my.cnf)
  # only_if: [{key: ssl_certificate}]  # 他の鍵があるときだけ。unless は逆
  refs: [https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size]
```

鍵の書き方: sshd・nginx・Apache はキーワードそのまま。postgresql.conf と my.cnf は小文字 (my.cnf は `-` を `_` に、`loose_` を外す)。
pg_hba.conf の各行は鍵 `hba` (空白を 1 つにまとめた行)。JSON・TOML・YAML は入れ子を `.` でつなぎ (TOML の表の名前は引用符を外す)、
配列は JSON の文字列 (`["tcp://0.0.0.0:2375"]`)。版は上流の版で比べる (`1:9.6p1-3ubuntu13.5` → `9.6p1` → 9.6)。

## 規則

| 規則 | 鍵 | 見ること | 版 |
|---|---|---|---|
| `OPENSSH-PERMITROOTLOGIN` | `PermitRootLogin` | root での SSH ログイン: 既定の変化 (yes → 7.0: prohibit-password)・危ない値 |  |
| `OPENSSH-PERMITEMPTYPASSWORDS` | `PermitEmptyPasswords` | 空のパスワードでのログイン: 危ない値 |  |
| `OPENSSH-PASSWORDAUTH` | `PasswordAuthentication` | パスワード認証: 危ない値 |  |
| `OPENSSH-X11FORWARDING` | `X11Forwarding` | X11 の転送: 危ない値 |  |
| `OPENSSH-CHALLENGERESPONSE` | `ChallengeResponseAuthentication` | ChallengeResponseAuthentication (旧名): 非推奨・削除 | 非推奨 8.7 |
| `OPENSSH-PUBKEYACCEPTEDKEYTYPES` | `PubkeyAcceptedKeyTypes` | PubkeyAcceptedKeyTypes (旧名): 非推奨・削除 | 非推奨 8.5 |
| `OPENSSH-HOSTBASEDACCEPTEDKEYTYPES` | `HostbasedAcceptedKeyTypes` | HostbasedAcceptedKeyTypes (旧名): 非推奨・削除 | 非推奨 8.5 |
| `OPENSSH-PERMITROOTLOGIN-WITHOUT-PASSWORD` | `PermitRootLogin (値 `^without-password$`)` | PermitRootLogin without-password (旧名): 非推奨・削除 | 非推奨 7.0 |
| `OPENSSH-USEPRIVSEP` | `UsePrivilegeSeparation` | UsePrivilegeSeparation: 非推奨・削除 | 非推奨 7.5 |
| `OPENSSH-DSA-HOSTKEY` | `HostKey (値 `(^\|[^c])dsa_key`)` | DSA のホスト鍵: 非推奨・削除 | 非推奨 7.0, 削除 10.0 |
| `OPENSSH-PERSOURCEPENALTIES` | `PerSourcePenalties` | 送信元ごとの罰則 (PerSourcePenalties): 既定の変化 ((この版にはない) → 9.8: 有効)・危ない値 |  |
| `OPENSSH-USELOGIN` | `UseLogin` | UseLogin: 非推奨・削除 | 非推奨 7.4 |
| `OPENSSH-CLIENTALIVECOUNTMAX-ZERO` | `ClientAliveCountMax` | ClientAliveCountMax 0 (8.2 で意味が変わった): 危ない値 |  |
| `OPENSSH-LOGINGRACETIME-ZERO` | `LoginGraceTime` | LoginGraceTime 0 (CVE-2024-6387 の暫定対策): 危ない値 |  |
| `OPENSSH-OVERRIDDEN-AUTH` | `^(PasswordAuthentication\|PermitRootLogin\|PermitEmptyPasswords\|KbdInteractiveAuthentication\|ChallengeResponseAuthentication\|SkeyAuthentication\|PubkeyAuthentication\|AuthenticationMethods)$` | 上書きされて効いていない認証の設定: 上書き |  |
| `OPENSSH-OVERRIDDEN` | `^(X11Forwarding\|AllowTcpForwarding\|AllowAgentForwarding\|PermitTunnel\|PermitUserEnvironment\|ClientAliveInterval\|ClientAliveCountMax\|LoginGraceTime\|MaxAuthTries\|MaxStartups\|PerSourcePenalties\|UsePAM)$` | 上書きされて効いていない設定: 上書き |  |
| `OPENSSH-SOCKET-PORT` | `ssh.socket` | ssh.socket の待ち受けのポートが sshd_config と違う: 危ない値 |  |
| `OPENSSH-SOCKET-ADDRESS` | `ssh.socket` | ListenAddress で絞ったのに ssh.socket が全てのアドレスで待ち受けている: 危ない値 |  |
| `NGINX-SSL-DIRECTIVE` | `ssl (値 `^on$`)` | ssl on;: 非推奨・削除 | 非推奨 1.15.0, 削除 1.25.1 |
| `NGINX-LISTEN-HTTP2` | `listen (値 `\bhttp2\b`)` | listen ... http2: 非推奨・削除 | 非推奨 1.25.1 |
| `NGINX-SERVER-TOKENS` | `server_tokens` | 版の表示 (server_tokens): 危ない値 |  |
| `NGINX-AUTOINDEX` | `autoindex` | ディレクトリの一覧 (autoindex): 危ない値 |  |
| `NGINX-MERGE-SLASHES` | `merge_slashes` | URI の連続したスラッシュをまとめない (merge_slashes): 危ない値 |  |
| `NGINX-SSL-EARLY-DATA` | `ssl_early_data` | TLS 1.3 の early data (0-RTT): 危ない値 |  |
| `NGINX-PROXY-SSL-VERIFY` | `proxy_ssl_verify` | 上流の HTTPS の証明書を検証しない: 危ない値 |  |
| `NGINX-PROXY-HTTP-VERSION` | `proxy_http_version` | 上流への HTTP の版 (proxy_http_version): 既定の変化 (1.0 → 1.29.7: 1.1) |  |
| `NGINX-UPSTREAM-KEEPALIVE` | `keepalive` | upstream の接続の使い回し (keepalive): 既定の変化 ((なし: 使い回さない) → 1.29.7: 32 local) |  |
| `NGINX-HTTP2-PUSH` | `^http2_push(_preload)?$` | HTTP/2 のサーバプッシュ (http2_push): 非推奨・削除 | 非推奨 1.25.1 |
| `NGINX-HTTP2-OBSOLETE` | `^http2_(recv_timeout\|idle_timeout\|max_requests\|max_field_size\|max_header_size)$` | HTTP/2 だけの時間切れと上限 (http2_idle_timeout など): 非推奨・削除 | 非推奨 1.19.7 |
| `APACHE-ACCESS-COMPAT` | `^(Order\|Allow\|Deny)$` | Order / Allow / Deny (2.2 の書き方): 非推奨・削除 | 非推奨 2.4 |
| `APACHE-SSLCOMPRESSION` | `SSLCompression` | TLS の圧縮 (CRIME): 既定の変化 (on → 2.4.3: off)・危ない値 |  |
| `APACHE-SERVERTOKENS` | `ServerTokens` | 版の表示 (ServerTokens): 危ない値 |  |
| `APACHE-TRACEENABLE` | `TraceEnable` | TRACE メソッド: 危ない値 |  |
| `PG-PASSWORD-ENCRYPTION` | `password_encryption` | パスワードの保存形式: 既定の変化 (md5 → 14: scram-sha-256)・危ない値 |  |
| `PG-HBA-TRUST` | `hba` | pg_hba.conf の trust: 危ない値 |  |
| `PG-HBA-MD5` | `hba (値 `\smd5(\s\|$)`)` | pg_hba.conf の md5: 非推奨・削除 | 非推奨 18 |
| `PG-HBA-PASSWORD` | `hba` | pg_hba.conf の password (平文): 危ない値 |  |
| `PG-SSL-MIN-PROTOCOL` | `ssl_min_protocol_version` | TLS の最低の版: 既定の変化 (12: TLSv1 → 13: TLSv1.2)・危ない値 |  |
| `PG-LISTEN-ALL` | `listen_addresses` | 待ち受けるアドレス: 危ない値 |  |
| `MYSQL-DEFAULT-AUTH-PLUGIN` | `default_authentication_plugin` | default_authentication_plugin: 危ない値・非推奨・削除 | 非推奨 8.0.27, 削除 8.4 |
| `MYSQL-NATIVE-PASSWORD` | `mysql_native_password (値 `^(on\|1\|true\|force)$`)` | mysql_native_password のプラグイン: 既定の変化 (ON → 8.4: OFF)・非推奨・削除 | 非推奨 8.4, 削除 9.0 |
| `MYSQL-QUERY-CACHE` | `^query_cache_` | クエリキャッシュ: 非推奨・削除 | 非推奨 5.7.20, 削除 8.0 |
| `MYSQL-TX-ISOLATION` | `^tx_(isolation\|read_only)$` | tx_isolation / tx_read_only: 非推奨・削除 | 非推奨 5.7.20, 削除 8.0 |
| `MYSQL-EXPIRE-LOGS-DAYS` | `expire_logs_days` | expire_logs_days: 非推奨・削除 | 非推奨 8.0 |
| `MYSQL-LOCAL-INFILE` | `local_infile` | LOAD DATA LOCAL: 既定の変化 (ON → 8.0.2: OFF)・危ない値 |  |
| `DOCKER-TCP-NO-TLS` | `hosts (値 `tcp://`)` | TLS なしの TCP での待ち受け: 危ない値・非推奨・削除 | 非推奨 26.0 |
| `DOCKER-GRAPH` | `graph` | graph (データの置き場所): 非推奨・削除 | 非推奨 17.05, 削除 23.0 |
| `DOCKER-ICC` | `icc` | コンテナ間の通信 (icc): 危ない値 |  |
| `DOCKER-INSECURE-REGISTRIES` | `insecure-registries` | TLS を検証しないレジストリ: 危ない値 |  |
| `CONTAINERD-REGISTRY-TLS` | `\.registry\.configs\..*\.tls\.` | CRI の registry.configs.*.tls: 非推奨・削除 | 非推奨 1.5, 削除 2.0 |
| `CONTAINERD-REGISTRY-MIRRORS` | `\.registry\.(mirrors\|auths)\.\|\.registry\.configs\.[^.]+(\.[^.]+)*\.auth\.` | CRI の registry.mirrors / configs / auths: 非推奨・削除 | 非推奨 1.5 |
| `CONTAINERD-SKIP-VERIFY` | `insecure_skip_verify$` | レジストリの TLS を検証しない: 危ない値 |  |
| `KUBELET-ANONYMOUS-AUTH` | `authentication.anonymous.enabled` | kubelet の匿名アクセス: 危ない値 |  |
| `KUBELET-AUTHZ-ALWAYSALLOW` | `authorization.mode` | kubelet の認可: 危ない値 |  |
| `KUBELET-READONLY-PORT` | `readOnlyPort` | 認証なしの読み取り専用ポート: 危ない値 |  |

## 注意

- 規則集にない変化は分からない。リリースノートの候補 (`notify.releases`) で補うが、Claude の抜き出しは誤りうるので、
  候補は根拠のリンクを読んでから `rules.d` に置く
- ディストリは上流の既定を変えていることがある (Debian / Ubuntu の sshd_config は X11Forwarding yes を明示する、
  RHEL は crypto-policies で暗号を決める、など)。confops は **ファイルに書いてあること** と **上流の既定値** で評価する。
  root で動き host_root を使っていないときは `sshd -T` の実効値と読んだ値を照らし合わせ、違えば警告に載せる
  (`checks.sshd_t`。判定には使わない。ADR 0009)
- 次の版の候補を調べられないとき (`apt-cache` / `dnf` がない、dnf のキャッシュがない、root でないなど) は警告に載せ、
  前に出した `upcoming-*` を解消にしない。要らなければ `upgrades.check_candidates: false` (ADR 0015)
- `ssh.socket` (RHEL では `sshd.socket`) が待ち受けているホストでは、sshd_config のポートと、systemd が読み込んだポート・
  実際に待ち受けているポートを比べる (`checks.ssh_socket`。`OPENSSH-SOCKET-PORT`。ADR 0012)。アドレスは、
  ListenAddress で絞ったポートが全てのアドレスで待ち受けているときだけ知らせる (`OPENSSH-SOCKET-ADDRESS`。ADR 0014)。
  特定のアドレスどうしの違いと、名前で書いた ListenAddress は見ない。host_root を使うときと systemd がないときは調べない。sshd が直接待ち受けていて再起動を忘れている場合は分からない
- 暗号の方式 (sshd の Ciphers・MACs・KexAlgorithms・HostKeyAlgorithms、nginx・Apache の TLS のプロトコルと暗号スイート、
  crypto-policies) は見ない。[cbomops](https://github.com/tndkn1/cbomops) が見る (ADR 0008)
- nginx・Apache の「未設定」はファイルの全体で見る (ある server だけに書いていれば、他の server でも書いてあるものとして扱う)
- sshd の Match、Apache の `<If>` などの条件付きの区画の中身は、条件によらず読む (sshd は Match 以降を読まない)
- MariaDB は版と既定が MySQL と別の系統なので対象外

## 部品表 (SBOM / CBOM)

CI の実行ごとに、confops 自身の SBOM (CycloneDX 1.6 JSON) を x86_64 / aarch64 の Linux ごとに作り、
`sbom-<コミット>` という成果物に残す (ADR 0006)。リリースには x86_64 の SBOM と CBOM を添える (ADR 0017)。手元では `cargo cyclonedx --format json --spec-version 1.6 --describe binaries --target x86_64-unknown-linux-gnu --target-in-filename`。

暗号の部品表 (CBOM、CycloneDX 1.6 JSON) は `python3 -I scripts/cbom.py -o confops.cbom.cdx.json` で作り、CI では `cbom-<コミット>` に残す (ADR 0007)。
TLS 1.3 / 1.2 の暗号スイート・鍵交換 (X25519MLKEM768 が先頭)・証明書の検証の署名・信頼の起点と、それを実装するクレートを載せる。
暗号の使い方は依存のソースで確かめて手で書いたもので、rustls・aws-lc-rs などの版が確かめた版と違うと止まる。

設計上の判断は [docs/adr/](docs/adr/README.md) にある。

## ライセンス

[Apache License 2.0](LICENSE)。配布する書庫には、組み込んだ依存のライセンスの文 (`THIRD-PARTY-LICENSES`) も入れる。
