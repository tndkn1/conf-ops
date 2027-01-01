# confops

Rust の単一バイナリ。運用の形 (状態 DB・通知の再送と解消・受容リスト・低負荷) は https://github.com/tndkn1/sbom-ops と https://github.com/tndkn1/cbomops に合わせている。

- テスト: `cargo test` (tests/pipeline.rs は 127.0.0.1 の偽の Slack に送る。版と候補は設定で与え、外へは接続しない)
- `cargo clippy --all-targets` の警告は 0 に保つ。整形は `cargo fmt` (rustfmt.toml)。CI で `cargo fmt --check` を確かめている
- 規則 (`rules/*.yaml`) を足す・変えるときは:
  - 根拠の URL (`refs`) を必ず書く (公式のリリースノート・マニュアル。試験で確かめている)。版・既定値は根拠で確かめたものだけ
  - 確かめきれない版は書かない (removed を空にし、detail に「予定」と書く)
  - 新しいファイルは `src/rules.rs` の BUILTIN に足す
  - README の「規則」の表を直す (rules/*.yaml から作る。手で書き換えない)
  - OpenSSH の規則は `tests/openssh_rules.rs` に当たる例・当たらない例を足す (例のない規則は試験で落ちる)
  - 暗号の方式 (Ciphers・MACs・KexAlgorithms・ssl_protocols など) の規則は置かない。cbomops が見る (ADR 0008)
- 設定の読み方 (`src/parse/`) を変えるときは、そのファイルの試験に実際の設定の例を足す
- 通知の文言・記号・並び (今の設定 → 更新で変わったこと → 次の更新の前に確認 → 解消 → 候補 → 版 → 警告) も仕様の一部 (tests/pipeline.rs)
- 試験から外へ接続しない。Claude API は SDK の mock で確かめる (src/releases.rs)
- 暗号のクレート (rustls・aws-lc-rs など `scripts/cbom.py` の `VERIFIED`) を上げたら、上げた版のソースで既定の暗号スイート・鍵交換・署名を確かめ、
  `scripts/cbom.py` の表と `VERIFIED` を同じコミットで直す (ADR 0007)。`scripts/` の Python は `ruff check` / `ruff format`、
  試験は `python3 -I scripts/test_cbom.py`
- 版の上げ方とリリースの手順は `CONTRIBUTING.md` (ADR 0017・0018)。実環境の設定・ホスト名・ログ・個人のメールアドレスをコミットしない (ADR 0016)
- 設定は `deny_unknown_fields`。項目を足したら `config/confops.example.yaml` にも書く (試験で読み込みを確かめている)
- 設計上の判断 (依存・外部コマンドの追加や変更、運用の形を変える・sbom-ops と違える、状態 DB・検出の同一性・検出の種類、
  AI の使い方、対応するソフトウェアや OS の範囲など) は `docs/adr/` に ADR を同じコミットで足す。書く場面と書き方は `docs/adr/README.md`。
  採用済みの ADR は書き換えず、覆すときは新しい ADR で置き換える
