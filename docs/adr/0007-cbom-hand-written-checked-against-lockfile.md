# 0007. CBOM は暗号の使い方を手で書いたスクリプトで作り、暗号のクレートの版が変わったら CI を止める

- 状態: 採用
- 日付: 2026-12-21

## 背景

confops は Slack・リリースノート (ureq) と Claude API (reqwest) に https でつなぐ。そのため TLS (rustls + aws-lc-rs) と
証明書の検証を依存として使っている。暗号の部品表 (CBOM) も CycloneDX で残したい (issue #3)。

cargo-cyclonedx (ADR 0006) が出すのはクレートの一覧だけで、どのアルゴリズム・プロトコル・暗号スイートを使うかは載らない。
Rust の依存の中の暗号の使い方を自動で拾える道具は、手元にも CI にもない。
cbom-ops の CBOM はホストの暗号資産 (証明書・鍵・設定) の台帳で、プログラム自身の部品表を作るものではない。

## 決定

- `scripts/cbom.py` で CycloneDX 1.6 の CBOM を作る。暗号の使い方 (アルゴリズム・TLS の版と暗号スイート・鍵交換・証明書の検証の署名・
  信頼の起点・それを実装するクレート) はスクリプトに手で書く。書いてよいのはクレートのソースで確かめたことだけ
  - rustls 0.23.49 の aws-lc-rs の `DEFAULT_CIPHER_SUITES` / `DEFAULT_KX_GROUPS` / 証明書の検証の署名の一覧
    (feature は `tls12` と `prefer-post-quantum`、`fips` は使わない)
  - ureq と reqwest はどちらも TLS 1.2 / 1.3 を許し、aws-lc-rs の既定の CryptoProvider を使う
  - 信頼の起点は、ureq が webpki-roots (Mozilla の CA の一覧を組み込む)、reqwest が rustls-platform-verifier
    (Linux では OS の証明書ストアを読み webpki で検証する)
  - sha2 / hmac は anthropic の webhook の署名の検証用で、confops からは呼ばない。入ってはいるので載せる
  - ring は Linux (x86_64 / aarch64) の通常の依存に入らないので載せない
- 確かめたクレートの版をスクリプトの `VERIFIED` に持つ。`Cargo.lock` の版が 1 つでも違えば、CBOM を作らずに終了コード 1 で止める
  (確かめていない内容の CBOM を出さない)
- CI の `sbom` job で作り、`cbom-<コミット>` という成果物に残す。時刻は SBOM と同じく `SOURCE_DATE_EPOCH`
- 鍵や証明書の中身は載せない (confops は自分の鍵を持たない)
- `scripts/` の Python は ruff で検査と整形の確認をする (`ruff.toml`、ruff は版を固定して入れる)

## 検討した他の案

- CBOM を作らず、拾えていないと書くだけにする: TLS の設定は依存の既定に頼っていて、依存を上げると黙って変わりうる。
  版が変わったら止まる形にすれば、その変化を確かめるきっかけにもなる
- CBOM の JSON をそのままリポジトリに置く: 版や purl を手で合わせ続ける必要があり、ずれに気づけない。
  版は `Cargo.lock` と照らし、JSON は毎回作る
- CI で CycloneDX のスキーマで検証する: スキーマと jsonschema (とその依存) を固定して取ってくる手間に見合わない。
  スクリプトを直すときに手元でスキーマ (CycloneDX/specification の 1.6.1) で検証する。CI では参照の切れ (定義のない bom-ref) だけを確かめる
- Rust で書いて confops のサブコマンドにする: confops の利用者には要らない機能で、配るバイナリと攻撃面が増える

## 結果

- 暗号のクレート (rustls・aws-lc-rs など `VERIFIED` に並べたもの) を上げると、CI の `sbom` job が落ちる。
  上げた版のソースで既定の暗号スイート・鍵交換・署名の一覧を確かめ直し、スクリプトの表と `VERIFIED` を同じコミットで直す
- 新しく暗号を使う依存を足したときは、自動では気づけない。依存を足す ADR を書くときに、CBOM に載せるかを考える
- 載せていないもの: AWS-LC が中に持つが rustls から使わないアルゴリズム、ビルド時と試験の依存
