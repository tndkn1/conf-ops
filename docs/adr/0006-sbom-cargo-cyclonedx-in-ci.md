# 0006. SBOM は CI で cargo-cyclonedx により CycloneDX 1.6 の JSON で作り、成果物に残す

- 状態: 採用
- 日付: 2026-12-21

## 背景

confops は 170 余りのクレートを静的に含む単一バイナリで、root で動く。何が入っているかを後から確かめられるよう、
ビルドごとに SBOM を残したい (issue #3)。ADR 0002 の「SBOM / CBOM のような標準の形式は出さない」は
confops が **ホストを評価した結果** の形式の話で、confops **自身** の部品表はこれとは別に要る。

今の CI にはリリースを作る job がない (タグの push で CI は走るが、配る成果物を作っていない)。

## 決定

- CI に `sbom` job を足し、push と PR のたびに `cargo cyclonedx` (cargo-cyclonedx 0.5.10。`--version` と `--locked` で固定して入れる) で
  CycloneDX 1.6 の JSON を作る
- 対応するアーキテクチャ (README のとおり x86_64 / aarch64 の Linux) ごとに `--target` を付けて 1 つずつ作る。
  プラットフォームで依存が違う (例: ring は Linux の通常の依存には入らない) ので、全ターゲットをまとめた SBOM にはしない
- `--describe binaries` で配るバイナリ `confops` を主体にする。ビルド時の依存 (cc・cmake など aws-lc-sys のビルドに使うもの) も含める
  (配るバイナリに入らなくても、サプライチェーンの一部なので)
- `SOURCE_DATE_EPOCH` をコミットの時刻にして、同じコミットからは同じ SBOM ができるようにする
- 作った後で `Cargo.lock` が変わっていないこと、主体が `confops` で主要な依存が載っていることを確かめ、
  `actions/upload-artifact` (SHA で固定) で `sbom-<コミット>` という成果物に残す
- リリースの job を作るときは、同じ SBOM をリリースの成果物に添える (今は配る成果物がないので添える先がない)

## 検討した他の案

- syft でソースのツリーか作ったバイナリを読む: Cargo.lock は読めるが、フィーチャやターゲットで実際に入る依存を
  Cargo の解決どおりには絞れない。sbom-ops でホストを調べるのには使っているが、ここでは Cargo の解決を使う cargo-cyclonedx のほうが正確
- `cargo auditable` でバイナリに依存の一覧を埋め込む: 配ったバイナリから依存を辿れるのは利点だが、CycloneDX の文書そのものは別に要る。
  配る仕組みを作るときにあらためて考える
- リポジトリに SBOM をコミットしておく: 依存の更新のたびに手で作り直す必要があり、ずれても気づけない。CI で毎回作る
- `--no-build-deps` でビルド時の依存を外す: 配るバイナリの中身だけになるが、ビルドに使う依存の脆弱性や差し替えを追えなくなる

## 結果

- PR と main の CI の実行ごとに、ターゲットごとの `confops_bin_<ターゲット>.cdx.json` が成果物として残る
  (保存期間はリポジトリの設定。今は 90 日)
- 依存を変えれば SBOM も自動で変わるので、手で直すものはない。cargo-cyclonedx の版を上げるときは `ci.yml` の版を直す
- 暗号 (TLS など) の部品表 (CBOM) は cargo-cyclonedx では作れないので、別に扱う
