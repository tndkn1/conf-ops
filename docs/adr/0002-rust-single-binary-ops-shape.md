# 0002. Rust の単一バイナリで、運用の形は sbom-ops / cbom-ops に合わせる

- 状態: 採用
- 日付: 2026-12-21

## 背景

設定ファイルの脆弱な設定と、版の更新で既定値・推奨・書き方が変わる設定を毎日見つけて Slack に通知したい。
同じ種類の日次運用ツールとして sbom-ops (Python + Go) と cbom-ops (Rust) を運用している。
Ubuntu / Debian と RHEL 系の両方に入れる必要がある。

## 決定

- cbom-ops と同じく Rust で書き、依存を静的に含めた単一バイナリとして配る (rusqlite は `bundled`)。
  期間の解析・ログ・host_root・低負荷化・RSS / Atom の読み方・Claude API の呼び方は cbom-ops のものを写して使う
- 運用の形は合わせる: 状態 DB、送れたものだけ通知済みにする再送、解消で止まる通知、期限付きの受容リスト、
  `nice 19` + `ionice idle`、終了コードの意味 (0 / 1 / 2 / 3)
- **分割スキャンはしない** (sbom-ops / cbom-ops と違える): 設定ファイルを読むのは数十 ms で、単位ごとの周期や
  `scan_budget` を持つ意味がない。毎回全ての対象を評価する
- 出力は日ごとの結果 (`results/<日付>/findings.json`) とし、SBOM / CBOM のような標準の形式は出さない (当てはまるものがない)
- 設定ファイルの TOML (containerd) を読むために `toml` クレートを足す

## 検討した他の案

- cbom-ops の `config` 単位を広げる: cbom-ops は暗号資産の台帳 (CBOM) が目的で、「版で変わる設定」は暗号に限らない。
  規則の形も検出の種類も違うので別にした
- Go (sbom-ops の Go 版に揃える): 2 つの実装を spec で同期させる手間を増やしたくない。cbom-ops と部品を共有できる Rust にした

## 結果

- 運用者は sbom-ops / cbom-ops と同じ考え方で設定・調整できる。運用の形を違えるときは ADR を書く
- 部品は写しなので、cbom-ops 側の修正 (例: フィードの読み方) は手で取り込む必要がある
