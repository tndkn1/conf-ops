# 0020. main への push では、PR で確かめた `rhel` と `secrets` を動かし直さない

- 状態: 採用
- 日付: 2026-12-30

## 背景

CI は PR と main への push の両方で全ジョブを動かしていた。main への push はどれも PR のマージで、中身は PR で確かめた
ものと同じになる。2026-12-21〜29 の約 835 分のうち、main への push が約 340 分で、その半分以上が Rocky Linux 8・9・10 の
`rhel` (1 回あたり約 15 分、ADR 0011) だった。非公開のリポジトリなので、この分数は月の無料枠から引かれる。

## 決定

- `rhel` と `secrets` に `if: github.event_name != 'push' || startsWith(github.ref, 'refs/tags/')` を付け、
  PR とタグでは動かし、main への push では動かさない
- `test`・`audit`・`sbom` は main への push でも動かす。`sbom` は main のコミットごとに SBOM と CBOM を成果物に残すため、
  3 つとも PR が使うキャッシュ (`test` は Swatinem/rust-cache、`audit` と `sbom` は ADR 0019 の道具のキャッシュ) を main に作るため。
  `audit` は、コードを変えなくても新しい勧告で落ちることがあるので、main でも見ておく
- タグの push では、これまでどおり全ジョブを動かす

## 検討した他の案

- main への push の CI をやめる: いちばん減るが、main のコミットの SBOM・CBOM が残らず、PR が使うキャッシュも作られなくなる
- 動かすジョブを paths で絞る: 変えたファイルと確かめる範囲の対応を保つ手間が増え、漏れたときに気づきにくい
- そのままにする: PR と同じ確認をもう一度するだけで、分かることが増えない

## 結果

- main への push の分数は、`rhel` と `secrets` の分 (約 190 分/9 日) が減る見込み
- PR を通さずに main へ直接 push すると、RHEL 系と秘密のスキャンが動かない。main への変更は PR で行う
- PR のマージの前に main が先に進んでいると、マージした結果の組み合わせは `rhel` で確かめられない。気になるときは PR を
  最新の main に合わせてから、もう一度 CI を通す
