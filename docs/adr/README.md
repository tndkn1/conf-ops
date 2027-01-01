# 設計判断の記録 (ADR)

confops で下した設計上の判断を、1 件 1 ファイルで残す。コードや README を読めば「何をしているか」は分かるが、
「なぜそうしたか」「何を捨てたか」は残らないので、それをここに書く。

## いつ書くか

次のどれかに当たる変更をするときは、同じコミットで ADR を足す (または既存の ADR を置き換える)。

- 依存クレート・外部コマンドを足す、外す、別のものに替える
- 運用の形 (分割スキャン・状態 DB・通知の再送と解消・受容リスト・低負荷) を変える、または sbom-ops と違う形にする
- 検出の同一性・種類、状態 DB のスキーマ、規則の形式、通知の文言・並びの方針を変える
- 秘密情報の扱い、AI (Claude API) の使い方を変える
- 規則の重大度や分類の考え方を変える (個々の規則の追加だけなら不要)
- 対応するソフトウェア・OS・ディストリの範囲を変える
- あとから「なぜこうなっているのか」と聞かれそうな、他の案と比べて選んだもの

迷ったら書く。数行で足りる。

## 書き方

1. [template.md](template.md) を `NNNN-短い名前.md` に写す (番号は 4 桁の連番。欠番にしない)
2. 状態は `提案` → `採用`。後で覆すときは元の ADR を消さずに状態を `廃止 (NNNN で置き換え)` にし、新しい ADR を足す
3. 採用した ADR の本文は書き換えない (誤字と、置き換えの注記だけは直してよい)
4. 下の一覧に 1 行足す

あとから過去の判断を書き起こしたものは、日付の横に「(遡って記録)」と付ける。

## 一覧

| 番号 | 題 | 状態 |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | 設計判断を ADR として残す | 採用 |
| [0002](0002-rust-single-binary-ops-shape.md) | Rust の単一バイナリで、運用の形は sbom-ops / cbom-ops に合わせる | 採用 |
| [0003](0003-versioned-rulebook-ai-proposes-only.md) | 版で変わる設定は根拠付きの規則集で持ち、AI は候補を作るだけにする | 採用 |
| [0004](0004-versions-from-package-db-and-cache.md) | 版はパッケージ DB、次の版はパッケージ管理のキャッシュ、前回の版は状態 DB から得る | 採用 |
| [0005](0005-finding-identity-and-kinds.md) | 検出の同一性は「対象 + 規則 + 種類 + 場所」とし、版の変化の知らせは別の下限で通知する | 採用 |
| [0006](0006-sbom-cargo-cyclonedx-in-ci.md) | SBOM は CI で cargo-cyclonedx により CycloneDX 1.6 の JSON で作り、成果物に残す | 採用 |
| [0007](0007-cbom-hand-written-checked-against-lockfile.md) | CBOM は暗号の使い方を手で書いたスクリプトで作り、暗号のクレートの版が変わったら CI を止める | 採用 |
| [0008](0008-crypto-settings-belong-to-cbomops.md) | 暗号の方式の設定は cbomops に任せ、confops の規則には置かない | 採用 |
| [0009](0009-sshd-t-cross-check.md) | sshd の実効値は設定ファイルの解析で判定し、使えるときだけ `sshd -T` と照らし合わせる | 採用 |
| [0010](0010-overridden-kind-and-insecure-until.md) | 上書きされて効いていない設定を `overridden` として知らせ、危ない値に版の上限 (`until`) を付けられるようにする | 採用 |
| [0011](0011-ci-rocky-8-9-10.md) | RHEL 系の確認は CI の Rocky Linux 8・9・10 のコンテナで行い、Rust は rustup で入れる | 採用 |
| [0012](0012-ssh-socket-port-check.md) | ssh.socket の待ち受けのポートを `systemctl show` と /proc/net/tcp で調べ、sshd_config と違えば検出にする | 採用 |
| [0013](0013-openssh-alias-override.md) | OpenSSH の旧名は、別名になった 8.7 以降だけ新しい名前と同じ設定として上書きを見る | 採用 |
| [0014](0014-ssh-socket-any-address.md) | ssh.socket のアドレスは、絞ったつもりのポートが全てのアドレスで待ち受けているときだけ検出にする | 採用 |
| [0015](0015-dnf-candidate-under-hardened-unit.md) | dnf には自分用のログの置き場所とキャッシュへの書き込みだけを許し、候補を調べられなければ警告する | 採用 |
| [0016](0016-public-release.md) | 公開版は Apache-2.0 とし、独立した履歴で始める | 採用 |
| [0017](0017-release-binary-from-tag-as-draft.md) | タグからバイナリのリリースを下書きで作り、公開は人が行う | 採用 |
| [0018](0018-versioning-by-update-impact.md) | 版は SemVer の形で、更新の影響の大きさで決める | 採用 |
| [0019](0019-cache-ci-cargo-tools.md) | CI の cargo-audit と cargo-cyclonedx は版ごとに一度だけビルドし、actions/cache に置いたものを使う | 採用 |
| [0020](0020-ci-skip-rerun-on-main-push.md) | main への push では、PR で確かめた `rhel` と `secrets` を動かし直さない | 採用 |
