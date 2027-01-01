# 0013. OpenSSH の旧名は、別名になった 8.7 以降だけ新しい名前と同じ設定として上書きを見る

- 状態: 採用
- 日付: 2026-12-27

## 背景

ADR 0010 の `overridden` は鍵の名前ごとに見るので、旧名 (ChallengeResponseAuthentication) と新しい名前
(KbdInteractiveAuthentication) の間の上書きを見逃す。drop-in に `ChallengeResponseAuthentication yes` があると、
sshd_config の `KbdInteractiveAuthentication no` は効かない。

上流の servconf.c では、8.7 から ChallengeResponseAuthentication と SkeyAuthentication が KbdInteractiveAuthentication の
別名になった。8.6 では前の 2 つは別の扱いだった (ChallengeResponseAuthentication は独立した設定、SkeyAuthentication は廃止)。
実物の sshd の実効値 (kbdinteractiveauthentication) を 2026-12-27 に確かめた。

| 書いた順 | 8.0p1 (Rocky 8) | 9.9p1 (Rocky 9) | 10.2p1 (Ubuntu) |
|---|---|---|---|
| ChallengeResponse yes → KbdInteractive no | yes | yes | yes |
| KbdInteractive no → ChallengeResponse yes | yes | no | no |

8.0 では順によらず、ChallengeResponseAuthentication が yes なら yes になる。先に書いた方が勝つのは 8.7 以降だけ。

## 決定

- 対象の版が 8.7 以降のときだけ、3 つの名前を同じ設定として `overridden` を判定する。詳細には効いている側の鍵の名前も書く
- 8.7 より前と、版が分からないときは別の設定として扱う (同じ名前どうしの上書きは見る)
- `sshd -T` との照らし合わせ (ADR 0009) も揃える。出力に challengeresponseauthentication があれば別の設定として比べ、
  なければ先に書いた方だけを比べる

## 検討した他の案

- 読むとき (`Doc` を作るとき) に旧名を新しい名前へ置き換える: 旧名の規則 (OPENSSH-CHALLENGERESPONSE) が当たらなくなる。
  版が分からない段階なので、8.0 で誤る
- 版によらず同じ設定とみなす: RHEL 8 で、効いている行を「効いていない」と HIGH で知らせてしまう
- 規則の YAML に別名を書けるようにする: 今必要なのは OpenSSH のこの 1 組だけ

## 結果

- PubkeyAcceptedKeyTypes などの旧名の間の上書きは見ない (暗号の方式の鍵で、cbomops の範囲。ADR 0008)
- 8.7 より前の「ChallengeResponseAuthentication yes が KbdInteractiveAuthentication no を打ち消す」状態は規則では知らせない
- 8.7 をまたぐ更新で効く値が変わることは、更新の前には知らせない
