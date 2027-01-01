# 0010. 上書きされて効いていない設定を `overridden` として知らせ、危ない値に版の上限 (`until`) を付けられるようにする

- 状態: 採用
- 日付: 2026-12-25

## 背景

sshd は同じ鍵を最初に得た値で使う (sshd_config(5)「Unless noted otherwise, for each keyword, the first obtained value will be used」)。
Ubuntu の sshd_config は先頭で `Include /etc/ssh/sshd_config.d/*.conf` を読むので、運用者が sshd_config の下の方に
`PasswordAuthentication no` と書いても、drop-in の `PasswordAuthentication yes` が勝つ。これまでの規則は実効値
(drop-in の yes) だけを見ていたので、「書いた no が効いていない」ことは知らせていなかった。

また、CVE-2024-6387 の暫定対策 `LoginGraceTime 0` は、修正前の版では残す意味があり (LOW)、修正済みの版 (9.8 以降) では
消すべきもの (MEDIUM) になる。今の規則の形は危ない値に「この版から」(`since`) しか書けず、版の範囲で重大度を変えられなかった。

## 決定

- 規則に `overridden: {severity, detail, fix}` を足す。同じ鍵が何度も書かれ、効かない出現の値が効いている値と違うとき、
  **効かない出現の場所** に種類 `overridden` の検出を作る。詳細には効いている値とその場所を書く
  - 最初の値が効く読み方 (sshd) と最後の値が効く読み方 (postgresql.conf / my.cnf) だけで見る。全ての出現が効く読み方
    (nginx・Apache・JSON など) と、何度も書ける鍵 (`multi`) は見ない
  - 同じ値の重複は知らせない。値は大文字小文字を区別しない。OpenSSH では `sshd -T` との照らし合わせ (ADR 0009) と同じ揃え方を使い、
    `2m` と `120`、`without-password` と `prohibit-password` も同じ値として扱う
  - 今の設定の検出として扱う (`min_severity` で通知の可否を決める。通知では「今の設定」の節)
- 危ない値 (`insecure`) に `until` を足す。`[since, until)` の版で判定する。版が分からないときは `until` だけの条件は判定する
- OpenSSH では、認証に関わる鍵 (PasswordAuthentication・PermitRootLogin など 6 個) を HIGH、それ以外の 1 つだけ書ける
  12 個を MEDIUM の `overridden` の規則にする (OPENSSH-OVERRIDDEN-AUTH / OPENSSH-OVERRIDDEN)

## 検討した他の案

- 実効値の検出の詳細に「上書きされている」と書き足すだけ: 実効値が危なくない (書いた yes が no に上書きされている) ときに
  知らせられない。直す場所 (書いた行) も示せない
- 全ての鍵で `overridden` を見る: sshd には何度も書ける鍵 (Port・ListenAddress・HostKey・AcceptEnv など) があり、
  規則の側で鍵を選ぶ方が誤りが少ない
- `until` の代わりに規則を 2 つに分ける: 同じ行の同じ値に 2 つの規則が当たり、受容リストも 2 行要る

## 結果

- 検出の種類が 1 つ増える (`overridden`)。検出の同一性 (ADR 0005) は変えない。場所は効かない出現の行
- 旧名と新しい名前 (ChallengeResponseAuthentication と KbdInteractiveAuthentication) は別の鍵として読むので、
  その間の上書きはまだ見ない (同じ鍵として読むには `parse/sshd.rs` で旧名を寄せる。次の段で決める)
- README の「規則の書き方」と検出の種類の説明に `overridden` と `until` を書く
