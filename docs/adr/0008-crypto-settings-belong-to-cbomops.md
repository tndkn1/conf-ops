# 0008. 暗号の方式の設定は cbomops に任せ、confops の規則には置かない

- 状態: 採用
- 日付: 2026-12-25 (決めたのは 2026-12-21)

## 背景

cbomops の `src/scan/confs.rs` は、sshd_config の Ciphers・MACs・KexAlgorithms・HostKeyAlgorithms・
PubkeyAcceptedAlgorithms (旧名 PubkeyAcceptedKeyTypes)・CASignatureAlgorithms・HostKey・RequiredRSASize と、
nginx の ssl_protocols・ssl_ciphers など、Apache の SSLProtocol・SSLCipherSuite などを Include を辿って読み、
弱い方式 (`SSH-WEAK-ALGORITHM`) や耐量子の鍵交換がないこと (`PQC-SSH-KEX`)、古い TLS を知らせている。
confops の組み込みの規則にも同じ鍵を見るものがあり (OPENSSH-WEAK-CIPHERS など 7 件)、両方を入れたホストでは
同じ行が 2 つのチャンネルに 2 回知らされる。直す人は同じでも、受容リストや解消の扱いが 2 か所に分かれる。

## 決定

- 暗号の方式の設定 (sshd の Ciphers・MACs・KexAlgorithms・HostKeyAlgorithms・PubkeyAcceptedAlgorithms・
  CASignatureAlgorithms の値、nginx・Apache の ssl_protocols / ssl_ciphers / SSLProtocol / SSLCipherSuite、
  crypto-policies) は cbomops が見る。confops の組み込みの規則には置かない
- 組み込みの規則から次の 7 件を外す: OPENSSH-SSH-RSA-SHA1、OPENSSH-WEAK-KEX、OPENSSH-KEX-DEFAULT、
  OPENSSH-WEAK-CIPHERS、OPENSSH-WEAK-MACS、NGINX-SSL-PROTOCOLS、APACHE-SSLPROTOCOL
- 暗号に関わっても「方式の強さ」でないものは confops に残す:
  - 鍵の名前が変わっただけの旧名 (PubkeyAcceptedKeyTypes・HostbasedAcceptedKeyTypes。値は見ない)
  - 更新で効かなくなる設定 (OPENSSH-DSA-HOSTKEY。10.0 で DSA の HostKey が読まれなくなること。
    鍵の弱さそのものは cbomops が知らせる)
  - TLS の圧縮 (APACHE-SSLCOMPRESSION。cbomops は SSLCompression を読んでいない)
- 試験 (`tests/openssh_rules.rs`) で、OpenSSH の組み込みの規則が上の暗号の鍵を見ていないことを確かめる

## 検討した他の案

- 両方で持ち、規則に `owner: cbomops` を付けて既定で外す: 規則の形が増え、外したものの根拠と試験を保つ手間が残る。
  使わない規則は自作の規則 (`rules.d`) で足せるので、組み込みからは消す
- confops に寄せて cbomops から外す: cbomops は暗号資産の台帳 (CBOM) が目的で、設定の暗号の方式もその一部。
  台帳と知らせを分けると台帳が欠ける

## 結果

- 同じ行が 2 回知らされなくなる。暗号の方式の受容は cbomops の accepted.tsv だけでよい
- **失うもの**: 版で暗号の **既定が変わる** ことの予告 (OpenSSH 10.0 でサーバが有限体の DH を既定で使わなくなる、
  nginx 1.23.4 で ssl_protocols の既定に TLSv1.3 が入る、など) は cbomops にはない。要るなら cbomops 側に
  「既定の変化」を足すか、confops の rules.d に自作の規則として置く
- cbomops を入れていないホストでは暗号の方式は見られない (README の注意に書く)
