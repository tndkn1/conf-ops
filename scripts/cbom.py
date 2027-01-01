#!/usr/bin/env python3
"""confops 自身の CBOM (CycloneDX 1.6 JSON) を書き出す (ADR 0007)。

暗号を何にどう使っているかは Cargo のメタデータからは分からないので、ここに手で書く。
書いた内容は VERIFIED の版のソースで確かめたもの。Cargo.lock の版がこれと違えば、
確かめ直すまで止まる (fail closed)。確かめ直したら、下の表と VERIFIED を直す。

    python3 -I scripts/cbom.py [-o FILE]    # 既定は標準出力。時刻は SOURCE_DATE_EPOCH
"""

import argparse
import datetime
import json
import os
import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

# ソースで確かめた版。Linux (x86_64 / aarch64) の通常の依存に入るもの。ring は入らない
VERIFIED = {
    "rustls": "0.23.49",
    "aws-lc-rs": "1.20.0",
    "aws-lc-sys": "0.48.0",
    "rustls-webpki": "0.103.17",
    "webpki-roots": "1.0.12",
    "rustls-platform-verifier": "0.7.1",
    "rustls-native-certs": "0.8.5",
    "sha2": "0.11.3",
    "hmac": "0.13.0",
    # TLS の版・CryptoProvider・信頼の起点の選び方はこの 2 つが決める
    "ureq": "3.6.1",
    "reqwest": "0.13.5",
}

# (名前, primitive, parameterSetIdentifier, mode, cryptoFunctions, nistQuantumSecurityLevel)
# 量子の安全性の水準は、NIST の定義に当てはまるもの (AES・SHA-2・ML-KEM・ML-DSA は定義どおり、
# 古典の公開鍵暗号は 0) だけを書く
ALGORITHMS = [
    ("AES-256-GCM", "ae", "256", "gcm", ["encrypt", "decrypt"], 5),
    ("AES-128-GCM", "ae", "128", "gcm", ["encrypt", "decrypt"], 1),
    ("ChaCha20-Poly1305", "ae", "256", None, ["encrypt", "decrypt"], None),
    ("SHA-256", "hash", "256", None, ["digest"], 2),
    ("SHA-384", "hash", "384", None, ["digest"], 4),
    ("SHA-512", "hash", "512", None, ["digest"], 4),
    ("HMAC-SHA256", "mac", "256", None, ["tag"], None),
    ("HMAC-SHA384", "mac", "384", None, ["tag"], None),
    ("X25519MLKEM768", "key-agree", None, None, ["keygen", "encapsulate", "decapsulate"], None),
    ("ML-KEM-768", "kem", "768", None, ["keygen", "encapsulate", "decapsulate"], 3),
    ("X25519", "key-agree", "255", None, ["keygen", "keyderive"], 0),
    ("ECDH-P-256", "key-agree", "256", None, ["keygen", "keyderive"], 0),
    ("ECDH-P-384", "key-agree", "384", None, ["keygen", "keyderive"], 0),
    ("ECDSA-P-256", "signature", "256", None, ["verify"], 0),
    ("ECDSA-P-384", "signature", "384", None, ["verify"], 0),
    ("ECDSA-P-521", "signature", "521", None, ["verify"], 0),
    ("Ed25519", "signature", "255", None, ["verify"], 0),
    ("RSA-PSS", "signature", "2048-8192", None, ["verify"], 0),
    ("RSA-PKCS1-v1_5", "signature", "2048-8192", None, ["verify"], 0),
    ("ML-DSA-44", "signature", "44", None, ["verify"], 2),
    ("ML-DSA-65", "signature", "65", None, ["verify"], 3),
    ("ML-DSA-87", "signature", "87", None, ["verify"], 5),
    ("AWS-LC-DRBG", "drbg", None, None, ["generate"], None),
]

# 証明書の連鎖の検証に使える署名 (aws_lc_rs/mod.rs の SUPPORTED_SIG_ALGS。rustls-webpki が検証する)
SIG_VERIFY = [
    "ECDSA-P-256",
    "ECDSA-P-384",
    "ECDSA-P-521",
    "Ed25519",
    "RSA-PSS",
    "RSA-PKCS1-v1_5",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
]
# ハンドシェイクの署名。TLS 1.3 は RSA PKCS#1 を使わない (RFC 8446 4.2.3、SignatureScheme::supported_in_tls13)
SIG_TLS13 = [a for a in SIG_VERIFY if a != "RSA-PKCS1-v1_5"]
# TLS 1.2 はスイートで決まる (aws_lc_rs/tls12.rs の TLS12_ECDSA_SCHEMES / TLS12_RSA_SCHEMES)。ML-DSA は使わない
SIG_TLS12_ECDSA = ["Ed25519", "ECDSA-P-521", "ECDSA-P-384", "ECDSA-P-256"]
SIG_TLS12_RSA = ["RSA-PSS", "RSA-PKCS1-v1_5"]
# 鍵交換 (DEFAULT_KX_GROUPS。prefer-post-quantum で X25519MLKEM768 が先頭)。
# ハイブリッドと ML-KEM は usable_for_version が TLS 1.3 だけ (pq/hybrid.rs・pq/mlkem.rs) なので、TLS 1.2 には載せない
KX_TLS13 = ["X25519MLKEM768", "ECDH-P-384", "X25519", "ECDH-P-256"]
KX_TLS12 = ["ECDH-P-384", "X25519", "ECDH-P-256"]

# rustls 0.23.49 の aws-lc-rs の DEFAULT_CIPHER_SUITES (feature: tls12、fips なし)
TLS13_SUITES = [
    ("TLS_AES_256_GCM_SHA384", "0x13,0x02", ["AES-256-GCM", "SHA-384", "HMAC-SHA384"], SIG_TLS13),
    ("TLS_AES_128_GCM_SHA256", "0x13,0x01", ["AES-128-GCM", "SHA-256", "HMAC-SHA256"], SIG_TLS13),
    ("TLS_CHACHA20_POLY1305_SHA256", "0x13,0x03", ["ChaCha20-Poly1305", "SHA-256", "HMAC-SHA256"], SIG_TLS13),
]
TLS12_SUITES = [
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "0xC0,0x2C",
        ["AES-256-GCM", "SHA-384", "HMAC-SHA384"],
        SIG_TLS12_ECDSA,
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "0xC0,0x2B",
        ["AES-128-GCM", "SHA-256", "HMAC-SHA256"],
        SIG_TLS12_ECDSA,
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "0xCC,0xA9",
        ["ChaCha20-Poly1305", "SHA-256", "HMAC-SHA256"],
        SIG_TLS12_ECDSA,
    ),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "0xC0,0x30", ["AES-256-GCM", "SHA-384", "HMAC-SHA384"], SIG_TLS12_RSA),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "0xC0,0x2F", ["AES-128-GCM", "SHA-256", "HMAC-SHA256"], SIG_TLS12_RSA),
    (
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "0xCC,0xA8",
        ["ChaCha20-Poly1305", "SHA-256", "HMAC-SHA256"],
        SIG_TLS12_RSA,
    ),
]

# ライブラリ: 何を実装しているか (provides) と、confops での使われ方
LIBRARIES = {
    "aws-lc-rs": (
        [a[0] for a in ALGORITHMS],
        "rustls の暗号の実装 (CryptoProvider)。中身は aws-lc-sys (AWS-LC) を呼ぶ",
    ),
    "aws-lc-sys": ([], "AWS-LC (C) のバインディング。fips の feature は使わない"),
    "rustls": (
        ["crypto/protocol/tls-1.3", "crypto/protocol/tls-1.2"],
        "TLS 1.3 / 1.2 のクライアント。Slack・リリースノート (ureq) と Claude API (reqwest) の https",
    ),
    "rustls-webpki": (SIG_VERIFY, "サーバ証明書の検証 (X.509 の連鎖と署名)"),
    "webpki-roots": ([], "ureq (Slack の Webhook とリリースノートの取得) の信頼の起点: Mozilla の CA の一覧を組み込む"),
    "rustls-platform-verifier": (
        [],
        "reqwest (Claude API) の証明書の検証。Linux では OS の証明書ストアを読んで webpki で検証する",
    ),
    "rustls-native-certs": ([], "OS の証明書ストアを読む (rustls-platform-verifier から)"),
    "ureq": (
        [],
        "Slack の Webhook とリリースノートの取得。TLS 1.2 / 1.3、aws-lc-rs の既定の CryptoProvider、webpki-roots",
    ),
    "reqwest": (
        [],
        "Claude API (anthropic から)。TLS 1.2 / 1.3、aws-lc-rs の既定の CryptoProvider、rustls-platform-verifier",
    ),
    "sha2": (["SHA-256"], "anthropic の webhook の署名の検証用。confops からは呼ばない"),
    "hmac": (["HMAC-SHA256"], "anthropic の webhook の署名の検証用。confops からは呼ばない"),
}


def ref(name):
    return f"crypto/algorithm/{name}"


def lock_versions():
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    out = {}
    for p in lock["package"]:
        if p["name"] in VERIFIED:
            out.setdefault(p["name"], []).append(p["version"])
    return out


def check_versions(found):
    bad = []
    for name, want in VERIFIED.items():
        got = found.get(name, [])
        if got != [want]:
            bad.append(f"{name}: 確かめた版 {want} / Cargo.lock {', '.join(got) or '(なし)'}")
    return bad


def algorithm(name, primitive, param, mode, funcs, level):
    props = {"primitive": primitive, "executionEnvironment": "software-plain-ram", "cryptoFunctions": funcs}
    if param:
        props["parameterSetIdentifier"] = param
    if mode:
        props["mode"] = mode
    if level is not None:
        props["nistQuantumSecurityLevel"] = level
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref(name),
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
    }


def protocol(version, suites, kx):
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/protocol/tls-{version}",
        "name": f"TLS {version}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls",
                "version": version,
                "cipherSuites": [
                    {"name": n, "identifiers": [i], "algorithms": [ref(a) for a in algs + kx + sigs]}
                    for n, i, algs, sigs in suites
                ],
            },
        },
    }


def build(epoch):
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]
    ts = datetime.datetime.fromtimestamp(epoch, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    libs = [
        {
            "type": "library",
            "bom-ref": f"pkg:cargo/{n}@{VERIFIED[n]}",
            "name": n,
            "version": VERIFIED[n],
            "purl": f"pkg:cargo/{n}@{VERIFIED[n]}",
            "description": desc,
        }
        for n, (_, desc) in LIBRARIES.items()
    ]
    provides = [
        {"ref": f"pkg:cargo/{n}@{VERIFIED[n]}", "provides": [p if p.startswith("crypto/") else ref(p) for p in prov]}
        for n, (prov, _) in LIBRARIES.items()
        if prov
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {"components": [{"type": "application", "name": "scripts/cbom.py"}]},
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/confops@{cargo['version']}",
                "name": "confops",
                "version": cargo["version"],
            },
            "properties": [
                {
                    "name": "confops:cbom:scope",
                    "value": "Linux (x86_64 / aarch64) の通常の依存。ビルド時の依存と試験の依存は含めない",
                },
                {"name": "confops:cbom:not-covered", "value": "AWS-LC が内部に持つが rustls から使わないアルゴリズム"},
            ],
        },
        "components": [algorithm(*a) for a in ALGORITHMS]
        + [protocol("1.3", TLS13_SUITES, KX_TLS13), protocol("1.2", TLS12_SUITES, KX_TLS12)]
        + libs,
        "dependencies": [
            {"ref": f"pkg:cargo/confops@{cargo['version']}", "dependsOn": [lib["bom-ref"] for lib in libs]}
        ]
        + provides,
    }


def refs_defined(doc):
    return {c["bom-ref"] for c in doc["components"]} | {doc["metadata"]["component"]["bom-ref"]}


def refs_used(doc):
    for dep in doc["dependencies"]:
        yield dep["ref"]
        yield from dep.get("dependsOn", [])
        yield from dep.get("provides", [])
    for c in doc["components"]:
        for s in c.get("cryptoProperties", {}).get("protocolProperties", {}).get("cipherSuites", []):
            yield from s["algorithms"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-o", "--output", help="書き出す先 (既定は標準出力)")
    args = ap.parse_args()
    bad = check_versions(lock_versions())
    if bad:
        print(
            "cbom.py: 暗号のクレートの版が、確かめた版と違う。ソースで確かめ直して VERIFIED と表を直す:",
            file=sys.stderr,
        )
        for b in bad:
            print("  " + b, file=sys.stderr)
        return 1
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or int(datetime.datetime.now(datetime.UTC).timestamp())
    doc = build(epoch)
    dangling = sorted(set(refs_used(doc)) - refs_defined(doc))
    if dangling:
        print(f"cbom.py: 定義のない bom-ref を参照している: {dangling}", file=sys.stderr)
        return 1
    text = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
