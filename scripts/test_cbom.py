#!/usr/bin/env python3
"""scripts/cbom.py の試験。python3 -I scripts/test_cbom.py

CBOM に書く暗号の使い方が、rustls 0.23.49 (aws-lc-rs) の振る舞いと合っていることを確かめる。
"""

import importlib.util
import pathlib
import sys
import unittest

_spec = importlib.util.spec_from_file_location("cbom", pathlib.Path(__file__).resolve().parent / "cbom.py")
cbom = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cbom)

ALG = "crypto/algorithm/"
PQ_KX = {ALG + "X25519MLKEM768", ALG + "ML-KEM-768"}
ML_DSA = {ALG + "ML-DSA-44", ALG + "ML-DSA-65", ALG + "ML-DSA-87"}
RSA = {ALG + "RSA-PSS", ALG + "RSA-PKCS1-v1_5"}
EC_SIG = {ALG + "ECDSA-P-256", ALG + "ECDSA-P-384", ALG + "ECDSA-P-521", ALG + "Ed25519"}


def suites(doc, version):
    for c in doc["components"]:
        props = c.get("cryptoProperties", {}).get("protocolProperties")
        if props and props["version"] == version:
            return {s["name"]: set(s["algorithms"]) for s in props["cipherSuites"]}
    raise AssertionError(f"TLS {version} がない")


class CbomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = cbom.build(0)

    def test_tls12_has_no_post_quantum(self):
        # rustls の pq/hybrid.rs・pq/mlkem.rs の usable_for_version は TLS 1.3 だけ。ML-DSA も TLS 1.2 の署名にない
        for name, algs in suites(self.doc, "1.2").items():
            self.assertFalse(algs & PQ_KX, name)
            self.assertFalse(algs & ML_DSA, name)

    def test_tls13_keeps_post_quantum(self):
        for name, algs in suites(self.doc, "1.3").items():
            self.assertIn(ALG + "X25519MLKEM768", algs, name)
            self.assertTrue(algs & ML_DSA, name)

    def test_tls12_signatures_follow_suite(self):
        # aws_lc_rs/tls12.rs の TLS12_ECDSA_SCHEMES / TLS12_RSA_SCHEMES
        for name, algs in suites(self.doc, "1.2").items():
            if "_ECDSA_" in name:
                self.assertFalse(algs & RSA, name)
                self.assertEqual(algs & EC_SIG, EC_SIG, name)
            else:
                self.assertIn("_RSA_", name)
                self.assertFalse(algs & EC_SIG, name)
                self.assertEqual(algs & RSA, RSA, name)

    def test_tls13_has_no_rsa_pkcs1(self):
        # RFC 8446 4.2.3。rustls の SignatureScheme::supported_in_tls13
        for name, algs in suites(self.doc, "1.3").items():
            self.assertNotIn(ALG + "RSA-PKCS1-v1_5", algs, name)

    def test_http_clients_are_version_checked(self):
        # TLS の版・信頼の起点の選び方は ureq と reqwest が決めるので、両方を版の検査に入れる
        self.assertIn("ureq", cbom.VERIFIED)
        self.assertIn("reqwest", cbom.VERIFIED)

    def test_version_drift_fails_closed(self):
        found = {n: [v] for n, v in cbom.VERIFIED.items()}
        self.assertEqual(cbom.check_versions(found), [])
        found["rustls"] = ["0.0.0"]
        self.assertEqual(len(cbom.check_versions(found)), 1)
        del found["rustls"]
        self.assertEqual(len(cbom.check_versions(found)), 1)

    def test_no_dangling_refs(self):
        self.assertEqual(set(cbom.refs_used(self.doc)) - cbom.refs_defined(self.doc), set())


if __name__ == "__main__":
    sys.exit(unittest.main())
