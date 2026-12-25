# Copyright 2026 QGATE Research
# SPDX-License-Identifier: Apache-2.0
"""Unit + end-to-end tests for qgate-cbom-action. Run: python3 -m unittest discover -s tests -v"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SANITIZE = os.path.join(ROOT, "scripts", "sanitize_cbom.py")
SUMMARIZE = os.path.join(ROOT, "scripts", "summarize_readiness.py")
FIXTURE = os.path.join(ROOT, "fixtures", "sample-cbom-1.7.json")

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import sanitize_cbom  # noqa: E402
import summarize_readiness  # noqa: E402

# Sensitive strings deliberately planted in the fixture. None may survive.
PLANTED_SECRETS = [
    "3e671687-395b-41f5-a30f-a58921a69b79",          # serialNumber UUID
    "9fceb02d0ae598e95dc970b74767f19372d61af8",      # commit hash
    "git@github.com:acme-defense/secure-gateway.git",
    "https://github.com/acme-defense/secure-gateway",
    "acme-defense",
    "secure-gateway",
    "jane.doe@acme-defense.internal",
    "Jane Doe",
    "pki@acme-defense.internal",
    "gateway.acme-defense.internal",
    "Acme Defense",
    "/home/runner/work",
    "jwt_verify.py",
    "token_sign.py",
    "rsa_oaep.py",
    "ecdsa_p256.py",
    "handshake.go",
    "checksum.py",
    "encrypt.py",
    "C:\\\\build",
    "/etc/nginx/ssl",
    "nginx.conf",
    "edge.yaml",
    "project-orion",
    "custom_crypto.py",
    "owner:bob",
    "4a7d1ed414474e4033ac29ccb8653d9b",              # key id
    "b1946ac92492d2347c6235b4d2611184",
    "REDACTED-TEST-PLACEHOLDER-NOT-A-REAL-KEY",     # key material value
    "hsm-prod-01",
    "2026-12-24T18:02:11Z",                          # timestamp
    "cbomkit-theia",
    "pkg:pypi",
    "gateway-public-key",
]

LEAK_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "url": re.compile(r"(?i)\b(?:https?|git|ssh|file)://|\bgit@"),
    "repo_host": re.compile(r"(?i)github\.com|gitlab\.com|bitbucket"),
    "unix_abs_path": re.compile(r"(?:^|[\s\"'(=])/(?:home|etc|Users|tmp|var|opt|srv|root|build)/"),
    "windows_path": re.compile(r"[A-Za-z]:\\\\?"),
    "source_file": re.compile(r"(?i)\.(?:py|go|java|js|ts|rs|conf|yaml|yml|pem|key|crt)\b"),
    "uuid": re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    "commit_hash": re.compile(r"\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b"),
    "internal_host": re.compile(r"(?i)\.(?:internal|local|corp|lan)\b"),
    "sensitive_keys": re.compile(r'"(?:gitUrl|revision|commit|serialNumber|timestamp|authors|email|'
                                 r'location|occurrences|evidence|subjectName|issuerName|dependencies)"\s*:'),
}


def run(args, env=None):
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, env=env)


class SanitizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="qgate-test-")
        cls.out = os.path.join(cls.tmp, "sanitized.json")
        cls.stats = os.path.join(cls.tmp, "stats.json")
        cls.proc = run([SANITIZE, FIXTURE, "-o", cls.out, "--stats-json", cls.stats])
        with open(cls.out, encoding="utf-8") as fh:
            cls.text = fh.read()
        cls.bom = json.loads(cls.text)
        with open(FIXTURE, encoding="utf-8") as fh:
            cls.fixture_text = fh.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_fixture_actually_contains_planted_secrets(self):
        # Guards the test itself: every planted secret must exist in the input.
        for s in PLANTED_SECRETS:
            with self.subTest(secret=s):
                self.assertIn(s, self.fixture_text)

    def test_sanitizer_succeeds(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)

    def test_no_planted_secret_survives(self):
        for s in PLANTED_SECRETS:
            with self.subTest(secret=s):
                self.assertNotIn(s, self.text)

    def test_no_leak_pattern_matches(self):
        for label, pat in LEAK_PATTERNS.items():
            with self.subTest(pattern=label):
                self.assertIsNone(pat.search(self.text), f"{label}: {pat.search(self.text)}")

    def test_output_is_valid_cyclonedx_shape(self):
        self.assertEqual(self.bom["bomFormat"], "CycloneDX")
        self.assertEqual(self.bom["specVersion"], "1.7")
        self.assertNotIn("serialNumber", self.bom)
        self.assertTrue(self.bom["components"])
        for c in self.bom["components"]:
            self.assertEqual(c["type"], "cryptographic-asset")
            self.assertRegex(c["bom-ref"], r"^qgate-[a-z\-]+-\d+$")
            self.assertNotIn("evidence", c)

    def test_crypto_facts_retained(self):
        names = {c["name"] for c in self.bom["components"]}
        for expected in ["RSA-2048", "ECDSA", "ECDH", "DH-2048", "SHA1", "MD5", "AES-256-GCM",
                         "AES-128-CBC", "SHA-256", "SHA-384", "ML-KEM-768", "ML-DSA-65",
                         "TLS-1.2", "TLS-1.3", "certificate", "public-key-2048", "private-key-2048"]:
            with self.subTest(asset=expected):
                self.assertIn(expected, names)
        oids = {c["cryptoProperties"].get("oid") for c in self.bom["components"]}
        self.assertIn("1.2.840.113549.1.1.1", oids)   # rsaEncryption
        self.assertIn("2.16.840.1.101.3.4.4.2", oids)  # ML-KEM-768
        ecdsa = next(c for c in self.bom["components"] if c["name"] == "ECDSA")
        self.assertEqual(ecdsa["cryptoProperties"]["algorithmProperties"]["curve"], "secp256r1")
        self.assertEqual(ecdsa["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")

    def test_occurrence_counts_retained(self):
        def occ(name):
            c = next(c for c in self.bom["components"] if c["name"] == name)
            return int(next(p["value"] for p in c["properties"] if p["name"] == "qgate:occurrences"))
        self.assertEqual(occ("RSA-2048"), 3)  # three evidence occurrences in fixture
        self.assertEqual(occ("SHA-256"), 4)
        self.assertEqual(occ("ECDH"), 2)

    def test_internal_refs_rewritten_to_sanitized_ids(self):
        refs = {c["bom-ref"] for c in self.bom["components"]}
        cert = next(c for c in self.bom["components"] if c["name"] == "certificate")
        cp = cert["cryptoProperties"]["certificateProperties"]
        self.assertIn(cp["signatureAlgorithmRef"], refs)
        self.assertIn(cp["subjectPublicKeyRef"], refs)
        self.assertNotIn("subjectName", cp)
        self.assertNotIn("issuerName", cp)
        for c in self.bom["components"]:
            for suite in c["cryptoProperties"].get("protocolProperties", {}).get("cipherSuites", []):
                for alg in suite.get("algorithms", []):
                    self.assertIn(alg, refs)
        key = next(c for c in self.bom["components"] if c["name"] == "private-key-2048")
        mp = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
        self.assertNotIn("value", mp)
        self.assertNotIn("id", mp)
        self.assertEqual(mp["size"], 2048)

    def test_non_crypto_components_removed(self):
        with open(self.stats, encoding="utf-8") as fh:
            stats = json.load(fh)
        self.assertEqual(stats["skipped_non_crypto_components"], 1)
        self.assertEqual(stats["crypto_components"], 21)

    def test_path_like_algorithm_name_is_redacted(self):
        weird = [c for c in self.bom["components"] if c["name"] == "other"]
        self.assertEqual(len(weird), 1)
        self.assertNotIn("curve", weird[0]["cryptoProperties"].get("algorithmProperties", {}))

    def test_deterministic_output(self):
        out2 = os.path.join(self.tmp, "sanitized2.json")
        self.assertEqual(run([SANITIZE, FIXTURE, "-o", out2]).returncode, 0)
        with open(out2, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.text)

    def test_rejects_non_cyclonedx(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"bomFormat": "SPDX", "specVersion": "1.7"}, fh)
        p = run([SANITIZE, bad, "-o", os.path.join(self.tmp, "bad.out.json")])
        self.assertEqual(p.returncode, 2)

    def test_rejects_unsupported_spec_version(self):
        bad = os.path.join(self.tmp, "old.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}, fh)
        p = run([SANITIZE, bad, "-o", os.path.join(self.tmp, "old.out.json")])
        self.assertEqual(p.returncode, 2)

    def test_supports_cyclonedx_16(self):
        src = os.path.join(self.tmp, "v16.json")
        with open(FIXTURE, encoding="utf-8") as fh:
            data = json.load(fh)
        data["specVersion"] = "1.6"
        with open(src, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        out = os.path.join(self.tmp, "v16.out.json")
        self.assertEqual(run([SANITIZE, src, "-o", out]).returncode, 0)
        with open(out, encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(json.loads(text)["specVersion"], "1.6")
        for s in PLANTED_SECRETS:
            self.assertNotIn(s, text)

    def test_adversarial_fields_are_stripped(self):
        # Hostile/odd CBOM: secrets hidden in many places, nested components,
        # bom-refs embedding paths, properties, services.
        hostile = {
            "bomFormat": "CycloneDX", "specVersion": "1.7",
            "serialNumber": "urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "metadata": {"authors": [{"email": "root@corp"}]},
            "services": [{"name": "vault.internal", "endpoints": ["https://vault.internal:8200"]}],
            "components": [{
                "type": "application", "name": "wrapper",
                "components": [{
                    "type": "cryptographic-asset",
                    "bom-ref": "../../etc/passwd",
                    "name": "AES-256-GCM",
                    "description": "contact admin@example.com",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "oid": "2.16.840.1.101.3.4.1.46",
                        "algorithmProperties": {
                            "primitive": "ae",
                            "parameterSetIdentifier": "/srv/keys/master.key",
                            "curve": "deadbeefdeadbeefdeadbeefdeadbeef",
                            "mode": "gcm",
                        },
                    },
                    "evidence": {"occurrences": [{"location": "/Users/alice/repo/a.py"}]},
                    "externalReferences": [{"type": "vcs", "url": "https://gitlab.com/secret/repo"}],
                }, {
                    "type": "cryptographic-asset",
                    "bom-ref": "proto",
                    "name": "tls",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {"type": "tls", "version": "1.3", "cipherSuites": [
                            {"name": "TLS_AES_256_GCM_SHA384", "algorithms": ["../../etc/passwd", "C:\\keys\\k.pem"]}]},
                    },
                }],
            }],
        }
        src = os.path.join(self.tmp, "hostile.json")
        out = os.path.join(self.tmp, "hostile.out.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump(hostile, fh)
        p = run([SANITIZE, src, "-o", out])
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(out, encoding="utf-8") as fh:
            text = fh.read()
        for s in ["aaaaaaaa-bbbb", "root@corp", "vault.internal", "etc/passwd", "admin@example.com",
                  "/srv/keys", "master.key", "deadbeefdeadbeef", "/Users/alice", "gitlab.com",
                  "C:\\keys", "k.pem", "a.py", "secret/repo"]:
            with self.subTest(secret=s):
                self.assertNotIn(s, text)
        self.assertIn("AES-256-GCM", text)
        self.assertIn("TLS_AES_256_GCM_SHA384", text)

    def test_residual_scan_fails_closed(self):
        self.assertTrue(sanitize_cbom.residual_findings('{"x": "/home/runner/work/a.py"}'))
        self.assertTrue(sanitize_cbom.residual_findings('{"x": "me@example.com"}'))
        self.assertTrue(sanitize_cbom.residual_findings('{"gitUrl": "x"}'))
        self.assertFalse(sanitize_cbom.residual_findings(self.text))


class RealCdxgenOutputTests(unittest.TestCase):
    """Sanitize a CBOM produced by real OWASP cdxgen 13.12.0 (@cdxgen/cdxgen) on a small Python repo."""

    REAL = os.path.join(ROOT, "fixtures", "cdxgen-13.12.0-python-cbom-1.7.json")

    def test_real_cdxgen_cbom_is_sanitized(self):
        tmp = tempfile.mkdtemp(prefix="qgate-real-")
        try:
            out = os.path.join(tmp, "san.json")
            p = run([SANITIZE, self.REAL, "-o", out])
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out, encoding="utf-8") as fh:
                text = fh.read()
            with open(self.REAL, encoding="utf-8") as fh:
                raw = fh.read()
            # The raw tool output really does carry paths and identifiers.
            self.assertIn("src/app.py", raw)
            self.assertIn("serialNumber", raw)
            for s in ["src/app.py", "nginx.conf", "requirements.txt", "cryptorepo", "internal:SrcFile",
                      "fullFilename", "cdxgen-venv", "serialNumber", "annotations", "purl"]:
                with self.subTest(leak=s):
                    self.assertNotIn(s, text)
            for label, pat in LEAK_PATTERNS.items():
                self.assertIsNone(pat.search(text), label)
            bom = json.loads(text)
            names = {c["name"] for c in bom["components"]}
            self.assertIn("MD5", names)
            self.assertIn("SHA-1", names)
            self.assertIn("ECDSA-P256", names)
            ecdsa = next(c for c in bom["components"] if c["name"] == "ECDSA-P256")
            self.assertEqual(ecdsa["cryptoProperties"]["algorithmProperties"]["algorithmFamily"], "ECDSA")
            rows = summarize_readiness.build_summary(bom)
            st = {r["name"]: r["status"] for r in rows}
            self.assertEqual(st["MD5"], "quantum-vulnerable")
            self.assertEqual(st["SHA-1"], "quantum-vulnerable")
            self.assertEqual(st["ECDSA-P256"], "quantum-vulnerable")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class SummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="qgate-sum-")
        cls.san = os.path.join(cls.tmp, "sanitized.json")
        assert run([SANITIZE, FIXTURE, "-o", cls.san]).returncode == 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_classification(self):
        with open(self.san, encoding="utf-8") as fh:
            rows = summarize_readiness.build_summary(json.load(fh))
        status = {}
        for r in rows:
            status.setdefault(r["name"], set()).add(r["status"])
        for n in ["RSA-2048", "ECDSA", "ECDH", "DH-2048", "SHA1", "MD5", "DESede-168",
                  "SHA256withRSA", "certificate", "private-key-2048", "TLS-1.2"]:
            with self.subTest(asset=n):
                self.assertEqual(status[n], {"quantum-vulnerable"})
        for n in ["AES-256-GCM", "SHA-384", "ML-KEM-768", "ML-DSA-65"]:
            with self.subTest(asset=n):
                self.assertEqual(status[n], {"quantum-safe"})
        for n in ["AES-128-CBC", "SHA-256", "TLS-1.3"]:
            with self.subTest(asset=n):
                self.assertEqual(status[n], {"review"})

    def test_hybrid_is_transitional(self):
        st = summarize_readiness.classify_algorithm("X25519MLKEM768", {"primitive": "kem"})[0]
        self.assertEqual(st, "review")

    def test_markdown_contents_and_no_leaks(self):
        md_path = os.path.join(self.tmp, "summary.md")
        p = run([SUMMARIZE, self.san, "--output", md_path])
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(md_path, encoding="utf-8") as fh:
            md = fh.read()
        for needle in ["QGATE CBOM Readiness Summary", "Total cryptographic assets detected",
                       "Quantum-vulnerable", "Quantum-safe", "CNSA 2.0", "EO 14412",
                       "Deterministic next steps", "never opens pull requests",
                       "ASD/CISA/NSA", "executive PQC readiness PDF", "not a compliance certification"]:
            with self.subTest(needle=needle):
                self.assertIn(needle, md)
        for s in PLANTED_SECRETS:
            self.assertNotIn(s, md)

    def test_writes_to_github_step_summary(self):
        step = os.path.join(self.tmp, "step_summary.md")
        env = dict(os.environ, GITHUB_STEP_SUMMARY=step)
        p = run([SUMMARIZE, self.san], env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(step, encoding="utf-8") as fh:
            self.assertIn("QGATE CBOM Readiness Summary", fh.read())

    def test_fail_on_vulnerable(self):
        p = run([SUMMARIZE, self.san, "--output", os.path.join(self.tmp, "f.md"), "--fail-on-vulnerable"])
        self.assertEqual(p.returncode, 1)


class EndToEndActionTests(unittest.TestCase):
    """Simulate the composite action's sanitize + summarize steps on the fixture."""

    def test_action_steps_locally(self):
        tmp = tempfile.mkdtemp(prefix="qgate-e2e-")
        try:
            out_dir = os.path.join(tmp, "qgate-output")
            os.makedirs(out_dir)
            san = os.path.join(out_dir, "cbom.sanitized.json")
            summ = os.path.join(out_dir, "readiness-summary.md")
            step = os.path.join(tmp, "step_summary.md")
            env = dict(os.environ, GITHUB_STEP_SUMMARY=step)
            p1 = run([SANITIZE, FIXTURE, "-o", san, "--stats-json", os.path.join(out_dir, "sanitize-stats.json")])
            self.assertEqual(p1.returncode, 0, p1.stderr)
            p2 = run([SUMMARIZE, san, "--output", summ], env=env)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            with open(summ, encoding="utf-8") as fh:
                shutil.copyfile(summ, step)
                md = fh.read()
            self.assertIn("| Total cryptographic assets detected | 21 | 28 |", md)
            with open(san, encoding="utf-8") as fh:
                text = fh.read()
            for label, pat in LEAK_PATTERNS.items():
                self.assertIsNone(pat.search(text), label)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_action_yml_has_no_upload_steps(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            y = fh.read()
        self.assertIn('using: "composite"', y)
        for forbidden in ["upload-artifact", "curl ", "wget ", "actions/upload"]:
            self.assertNotIn(forbidden, y)


if __name__ == "__main__":
    unittest.main(verbosity=2)
