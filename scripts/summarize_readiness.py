#!/usr/bin/env python3
# Copyright 2026 QGATE Research
# SPDX-License-Identifier: Apache-2.0
"""summarize_readiness.py - deterministic PQC / CBOM readiness summary.

Reads a SANITIZED CycloneDX 1.6/1.7 CBOM (output of sanitize_cbom.py) and writes
a Markdown GitHub Actions Job Summary. Appends to $GITHUB_STEP_SUMMARY when set,
otherwise writes to stdout or --output.

Classification is rule-based and deterministic (no AI, no network):
  quantum-vulnerable : asymmetric crypto broken by Shor (RSA, DSA, DH, ECDH,
                       ECDSA, EdDSA/Ed25519/Ed448, X25519/X448, ElGamal, ...)
                       and classically broken primitives (MD5, SHA-1, DES/3DES,
                       RC4, MD4, MD2)
  quantum-safe       : NIST PQC (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS/XMSS,
                       HQC) and symmetric/hash primitives with >= 256-bit
                       strength (AES-256, ChaCha20, SHA-384, SHA-512, SHA3-*,
                       SHAKE256)
  review             : symmetric/hash primitives with < 256-bit strength
                       (AES-128, SHA-256, SHA3-256 ...), legacy TLS/SSH versions
  unknown            : anything the rules do not recognise

Hybrid key exchange (e.g. X25519MLKEM768) is reported as transitional.

Usage:
  python3 summarize_readiness.py SANITIZED.json [--output FILE] [--fail-on-vulnerable]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import OrderedDict

TOOL_VERSION = "0.1.0"

VULNERABLE = "quantum-vulnerable"
SAFE = "quantum-safe"
REVIEW = "review"
UNKNOWN = "unknown"
INFO = "informational"

PQC_PATTERNS = [
    (re.compile(r"ML[-_]?KEM|KYBER"), "ML-KEM"),
    (re.compile(r"ML[-_]?DSA|DILITHIUM"), "ML-DSA"),
    (re.compile(r"SLH[-_]?DSA|SPHINCS"), "SLH-DSA"),
    (re.compile(r"FN[-_]?DSA|FALCON"), "FN-DSA"),
    (re.compile(r"\bLMS\b|HSS[-_]?LMS"), "LMS"),
    (re.compile(r"XMSS"), "XMSS"),
    (re.compile(r"\bHQC\b"), "HQC"),
]
CLASSICAL_ASYMMETRIC = re.compile(
    r"RSA|ECDSA|\bDSA\b|ECDH|\bDH\b|DIFFIE|ED25519|ED448|EDDSA|X25519|X448|"
    r"ELGAMAL|ECIES|SECP\d|PRIME256|BRAINPOOL|CURVE25519|CURVE448|\bEC[-_]|\bECC\b")
BROKEN_CLASSICAL = re.compile(r"\bMD5\b|\bMD4\b|\bMD2\b|SHA[-_]?1(?!\d)|\bDES\b|DESEDE|3DES|TRIPLEDES|\bRC4\b|\bRC2\b|BLOWFISH")
SYMMETRIC_STRONG = re.compile(r"AES[-_]?256|CHACHA20|CAMELLIA[-_]?256|ARIA[-_]?256")
SYMMETRIC_WEAK_MARGIN = re.compile(r"AES[-_]?(128|192)|CAMELLIA|ARIA|\bAES\b")
HASH_STRONG = re.compile(r"SHA[-_]?2?[-_]?(384|512)|SHA3[-_]?(256|384|512)|SHAKE[-_]?256|BLAKE2B")
HASH_WEAK_MARGIN = re.compile(r"SHA[-_]?2?[-_]?2(24|56)|SHA3[-_]?224|SHAKE[-_]?128|BLAKE2S|\bSHA[-_]?2\b")
HYBRID = re.compile(r"(X25519|X448|SECP\d+R1|P256|P384|P521)[-_]?(MLKEM|KYBER)|(MLKEM|KYBER)[-_]?(X25519|X448|P256|P384)")
LEGACY_TLS = {"ssl", "1.0", "1.1", "1"}


def _norm(s):
    return (s or "").upper()


def _occurrences(comp):
    for p in comp.get("properties", []) or []:
        if isinstance(p, dict) and p.get("name") == "qgate:occurrences":
            try:
                return max(1, int(p.get("value", "1")))
            except ValueError:
                return 1
    return 1


def classify_algorithm(name, props):
    """Return (status, family, reason)."""
    n = _norm(name)
    curve = _norm(props.get("curve"))
    param = _norm(props.get("parameterSetIdentifier"))
    family = _norm(props.get("algorithmFamily"))
    text = " ".join([n, curve, family])
    prim = props.get("primitive", "")

    if HYBRID.search(text.replace("-", "").replace("_", "")) or HYBRID.search(text):
        return REVIEW, "hybrid-kem", "hybrid classical + PQC key exchange (transitional)"
    for pat, fam in PQC_PATTERNS:
        if pat.search(n):
            return SAFE, fam, "NIST post-quantum algorithm"
    if BROKEN_CLASSICAL.search(n):
        return VULNERABLE, "broken-classical", "classically broken or deprecated primitive"
    if CLASSICAL_ASYMMETRIC.search(text):
        return VULNERABLE, "classical-asymmetric", "broken by Shor's algorithm on a CRQC"
    if prim in {"pke", "key-agree", "signature", "kem"}:
        return VULNERABLE, "classical-asymmetric", "asymmetric primitive with no post-quantum algorithm identified"
    if SYMMETRIC_STRONG.search(n):
        return SAFE, "symmetric-256", "256-bit symmetric strength (CNSA 2.0 symmetric baseline)"
    if HASH_STRONG.search(n):
        return SAFE, "hash-384+", ">= 384-bit hash / SHA-3 family"
    if HASH_WEAK_MARGIN.search(n) or prim == "hash":
        return REVIEW, "hash-256", "quantum-resistant today at reduced margin; check CNSA 2.0 hash requirements"
    if SYMMETRIC_WEAK_MARGIN.search(n) or prim in {"block-cipher", "stream-cipher", "ae"}:
        if re.search(r"256", n + " " + param):
            return SAFE, "symmetric-256", "256-bit symmetric strength"
        return REVIEW, "symmetric-<256", "below the AES-256 CNSA 2.0 symmetric baseline"
    if prim in {"mac", "kdf", "drbg", "xof", "key-wrap", "combiner"}:
        return INFO, prim, "supporting primitive; review key size"
    return UNKNOWN, "unknown", "not recognised by deterministic rules"


def classify_component(comp, by_ref):
    cp = comp.get("cryptoProperties", {}) or {}
    at = cp.get("assetType")
    name = comp.get("name", "")
    if at == "algorithm" or (at is None and "algorithmProperties" in cp):
        return classify_algorithm(name, cp.get("algorithmProperties", {}) or {})
    if at == "protocol":
        pp = cp.get("protocolProperties", {}) or {}
        ptype = pp.get("type", "")
        vers = [v for v in str(pp.get("version", "")).split(",") if v]
        legacy = [v for v in vers if v.lower() in LEGACY_TLS or v.lower().startswith("ssl")]
        modern = [v for v in vers if v not in legacy]
        ver = legacy[0] if legacy and not modern else (",".join(vers))
        mixed_legacy = bool(legacy and modern)
        suites = pp.get("cipherSuites", []) or []
        suite_names = " ".join(_norm(s.get("name")) for s in suites if isinstance(s, dict))
        if (ptype == "tls" and legacy and not modern) or (ptype == "ssh" and ver.startswith("1")):
            return VULNERABLE, "legacy-protocol", "legacy protocol version"
        worst = None
        for s in suites:
            for alg in (s.get("algorithms", []) if isinstance(s, dict) else []):
                ref = by_ref.get(alg)
                if ref and classify_component(ref, by_ref)[0] == VULNERABLE:
                    worst = VULNERABLE
        if re.search(r"_RSA_WITH|WITH_RSA|ECDHE_RSA|_DSS_|_ECDSA_", suite_names) or worst == VULNERABLE:
            return VULNERABLE, "protocol-classical-auth", "cipher suites rely on classical RSA/ECDSA/DH authentication or key exchange"
        if mixed_legacy and ptype == "tls":
            return VULNERABLE, "legacy-protocol", "legacy protocol version (" + ",".join(legacy) + ") still enabled alongside " + ",".join(modern)
        if ptype == "tls" and "1.2" in vers:
            return REVIEW, "tls-1.2", "TLS 1.2 enabled; federal guidance points to TLS 1.3 support"
        return REVIEW, "protocol", "protocol key-exchange group not recorded in CBOM; verify hybrid PQ support"
    if at == "certificate":
        cert = cp.get("certificateProperties", {}) or {}
        parts = []
        for rk in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            ref = by_ref.get(cert.get(rk))
            if ref:
                parts.append(classify_component(ref, by_ref)[0])
        if VULNERABLE in parts:
            return VULNERABLE, "certificate", "signed with / holds a classical public key"
        if parts and all(p == SAFE for p in parts):
            return SAFE, "certificate", "post-quantum signature and key"
        return REVIEW, "certificate", "signature/public-key algorithm not resolved"
    if at == "related-crypto-material":
        mp = cp.get("relatedCryptoMaterialProperties", {}) or {}
        ref = by_ref.get(mp.get("algorithmRef"))
        if ref:
            st, fam, why = classify_component(ref, by_ref)
            return st, mp.get("type", "key-material"), why
        size = mp.get("size")
        return UNKNOWN, mp.get("type", "key-material"), "algorithm not resolved" + (f" (size {size})" if size else "")
    return UNKNOWN, "unknown", "unknown asset type"


NEXT_STEPS = OrderedDict([
    ("classical-asymmetric", "Inventory each use (signing, key exchange, certificates). Plan migration to ML-KEM (key establishment) and ML-DSA / SLH-DSA (signatures) per CNSA 2.0 timelines."),
    ("broken-classical", "Remove MD5 / SHA-1 / DES / 3DES / RC4 from new designs now; replace with SHA-384/SHA-512 and AES-256."),
    ("protocol", "Move public endpoints to TLS 1.3 and enable the X25519MLKEM768 hybrid group where supported; keep TLS 1.2 only for documented legacy clients."),
    ("certificate", "Certificates remain classical until PKI/CA support PQC; track certificate inventory, lifetimes and CA roadmap."),
    ("hybrid-kem", "Hybrid PQ key exchange is a good transitional state; record it in the CBOM and track peer/library support."),
    ("symmetric-<256", "Prefer AES-256 for long-lived confidentiality to keep a 128-bit post-quantum margin."),
    ("hash-256", "Acceptable for many uses; prefer SHA-384/SHA-512 where CNSA 2.0 applies."),
    ("unknown", "Review unrecognised assets manually and improve CBOM coverage (scanner configuration)."),
])

PLAYBOOKS = [
    ("Nginx + OpenSSL 3.5+", "ssl_protocols TLSv1.3 TLSv1.2; ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1; (verify with openssl s_client -groups X25519MLKEM768)"),
    ("Cloudflare", "Post-quantum hybrid key agreement is enabled by default on the edge; confirm origin connections and any custom TLS settings."),
    ("AWS ALB", "Select a TLS security policy that includes a post-quantum hybrid group, then verify the negotiated group."),
]


def build_summary(bom):
    comps = [c for c in bom.get("components", []) if isinstance(c, dict)]
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    rows = []
    for c in comps:
        status, family, reason = classify_component(c, by_ref)
        cp = c.get("cryptoProperties", {}) or {}
        rows.append({
            "name": c.get("name", "?"),
            "assetType": cp.get("assetType", "algorithm"),
            "oid": cp.get("oid", ""),
            "status": status,
            "family": family,
            "reason": reason,
            "count": _occurrences(c),
        })
    return rows


def _md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(bom, rows):
    total_assets = len(rows)
    total_occ = sum(r["count"] for r in rows)
    by_status = OrderedDict((s, {"assets": 0, "occ": 0}) for s in (VULNERABLE, REVIEW, SAFE, INFO, UNKNOWN))
    for r in rows:
        by_status[r["status"]]["assets"] += 1
        by_status[r["status"]]["occ"] += r["count"]
    scored = sum(by_status[s]["occ"] for s in (VULNERABLE, REVIEW, SAFE))
    score = None
    if scored:
        score = round(100 * (by_status[SAFE]["occ"] + 0.5 * by_status[REVIEW]["occ"]) / scored)

    vuln = by_status[VULNERABLE]["assets"]
    if total_assets == 0:
        cnsa = "No cryptographic assets detected - check scanner configuration and coverage."
        eo = "No CBOM content to assess."
    elif vuln:
        cnsa = (f"Not ready - {vuln} quantum-vulnerable asset type(s) detected. "
                "CNSA 2.0 is required for new NSS acquisitions from 1 Jan 2027.")
        eo = ("Action needed - cryptographic inventory generated locally; quantum-vulnerable assets "
              "should be tracked in the migration plan.")
    else:
        cnsa = "No quantum-vulnerable assets detected in this scan - verify coverage before treating this as ready."
        eo = "Cryptographic inventory generated locally in CycloneDX CBOM format."

    L = []
    L.append("## QGATE CBOM Readiness Summary")
    L.append("")
    L.append(f"Sanitized CycloneDX **{bom.get('specVersion', '?')}** CBOM - analysed locally on the runner. "
             "No source paths, repository metadata, identities or key material are included.")
    L.append("")
    L.append("| Metric | Assets (unique) | Occurrences |")
    L.append("|---|---:|---:|")
    L.append(f"| Total cryptographic assets detected | {total_assets} | {total_occ} |")
    labels = {VULNERABLE: "Quantum-vulnerable (RSA / ECDSA / ECDH / DH / SHA-1 / MD5 / 3DES ...)",
              REVIEW: "Review / transitional (AES-128, SHA-256, hybrid KE, TLS 1.2 ...)",
              SAFE: "Quantum-safe (AES-256, SHA-384/512, ML-KEM, ML-DSA ...)",
              INFO: "Supporting primitives (MAC / KDF / DRBG)",
              UNKNOWN: "Unknown / manual review"}
    for s, v in by_status.items():
        if v["assets"] or s in (VULNERABLE, SAFE):
            L.append(f"| {labels[s]} | {v['assets']} | {v['occ']} |")
    if score is not None:
        L.append("")
        L.append(f"**Deterministic readiness score:** {score} / 100 "
                 "(occurrence-weighted: safe = 1, review = 0.5, vulnerable = 0).")
    L.append("")
    L.append("### Readiness status")
    L.append("")
    L.append(f"- **CNSA 2.0:** {cnsa}")
    L.append(f"- **EO 14412 / CBOM inventory:** {eo} CISA/NIST CBOM minimum-elements guidance is due "
             "around 19 Mar 2027 and is not yet final; this summary maps to CycloneDX CBOM fields.")
    L.append("")
    L.append("### Cryptographic assets")
    L.append("")
    L.append("| Asset | Type | OID | Status | Occurrences | Why |")
    L.append("|---|---|---|---|---:|---|")
    order = {VULNERABLE: 0, REVIEW: 1, UNKNOWN: 2, INFO: 3, SAFE: 4}
    for r in sorted(rows, key=lambda r: (order[r["status"]], r["name"])):
        icon = {VULNERABLE: "\U0001F534", REVIEW: "\U0001F7E1", SAFE: "\U0001F7E2",
                INFO: "\u26AA", UNKNOWN: "\u26AA"}[r["status"]]
        L.append(f"| {_md_escape(r['name'])} | {_md_escape(r['assetType'])} | {_md_escape(r['oid']) or '-'} | "
                 f"{icon} {r['status']} | {r['count']} | {_md_escape(r['reason'])} |")
    L.append("")
    L.append("### Deterministic next steps")
    L.append("")
    fams = []
    for r in rows:
        if r["status"] == SAFE or r["status"] == INFO:
            continue
        key = r["family"]
        if r["assetType"] == "protocol":
            key = "protocol"
        elif r["assetType"] == "certificate":
            key = "certificate"
        elif r["assetType"] == "related-crypto-material" and r["status"] == VULNERABLE:
            key = "classical-asymmetric"
        if key in NEXT_STEPS and key not in fams:
            fams.append(key)
    if not fams:
        L.append("- Keep generating the CBOM on every build and watch for new quantum-vulnerable assets (drift).")
    for k in NEXT_STEPS:
        if k in fams:
            L.append(f"- {NEXT_STEPS[k]}")
    L.append("- All remediation is manual and deterministic. This Action never opens pull requests or edits code.")
    if any(r["assetType"] == "protocol" or r["family"] in ("classical-asymmetric", "hybrid-kem") for r in rows):
        L.append("")
        L.append("<details><summary>TLS 1.3 hybrid key-exchange playbooks (manual, deterministic)</summary>")
        L.append("")
        for name, txt in PLAYBOOKS:
            L.append(f"- **{name}:** {txt}")
        L.append("")
        L.append("</details>")
    L.append("")
    L.append("---")
    L.append("")
    L.append("**Need the boardroom version?** QGATE turns this sanitized CBOM into an executive PQC readiness PDF and "
             "draft responses to the ASD/CISA/NSA *Post-quantum questions to ask your vendors* questionnaire. "
             "Zero-custody by design: this Action runs entirely on your runner. "
             "*This summary is an automated inventory aid, not a compliance certification or security audit.*")
    L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Render a Markdown PQC readiness summary from a sanitized CBOM.")
    ap.add_argument("input", help="sanitized CBOM JSON")
    ap.add_argument("--output", help="write Markdown here instead of $GITHUB_STEP_SUMMARY / stdout")
    ap.add_argument("--json-output", help="optional path to write the machine-readable classification")
    ap.add_argument("--fail-on-vulnerable", action="store_true",
                    help="exit 1 if any quantum-vulnerable asset is detected")
    args = ap.parse_args(argv)

    try:
        with open(args.input, "r", encoding="utf-8") as fh:
            bom = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"qgate summary: cannot read input: {exc}", file=sys.stderr)
        return 2
    if bom.get("bomFormat") != "CycloneDX" or str(bom.get("specVersion")) not in {"1.6", "1.7"}:
        print("qgate summary: input must be a CycloneDX 1.6/1.7 BOM", file=sys.stderr)
        return 2
    sanitized = any(p.get("name") == "qgate:sanitized" and p.get("value") == "true"
                    for p in (bom.get("metadata", {}) or {}).get("properties", []) or [] if isinstance(p, dict))
    if not sanitized:
        print("qgate summary: warning: input is not marked as sanitized by qgate-cbom-sanitizer; "
              "run scripts/sanitize_cbom.py first.", file=sys.stderr)

    rows = build_summary(bom)
    md = render(bom, rows)

    target = args.output or os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    else:
        sys.stdout.write(md + "\n")

    if args.json_output:
        with open(args.json_output, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=2)

    if args.fail_on_vulnerable and any(r["status"] == VULNERABLE for r in rows):
        print("qgate summary: quantum-vulnerable assets detected (fail-on-vulnerable=true).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
