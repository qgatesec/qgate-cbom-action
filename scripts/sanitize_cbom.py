#!/usr/bin/env python3
# Copyright 2026 QGATE Research
# SPDX-License-Identifier: Apache-2.0
"""sanitize_cbom.py - strict allowlist sanitizer for CycloneDX 1.6/1.7 CBOM JSON.

Runs 100% locally. Reads a CBOM produced by e.g. OWASP cdxgen or IBM cbomkit and
writes a new CBOM that keeps ONLY cryptographic facts:

  asset type, algorithm / primitive, parameter set / key size, curve, mode,
  padding, crypto functions, classical & NIST quantum security levels, OIDs,
  certificate signature algorithm + public-key algorithm/size, protocol type and
  version, cipher-suite algorithms, related-crypto-material type/size/format,
  occurrence counts.

Everything else is dropped by construction (allowlist, not denylist): gitUrl,
revision, commit, repository URLs, file paths and line numbers, evidence,
authors / owners / emails, internal hostnames, serial numbers, timestamps,
build paths, tool metadata, dependencies, services, free-form properties, and
any key material (key values, IDs, fingerprints).

As defense in depth, every retained string value must match a strict
cryptographic-token allowlist pattern; values that do not match are replaced by
"redacted" (or dropped) and counted. The final output is re-scanned for
residual paths, URLs, emails, UUIDs and commit-like hashes; if any remain the
script exits non-zero and writes nothing.

Usage:
  python3 sanitize_cbom.py INPUT.json -o OUTPUT.json [--stats-json STATS.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import OrderedDict

SANITIZER_NAME = "qgate-cbom-sanitizer"
SANITIZER_VERSION = "0.1.0"
SUPPORTED_SPEC_VERSIONS = {"1.6", "1.7"}

# --------------------------------------------------------------------------
# Token allowlists
# --------------------------------------------------------------------------
# A safe crypto token: letters, digits and a small set of separators used in
# algorithm names (AES-256-GCM, X25519MLKEM768, prime256v1, ML-DSA-65, SHA2-256).
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+\-]{0,63}$")
OID_RE = re.compile(r"^[0-2](?:\.\d{1,10}){1,20}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,15}$")
# Long hex runs look like commit hashes / key IDs / fingerprints.
HEXRUN_RE = re.compile(r"[0-9a-fA-F]{12,}")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

ENUMS = {
    "assetType": {"algorithm", "certificate", "protocol", "related-crypto-material"},
    "primitive": {
        "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
        "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap",
        "other", "unknown",
    },
    "mode": {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"},
    "padding": {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"},
    "executionEnvironment": {
        "software-plain-ram", "software-encrypted-ram", "software-tee",
        "hardware", "other", "unknown",
    },
    "implementationPlatform": {
        "generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m",
        "armv9-a", "s390x", "ppc64", "ppc64le", "other", "unknown",
    },
    "certificationLevel": {"none", "fips140-1-l1", "fips140-1-l2", "fips140-1-l3",
        "fips140-1-l4", "fips140-2-l1", "fips140-2-l2", "fips140-2-l3", "fips140-2-l4",
        "fips140-3-l1", "fips140-3-l2", "fips140-3-l3", "fips140-3-l4",
        "cc-eal1", "cc-eal1+", "cc-eal2", "cc-eal2+", "cc-eal3", "cc-eal3+",
        "cc-eal4", "cc-eal4+", "cc-eal5", "cc-eal5+", "cc-eal6", "cc-eal6+",
        "cc-eal7", "cc-eal7+", "other", "unknown"},
    "cryptoFunctions": {"generate", "keygen", "encrypt", "decrypt", "digest", "tag",
        "verify", "sign", "encapsulate", "decapsulate", "derive", "other", "unknown"},
    "protocolType": {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"},
    "materialType": {"private-key", "public-key", "secret-key", "key", "ciphertext",
        "signature", "digest", "initialization-vector", "nonce", "seed", "salt",
        "shared-secret", "tag", "additional-data", "password", "credential",
        "token", "other", "unknown"},
    "materialFormat": None,  # free token, pattern-checked (PEM, DER, PKCS#8, ...)
    "materialState": {"pre-activation", "active", "suspended", "deactivated",
        "compromised", "destroyed", "other", "unknown"},
    "certificateFormat": None,
    "certificateExtension": None,
}

# Residual leak patterns used for the final fail-closed scan of the output.
RESIDUAL_PATTERNS = OrderedDict([
    ("email", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("url_or_scheme", re.compile(r"(?i)\b(?:https?|git|ssh|svn|file|ftp|s3|gs|pkg):(?://)?")),
    ("scp_git", re.compile(r"\bgit@")),
    ("repo_host", re.compile(r"(?i)\b(?:github|gitlab|bitbucket|gitea|sourceforge|dev\.azure)\.")),
    ("unix_path", re.compile(r"(?:^|[\s\"'(=])(?:/|~/|\./|\.\./)[A-Za-z0-9_.\-]")),
    ("windows_path", re.compile(r"(?:[A-Za-z]:\\\\|[A-Za-z]:\\|\\\\\\\\)")),
    ("relative_source_path", re.compile(
        r"(?i)\b[\w.\-]+/[\w./\-]+\.(?:py|js|ts|java|go|rs|c|cc|cpp|h|cs|rb|php|kt|swift|"
        r"pem|crt|cer|key|conf|cnf|yaml|yml|json|xml|tf|toml|lock|txt)\b")),
    ("uuid", UUID_RE),
    ("hex_hash", HEXRUN_RE),
    ("sensitive_key", re.compile(
        r'(?i)"(?:gitUrl|git_url|revision|commit|commitHash|repository|repoUrl|authors?|'
        r'email|location|occurrences|evidence|serialNumber|timestamp|filePath|path|'
        r'hostname)"\s*:')),
    ("internal_host", re.compile(r"(?i)\b[\w\-]+\.(?:local|internal|corp|lan|intranet|home)\b")),
])


class SanitizeError(Exception):
    pass


class Stats:
    def __init__(self):
        self.dropped_keys = {}
        self.redacted_values = 0
        self.input_components = 0
        self.crypto_components = 0
        self.skipped_non_crypto = 0

    def drop(self, key):
        self.dropped_keys[key] = self.dropped_keys.get(key, 0) + 1


def _safe_token(value, stats, kind="token"):
    """Return value if it is a safe cryptographic token, else None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        value = str(value)
    if not isinstance(value, str):
        return None
    v = value.strip()
    pattern = {"token": TOKEN_RE, "oid": OID_RE, "version": VERSION_RE}[kind]
    if not pattern.match(v) or UUID_RE.search(v) or HEXRUN_RE.search(v):
        stats.redacted_values += 1
        return None
    if "/" in v or "\\" in v or "@" in v or ":" in v:
        stats.redacted_values += 1
        return None
    return v


def _enum(value, enum_name, stats):
    allowed = ENUMS.get(enum_name)
    if allowed is None:
        return _safe_token(value, stats)
    if isinstance(value, str) and value.strip().lower() in allowed:
        return value.strip().lower()
    if value is not None:
        stats.redacted_values += 1
    return None


def _int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 1_000_000 else None
    if isinstance(value, str) and value.strip().isdigit():
        n = int(value.strip())
        return n if n <= 1_000_000 else None
    return None


def _clean_algorithm_props(p, stats):
    out = OrderedDict()
    if not isinstance(p, dict):
        return out
    for k in p:
        if k not in {"primitive", "parameterSetIdentifier", "curve", "algorithmFamily",
                     "executionEnvironment",
                     "implementationPlatform", "certificationLevel", "mode", "padding",
                     "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel"}:
            stats.drop("algorithmProperties." + k)
    v = _enum(p.get("primitive"), "primitive", stats)
    if v: out["primitive"] = v
    v = _safe_token(p.get("parameterSetIdentifier"), stats)
    if v: out["parameterSetIdentifier"] = v
    v = _safe_token(p.get("curve"), stats)
    if v: out["curve"] = v
    v = _safe_token(p.get("algorithmFamily"), stats)
    if v: out["algorithmFamily"] = v
    for k in ("mode", "padding", "executionEnvironment", "implementationPlatform",
              "certificationLevel"):
        v = _enum(p.get(k), k, stats)
        if v: out[k] = v
    funcs = p.get("cryptoFunctions")
    if isinstance(funcs, list):
        cleaned = sorted({f for f in (_enum(x, "cryptoFunctions", stats) for x in funcs) if f})
        if cleaned: out["cryptoFunctions"] = cleaned
    for k in ("classicalSecurityLevel", "nistQuantumSecurityLevel"):
        n = _int(p.get(k))
        if n is not None: out[k] = n
    return out


def _clean_cipher_suite(cs, stats, refmap=None):
    out = OrderedDict()
    if isinstance(cs, str):
        v = _safe_token(cs, stats)
        return OrderedDict([("name", v)]) if v else out
    if not isinstance(cs, dict):
        return out
    for k in cs:
        if k not in {"name", "algorithms", "identifiers"}:
            stats.drop("cipherSuites." + k)
    v = _safe_token(cs.get("name"), stats)
    if v: out["name"] = v
    algos = cs.get("algorithms")
    if isinstance(algos, list):
        cleaned = []
        for a in algos:
            # Algorithm references are bom-refs that may embed paths; keep only
            # if they are plain algorithm tokens and not opaque refs.
            # Algorithm entries are bom-refs that may embed file paths. Keep a
            # reference only if it resolves to another sanitized asset; never
            # copy the raw reference string.
            if isinstance(a, str) and refmap and a in refmap:
                cleaned.append(refmap[a])
            else:
                stats.drop("cipherSuites.algorithms(unresolved-or-non-crypto)")
        if cleaned: out["algorithms"] = sorted(set(cleaned))
    ids = cs.get("identifiers")
    if isinstance(ids, list):
        cleaned = [i for i in (_safe_token(x, stats, "oid") for x in ids) if i]
        if cleaned: out["identifiers"] = cleaned
    return out


def _clean_protocol_props(p, stats, refmap=None, component_props=None):
    out = OrderedDict()
    if not isinstance(p, dict):
        return out
    for k in p:
        if k not in {"type", "version", "cipherSuites", "cryptoRefArray", "ikev2TransformTypes"}:
            stats.drop("protocolProperties." + k)
    v = _enum(p.get("type"), "protocolType", stats)
    if v: out["type"] = v
    versions = []
    v = _safe_token(p.get("version"), stats, "version")
    if v: versions.append(v)
    # Some generators (e.g. cdxgen TLS config analysis) record every configured
    # protocol version in a component property instead of protocolProperties.
    for prop in component_props or []:
        if isinstance(prop, dict) and prop.get("name") == "cdx:crypto:tls:configuredVersions":
            for part in str(prop.get("value", "")).split(","):
                t = _safe_token(part, stats, "version")
                if t and t not in versions:
                    versions.append(t)
    if versions:
        out["version"] = ",".join(sorted(versions))
    suites = p.get("cipherSuites")
    if isinstance(suites, list):
        cleaned = [c for c in (_clean_cipher_suite(s, stats, refmap) for s in suites) if c]
        if cleaned:
            out["cipherSuites"] = sorted(cleaned, key=lambda d: json.dumps(d, sort_keys=True))
    return out


def _clean_certificate_props(p, stats, refmap):
    out = OrderedDict()
    if not isinstance(p, dict):
        return out
    # subjectName, issuerName, serial numbers, validity dates, extensions and
    # fingerprints identify the owner/host and are always dropped.
    for k in p:
        if k not in {"signatureAlgorithmRef", "subjectPublicKeyRef",
                     "certificateFormat", "certificateExtension"}:
            stats.drop("certificateProperties." + k)
    for k in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
        ref = p.get(k)
        if isinstance(ref, str) and ref in refmap:
            out[k] = refmap[ref]
        elif ref is not None:
            stats.drop("certificateProperties." + k + "(unresolved)")
    v = _safe_token(p.get("certificateFormat"), stats)
    if v: out["certificateFormat"] = v
    v = _safe_token(p.get("certificateExtension"), stats)
    if v: out["certificateExtension"] = v
    return out


def _clean_material_props(p, stats, refmap):
    out = OrderedDict()
    if not isinstance(p, dict):
        return out
    # id, value, securedBy and activation/expiration dates are dropped: they can
    # carry key material, key identifiers or environment details.
    for k in p:
        if k not in {"type", "size", "algorithmRef", "format", "state"}:
            stats.drop("relatedCryptoMaterialProperties." + k)
    v = _enum(p.get("type"), "materialType", stats)
    if v: out["type"] = v
    n = _int(p.get("size"))
    if n is not None: out["size"] = n
    ref = p.get("algorithmRef")
    if isinstance(ref, str) and ref in refmap:
        out["algorithmRef"] = refmap[ref]
    elif ref is not None:
        stats.drop("relatedCryptoMaterialProperties.algorithmRef(unresolved)")
    v = _safe_token(p.get("format"), stats)
    if v: out["format"] = v
    v = _enum(p.get("state"), "materialState", stats)
    if v: out["state"] = v
    return out


def _iter_components(components):
    if not isinstance(components, list):
        return
    for c in components:
        if isinstance(c, dict):
            yield c
            yield from _iter_components(c.get("components"))


def _count_occurrences(component):
    ev = component.get("evidence")
    if isinstance(ev, dict) and isinstance(ev.get("occurrences"), list) and ev["occurrences"]:
        return len(ev["occurrences"])
    return 1


def _asset_label(asset_type, cp, fallback_name, stats):
    """Build a display name purely from sanitized crypto facts."""
    parts = []
    if asset_type == "algorithm":
        ap = cp.get("algorithmProperties", {})
        if fallback_name: parts.append(fallback_name)
        elif ap.get("primitive"): parts.append(ap["primitive"])
        if ap.get("parameterSetIdentifier") and fallback_name and \
                ap["parameterSetIdentifier"] not in fallback_name:
            parts.append(ap["parameterSetIdentifier"])
    elif asset_type == "protocol":
        pp = cp.get("protocolProperties", {})
        parts.append((pp.get("type") or "protocol").upper() if pp.get("type") != "other" else "protocol")
        if pp.get("version"): parts.append(pp["version"])
    elif asset_type == "certificate":
        parts.append("certificate")
    elif asset_type == "related-crypto-material":
        mp = cp.get("relatedCryptoMaterialProperties", {})
        parts.append(mp.get("type") or "related-crypto-material")
        if mp.get("size"): parts.append(str(mp["size"]))
    label = "-".join(parts) if parts else (asset_type or "cryptographic-asset")
    return label


def sanitize(bom, stats=None):
    stats = stats or Stats()
    if not isinstance(bom, dict):
        raise SanitizeError("input is not a JSON object")
    if bom.get("bomFormat") != "CycloneDX":
        raise SanitizeError("input is not a CycloneDX BOM (bomFormat != 'CycloneDX')")
    spec = str(bom.get("specVersion", ""))
    if spec not in SUPPORTED_SPEC_VERSIONS:
        raise SanitizeError(f"unsupported specVersion {spec!r}; expected 1.6 or 1.7")

    # Count and record what top-level sections are discarded.
    for k in bom:
        if k not in {"bomFormat", "specVersion", "components"}:
            stats.drop(k)

    all_components = list(_iter_components(bom.get("components")))
    stats.input_components = len(all_components)
    crypto = [c for c in all_components
              if c.get("type") == "cryptographic-asset" or isinstance(c.get("cryptoProperties"), dict)]
    stats.crypto_components = len(crypto)
    stats.skipped_non_crypto = len(all_components) - len(crypto)

    # Pass 1: sanitized crypto facts per component (refs unresolved).
    prepared = []
    for c in crypto:
        raw_cp = c.get("cryptoProperties") if isinstance(c.get("cryptoProperties"), dict) else {}
        for k in c:
            if k not in {"type", "name", "cryptoProperties", "bom-ref"}:
                stats.drop("component." + k)
        for k in raw_cp:
            if k not in {"assetType", "algorithmProperties", "certificateProperties",
                         "protocolProperties", "relatedCryptoMaterialProperties", "oid"}:
                stats.drop("cryptoProperties." + k)
        asset_type = _enum(raw_cp.get("assetType"), "assetType", stats)
        prepared.append((c, raw_cp, asset_type))

    # Assign provisional ids in a stable order, then aggregate identical assets.
    provisional = {}
    for idx, (c, raw_cp, asset_type) in enumerate(prepared):
        ref = c.get("bom-ref")
        if isinstance(ref, str):
            provisional[ref] = f"p{idx}"

    records = OrderedDict()
    # Provisional per-component sanitized content
    per_component = []
    for idx, (c, raw_cp, asset_type) in enumerate(prepared):
        cp = OrderedDict()
        if asset_type: cp["assetType"] = asset_type
        if isinstance(raw_cp.get("algorithmProperties"), dict):
            cp["algorithmProperties"] = _clean_algorithm_props(raw_cp["algorithmProperties"], stats)
        if isinstance(raw_cp.get("protocolProperties"), dict):
            cp["protocolProperties"] = _clean_protocol_props(raw_cp["protocolProperties"], stats, provisional,
                                                             c.get("properties"))
        oid = _safe_token(raw_cp.get("oid"), stats, "oid")
        if oid: cp["oid"] = oid
        # Names: keep only if they are safe algorithm-like tokens AND the asset
        # is an algorithm. Certificate/key/protocol names are often file names,
        # hostnames (CN) or paths, so they are always rebuilt from facts.
        name = None
        if asset_type in (None, "algorithm"):
            name = _safe_token(c.get("name"), stats)
        elif c.get("name") is not None:
            stats.drop("component.name(non-algorithm)")
        per_component.append({"idx": idx, "cp": cp, "raw_cp": raw_cp, "name": name,
                              "asset_type": asset_type, "count": _count_occurrences(c)})

    # Aggregate key WITHOUT refs first for algorithm/protocol assets so refs can map.
    def key_of(entry, cp):
        return json.dumps({"n": entry["name"], "cp": cp}, sort_keys=True)

    # Resolve provisional refs -> aggregated ids. Do it iteratively: first build
    # aggregates for assets without outgoing refs, but since refs only point to
    # algorithms/material, a two-pass approach works: compute keys with
    # provisional ref ids, aggregate, then rewrite refs to final ids.
    prelim = []
    for e in per_component:
        cp = OrderedDict(e["cp"])
        raw_cp = e["raw_cp"]
        if isinstance(raw_cp.get("certificateProperties"), dict):
            cp["certificateProperties"] = _clean_certificate_props(raw_cp["certificateProperties"], stats, provisional)
        if isinstance(raw_cp.get("relatedCryptoMaterialProperties"), dict):
            cp["relatedCryptoMaterialProperties"] = _clean_material_props(raw_cp["relatedCryptoMaterialProperties"], stats, provisional)
        prelim.append((e, cp, key_of(e, cp)))

    groups = OrderedDict()
    for e, cp, k in sorted(prelim, key=lambda t: t[2]):
        g = groups.setdefault(k, {"entry": e, "cp": cp, "count": 0, "members": []})
        g["count"] += e["count"]
        g["members"].append(e["idx"])

    prov_to_final = {}
    final_groups = []
    counters = {}
    for k, g in groups.items():
        at = g["entry"]["asset_type"] or "asset"
        counters[at] = counters.get(at, 0) + 1
        fid = f"qgate-{at}-{counters[at]}"
        for m in g["members"]:
            prov_to_final[f"p{m}"] = fid
        final_groups.append((fid, g))

    components_out = []
    for fid, g in final_groups:
        cp = json.loads(json.dumps(g["cp"]))  # deep copy
        for section, refkeys in (("certificateProperties", ("signatureAlgorithmRef", "subjectPublicKeyRef")),
                                 ("relatedCryptoMaterialProperties", ("algorithmRef",))):
            if section in cp:
                for rk in refkeys:
                    if rk in cp[section]:
                        mapped = prov_to_final.get(cp[section][rk])
                        if mapped:
                            cp[section][rk] = mapped
                        else:
                            del cp[section][rk]
        for suite in cp.get("protocolProperties", {}).get("cipherSuites", []):
            if "algorithms" in suite:
                mapped = sorted({prov_to_final[a] for a in suite["algorithms"] if a in prov_to_final})
                if mapped:
                    suite["algorithms"] = mapped
                else:
                    del suite["algorithms"]
        label = _asset_label(g["entry"]["asset_type"], cp, g["entry"]["name"], stats)
        comp = OrderedDict([
            ("type", "cryptographic-asset"),
            ("bom-ref", fid),
            ("name", label),
            ("cryptoProperties", cp),
            ("properties", [{"name": "qgate:occurrences", "value": str(g["count"])}]),
        ])
        components_out.append(comp)

    out = OrderedDict([
        ("bomFormat", "CycloneDX"),
        ("specVersion", spec),
        ("version", 1),
        ("metadata", OrderedDict([
            ("tools", {"components": [{"type": "application", "name": SANITIZER_NAME,
                                        "version": SANITIZER_VERSION}]}),
            ("properties", [
                {"name": "qgate:sanitized", "value": "true"},
                {"name": "qgate:custody", "value": "local-only; no source paths, repository metadata, identities or key material retained"},
            ]),
        ])),
        ("components", components_out),
    ])
    return out, stats


def residual_findings(text):
    findings = []
    for label, pat in RESIDUAL_PATTERNS.items():
        for m in pat.finditer(text):
            findings.append((label, m.group(0)[:60]))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Strictly sanitize a CycloneDX 1.6/1.7 CBOM (local only).")
    ap.add_argument("input", help="CBOM JSON from cdxgen / cbomkit / other CycloneDX tool")
    ap.add_argument("-o", "--output", required=True, help="sanitized CBOM output path")
    ap.add_argument("--stats-json", help="optional path to write sanitization statistics")
    args = ap.parse_args(argv)

    try:
        with open(args.input, "r", encoding="utf-8") as fh:
            bom = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"qgate sanitize: cannot read input: {exc}", file=sys.stderr)
        return 2
    try:
        out, stats = sanitize(bom)
    except SanitizeError as exc:
        print(f"qgate sanitize: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(out, indent=2, ensure_ascii=False)
    findings = residual_findings(text)
    if findings:
        print("qgate sanitize: residual sensitive data detected; refusing to write output:",
              file=sys.stderr)
        for label, snippet in findings[:20]:
            print(f"  - {label}", file=sys.stderr)
        return 3

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")

    summary = {
        "input_components": stats.input_components,
        "crypto_components": stats.crypto_components,
        "skipped_non_crypto_components": stats.skipped_non_crypto,
        "sanitized_assets": len(out["components"]),
        "redacted_values": stats.redacted_values,
        "dropped_fields": dict(sorted(stats.dropped_keys.items())),
    }
    if args.stats_json:
        with open(args.stats_json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    print(f"qgate sanitize: {stats.crypto_components} crypto components -> "
          f"{len(out['components'])} sanitized assets; "
          f"{stats.skipped_non_crypto} non-crypto components removed; "
          f"{sum(stats.dropped_keys.values())} identifying/non-crypto fields dropped; "
          f"{stats.redacted_values} unsafe values redacted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
