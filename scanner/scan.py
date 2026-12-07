#!/usr/bin/env python3
"""scan.py: a crypto inventory scanner for post-quantum migration readiness.

Reads PEM certificate files and Kubernetes manifest YAML (Ingress TLS,
cert-manager Certificate resources, TLS Secret references, and apiserver
EncryptionConfiguration files) and reports, per asset: signature algorithm,
public key type and size, key exchange posture, expiry, a classification of
QUANTUM-VULNERABLE, PQC-READY, or SYMMETRIC-OK, and a harvest now, decrypt
later priority.

Certificates are parsed with the openssl CLI (standard on any platform
host), so the scanner itself needs only Python's standard library plus
PyYAML for manifests. Nothing here talks to a cluster or a network.

Usage:
    python3 scanner/scan.py scanner/fixtures/
    python3 scanner/scan.py cert.pem manifests.yaml --json inventory.json

Exit code is 1 when any asset classifies QUANTUM-VULNERABLE, else 0.
"""

import base64
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

# OpenSSL 3.0 era binaries print dotted OIDs for algorithms they cannot
# load. The NIST PQC OIDs live under 2.16.840.1.101.3.4 (CSOR).
OID_NAMES = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

PQC_MARKERS = ("ML-DSA", "SLH-DSA", "ML-KEM")
CLASSICAL_MARKERS = ("RSA", "ECDSA", "ED25519", "ED448", "DSA", "ECPUBLICKEY")
KEY_ALG_NAMES = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC"}
SOURCE = "Source: docs/case-study.md#rule-catalogue"


def classify_algorithm(name):
    """Map an algorithm name to a quantum classification."""
    if not name:
        return "UNKNOWN"
    upper = name.upper()
    if any(marker in upper for marker in PQC_MARKERS):
        return "PQC-READY"
    if any(marker in upper for marker in CLASSICAL_MARKERS):
        return "QUANTUM-VULNERABLE"
    if "AES-256" in upper or "AES256" in upper:
        return "SYMMETRIC-OK"
    return "UNKNOWN"


def priority_for(classification, external_facing, validity_days, days_remaining):
    """Harvest now, decrypt later priority.

    Recorded traffic stays readable for as long as the data matters, so a
    vulnerable asset scores higher when it faces the internet (anyone can
    record it) and when its key material lives a long time (a longer
    recording and replay window).
    """
    score = 0
    if classification == "QUANTUM-VULNERABLE":
        score += 40
        if external_facing:
            score += 30
        if validity_days and validity_days > 398:
            score += 20
        if days_remaining and days_remaining > 365:
            score += 10
    if score >= 80:
        label = "CRITICAL"
    elif score >= 60:
        label = "HIGH"
    elif score >= 40:
        label = "MEDIUM"
    elif score > 0:
        label = "LOW"
    else:
        label = "NONE"
    return score, label


def is_external(host):
    if not host:
        return False
    internal_suffixes = (".internal", ".local", ".lan", ".cluster.local", ".svc")
    return not host.endswith(internal_suffixes)


def parse_cert(path):
    """Parse one PEM certificate with the openssl CLI."""
    result = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", "-text"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return {"asset": str(path), "kind": "certificate",
                "error": "openssl could not parse this file as an X.509 certificate"}
    text = result.stdout

    def grab(pattern, default=None):
        match = re.search(pattern, text)
        return match.group(1).strip() if match else default

    sig_raw = grab(r"Signature Algorithm:\s*(.+)")
    sig_alg = OID_NAMES.get(sig_raw, sig_raw)
    key_alg_raw = grab(r"Public Key Algorithm:\s*(.+)")
    key_alg = OID_NAMES.get(key_alg_raw, KEY_ALG_NAMES.get(key_alg_raw, key_alg_raw))
    key_bits = grab(r"Public-Key:\s*\((\d+) bit\)")
    curve = grab(r"NIST CURVE:\s*(\S+)")
    not_before = grab(r"Not Before\s*:\s*(.+)")
    not_after = grab(r"Not After\s*:\s*(.+)")
    subject = grab(r"Subject:\s*(.+)")
    sans = re.findall(r"DNS:([^,\s]+)", text)

    def parse_date(value):
        if not value:
            return None
        return datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)

    start, end = parse_date(not_before), parse_date(not_after)
    now = datetime.datetime.now(datetime.timezone.utc)
    validity_days = (end - start).days if start and end else None
    days_remaining = (end - now).days if end else None

    key_desc = key_alg or "unknown"
    if key_bits:
        key_desc += f" {key_bits}-bit"
    if curve:
        key_desc += f" ({curve})"

    classification = classify_algorithm(sig_alg) if sig_alg else "UNKNOWN"
    if classification == "UNKNOWN":
        classification = classify_algorithm(key_alg)

    external = any(is_external(host) for host in sans)
    score, label = priority_for(classification, external, validity_days, days_remaining)

    if classification == "PQC-READY":
        key_exchange = "signature only; pair with ML-KEM key establishment (FIPS 203)"
    elif classification == "QUANTUM-VULNERABLE":
        key_exchange = "classical: TLS falls back to RSA key transport or ECDHE groups"
    else:
        key_exchange = "unknown"

    asset = {
        "asset": str(path),
        "kind": "certificate",
        "subject": subject,
        "dns_names": sans,
        "signature_algorithm": sig_alg,
        "public_key": key_desc,
        "key_exchange": key_exchange,
        "not_after": end.strftime("%Y-%m-%d") if end else None,
        "validity_days": validity_days,
        "days_remaining": days_remaining,
        "external_facing": external,
        "classification": classification,
        "priority_score": score,
        "priority": label,
    }
    asset["findings"] = findings_for(asset)
    return asset


def findings_for(asset):
    """One-line findings: what is wrong, how to fix it, why. Harness format."""
    findings = []
    name = asset["asset"]
    if asset["classification"] == "QUANTUM-VULNERABLE":
        if asset["kind"] == "manifest-certificate":
            sig = f"declared private key {asset.get('public_key')}"
        elif asset["kind"] == "manifest-ingress":
            sig = f"key behind the TLS secret ({asset.get('public_key')})"
        else:
            sig = asset.get("signature_algorithm") or asset.get("public_key") or "classical"
        findings.append(
            f"{name} PQC001 signature algorithm {sig} is broken by Shor's algorithm "
            "on a cryptographically relevant quantum computer. Fix: reissue with "
            "ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived "
            f"roots, as your CA support allows; an untrusted signature makes every "
            f"other control on the connection decoration. {SOURCE}")
        findings.append(
            f"{name} PQC002 key establishment for this asset is classical, so TLS "
            "sessions can be recorded today and decrypted later. Fix: enable hybrid "
            "key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer "
            "or ingress; recorded traffic is the one migration debt you cannot "
            f"repay after the fact. {SOURCE}")
        if asset["priority"] in ("CRITICAL", "HIGH"):
            reason = "external facing"
            if asset.get("validity_days") and asset["validity_days"] > 398:
                reason += " with long lived key material"
            findings.append(
                f"{name} PQC003 harvest now, decrypt later priority is "
                f"{asset['priority']}: {reason}. "
                "Fix: move this asset to the front of the migration plan; every "
                "month of delay is another month of traffic an adversary can store. "
                f"{SOURCE}")
    if asset["classification"] == "SYMMETRIC-WEAK":
        findings.append(
            f"{name} PQC004 symmetric key is below the AES-256 class, and Grover's "
            "algorithm halves its effective strength. Fix: rotate to a 32 byte "
            f"(AES-256) key; symmetric crypto mostly survives the quantum transition, "
            f"but only at full key length. {SOURCE}")
    return findings


def scan_manifests(path):
    """Scan one YAML file for Ingress, Certificate, and encryption assets."""
    try:
        import yaml
    except ImportError:
        return [{"asset": str(path), "kind": "manifest",
                 "error": "PyYAML is not installed, manifest not scanned"}]
    assets = []
    declared = {}  # secretName -> (algorithm, size) from Certificate resources
    docs = [d for d in yaml.safe_load_all(Path(path).read_text()) if isinstance(d, dict)]

    for doc in docs:
        if doc.get("kind") == "Certificate":
            spec = doc.get("spec", {})
            key_spec = spec.get("privateKey", {})
            algorithm = key_spec.get("algorithm") or spec.get("keyAlgorithm") or "RSA"
            size = key_spec.get("size") or spec.get("keySize")
            declared[spec.get("secretName", "")] = (str(algorithm).upper(), size)

    for doc in docs:
        kind = doc.get("kind")
        meta = doc.get("metadata", {})
        name = f"{path}:{meta.get('namespace', 'default')}/{meta.get('name', 'unnamed')}"
        if kind == "Certificate":
            spec = doc.get("spec", {})
            key_spec = spec.get("privateKey", {})
            algorithm = str(key_spec.get("algorithm") or spec.get("keyAlgorithm") or "RSA").upper()
            size = key_spec.get("size") or spec.get("keySize")
            hosts = spec.get("dnsNames", [])
            external = any(is_external(h) for h in hosts)
            classification = classify_algorithm(algorithm)
            score, label = priority_for(classification, external, None, None)
            asset = {
                "asset": name, "kind": "manifest-certificate",
                "subject": ", ".join(hosts) or meta.get("name"),
                "dns_names": hosts,
                "signature_algorithm": "set by issuer at signing time",
                "public_key": f"{algorithm} {size}-bit" if size else algorithm,
                "key_exchange": "classical: TLS falls back to RSA key transport or ECDHE groups"
                                if classification == "QUANTUM-VULNERABLE" else "unknown",
                "not_after": None, "validity_days": None, "days_remaining": None,
                "external_facing": external, "classification": classification,
                "priority_score": score, "priority": label,
                "tls_secret": spec.get("secretName"),
            }
            asset["findings"] = findings_for(asset)
            assets.append(asset)
        elif kind == "Ingress":
            for tls in doc.get("spec", {}).get("tls", []) or []:
                hosts = tls.get("hosts", [])
                secret = tls.get("secretName", "")
                external = any(is_external(h) for h in hosts)
                if secret in declared:
                    algorithm, size = declared[secret]
                    classification = classify_algorithm(algorithm)
                    key_desc = f"{algorithm} {size}-bit (from Certificate resource)" if size else algorithm
                else:
                    classification = "QUANTUM-VULNERABLE"
                    key_desc = "not supplied to the scanner; classical assumed"
                score, label = priority_for(classification, external, None, None)
                asset = {
                    "asset": f"{name} tls->{secret}", "kind": "manifest-ingress",
                    "subject": ", ".join(hosts), "dns_names": hosts,
                    "signature_algorithm": "served from the referenced TLS secret",
                    "public_key": key_desc,
                    "key_exchange": "classical: TLS falls back to RSA key transport or ECDHE groups"
                                    if classification == "QUANTUM-VULNERABLE" else "unknown",
                    "not_after": None, "validity_days": None, "days_remaining": None,
                    "external_facing": external, "classification": classification,
                    "priority_score": score, "priority": label,
                    "tls_secret": secret,
                }
                asset["findings"] = findings_for(asset)
                if secret not in declared:
                    asset["findings"].append(
                        f"{asset['asset']} PQC005 the served certificate behind secret "
                        f"{secret} was not supplied, so this entry is an assumption, not "
                        "a reading. Fix: export the certificate the ingress actually "
                        "serves and scan that file; an inventory entry nobody has read "
                        f"is a guess with a priority attached. {SOURCE}")
                assets.append(asset)
        elif kind == "EncryptionConfiguration":
            for block in doc.get("resources", []):
                for provider in block.get("providers", []):
                    for mech in ("aesgcm", "aescbc"):
                        if mech in provider:
                            for key in provider[mech].get("keys", []):
                                raw = base64.b64decode(key.get("secret", ""))
                                bits = len(raw) * 8
                                classification = "SYMMETRIC-OK" if bits >= 256 else "SYMMETRIC-WEAK"
                                asset = {
                                    "asset": f"{name} {mech} key {key.get('name', '?')}",
                                    "kind": "encryption-config",
                                    "subject": "apiserver encryption at rest",
                                    "dns_names": [],
                                    "signature_algorithm": "n/a (symmetric)",
                                    "public_key": f"AES-{bits} via {mech}",
                                    "key_exchange": "n/a (symmetric)",
                                    "not_after": None, "validity_days": None,
                                    "days_remaining": None, "external_facing": False,
                                    "classification": classification,
                                    "priority_score": 0, "priority": "NONE",
                                }
                                asset["findings"] = findings_for(asset)
                                assets.append(asset)
    return assets


def collect_paths(args):
    paths = []
    for arg in args:
        p = Path(arg)
        if p.is_dir():
            paths.extend(sorted(p.rglob("*.pem")))
            paths.extend(sorted(p.rglob("*.yaml")))
            paths.extend(sorted(p.rglob("*.yml")))
        else:
            paths.append(p)
    return paths


def scan_path(path):
    if path.suffix == ".pem" or path.suffix == ".crt":
        return [parse_cert(path)]
    if path.suffix in (".yaml", ".yml"):
        return scan_manifests(path)
    return []


def main(argv):
    json_out = None
    args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--json":
            json_out = argv[i + 1]
            i += 2
        else:
            args.append(argv[i])
            i += 1
    if not args:
        print("usage: scan.py <cert.pem|manifest.yaml|dir> [...] [--json out.json]")
        return 2

    assets = []
    for path in collect_paths(args):
        assets.extend(scan_path(path))
    assets.sort(key=lambda a: a.get("priority_score", 0), reverse=True)

    for asset in assets:
        if "error" in asset:
            print(f"{asset['asset']} ERROR {asset['error']}")
            continue
        print(f"{asset['asset']}")
        print(f"  kind: {asset['kind']}  subject: {asset.get('subject')}")
        print(f"  signature: {asset.get('signature_algorithm')}  "
              f"public key: {asset.get('public_key')}  "
              f"expires: {asset.get('not_after')} "
              f"({asset.get('days_remaining')} days left)")
        print(f"  key exchange: {asset.get('key_exchange')}")
        print(f"  classification: {asset['classification']}  "
              f"hndl priority: {asset['priority']} (score {asset['priority_score']})")
        for finding in asset["findings"]:
            print(f"  {finding}")
    counts = {}
    for asset in assets:
        counts[asset.get("classification", "ERROR")] = \
            counts.get(asset.get("classification", "ERROR"), 0) + 1
    print("summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    if json_out:
        Path(json_out).write_text(json.dumps({"assets": assets}, indent=2) + "\n")
    return 1 if any(a.get("classification") == "QUANTUM-VULNERABLE" for a in assets) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
