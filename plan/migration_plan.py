#!/usr/bin/env python3
"""migration_plan.py: turn scanner JSON into a prioritized migration plan.

Reads the JSON written by scanner/scan.py --json and emits a Markdown
plan ordered by harvest now, decrypt later priority. Every vulnerable
asset maps to its NIST standard replacement:

- Signatures (RSA, ECDSA, EdDSA) -> ML-DSA (FIPS 204), with SLH-DSA
  (FIPS 205) for long lived roots and firmware style signing.
- Key establishment (RSA transport, ECDH, X25519 alone) -> ML-KEM
  (FIPS 203), deployed hybrid with X25519 during the transition.
- Symmetric below AES-256 -> AES-256 (Grover resistant at full length).

Each step carries a "done when" criterion a command can check, mostly by
re-running the scanner and reading the new classification.

Usage:
    python3 scanner/scan.py scanner/fixtures/ --json inventory.json
    python3 plan/migration_plan.py inventory.json > plan.md
"""

import json
import sys
from pathlib import Path

SIGNATURE_FIX = ("ML-DSA (FIPS 204) for certificates and code signing; "
                 "SLH-DSA (FIPS 205) where the signed artifact must stay "
                 "verifiable for a decade or more")
KEY_EXCHANGE_FIX = ("hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS "
                    "terminator, ML-KEM only once client support allows")


def replacement_for(asset):
    if asset["classification"] == "SYMMETRIC-WEAK":
        return ("AES-256: rotate the key to 32 bytes",
                "the encryption configuration loads a 32 byte key and a "
                "scanner re-run classifies this asset SYMMETRIC-OK")
    return (f"signatures -> {SIGNATURE_FIX}; key establishment -> {KEY_EXCHANGE_FIX}",
            "a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, "
            "and the replacement certificate or configuration is the one served "
            "in production, not staged beside it")


def build_plan(inventory):
    assets = [a for a in inventory.get("assets", []) if "error" not in a]
    vulnerable = [a for a in assets if a["classification"] in
                  ("QUANTUM-VULNERABLE", "SYMMETRIC-WEAK")]
    vulnerable.sort(key=lambda a: a.get("priority_score", 0), reverse=True)
    ready = [a for a in assets if a["classification"] in ("PQC-READY", "SYMMETRIC-OK")]

    lines = [
        "# Post-Quantum Migration Plan",
        "",
        "Generated from a scanner inventory. Order is harvest now, decrypt "
        "later priority: external facing and long lived first, because that "
        "traffic is the easiest to record and the longest worth keeping.",
        "",
        f"Assets needing migration: {len(vulnerable)}. "
        f"Assets already fine: {len(ready)}.",
        "",
    ]
    for step, asset in enumerate(vulnerable, start=1):
        fix, done_when = replacement_for(asset)
        lines += [
            f"## Step {step}: {asset['asset']}",
            "",
            f"- Current state: {asset.get('public_key')} with "
            f"{asset.get('signature_algorithm')}; classification "
            f"{asset['classification']}; HNDL priority {asset['priority']} "
            f"(score {asset['priority_score']}).",
            f"- Replacement: {fix}.",
            f"- Done when: {done_when}.",
            "",
        ]
    if ready:
        lines += ["## No action", ""]
        for asset in ready:
            lines.append(f"- {asset['asset']}: {asset['classification']} "
                         f"({asset.get('public_key')}). Revisit at the next "
                         "inventory run; standards and support move.")
        lines.append("")
    lines += [
        "## Standing rules",
        "",
        "- New certificates and keys are issued PQC or hybrid by default; "
        "classical only with a written exception and an expiry date on it.",
        "- The inventory re-runs on every certificate change and at least "
        "monthly, so the plan is a diff, not a document that ages.",
        "- A step is done when the scanner says so against production, "
        "not when a ticket says so.",
        "",
    ]
    return "\n".join(lines)


def main(argv):
    if len(argv) != 1:
        print("usage: migration_plan.py <inventory.json>")
        return 2
    inventory = json.loads(Path(argv[0]).read_text())
    print(build_plan(inventory))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
