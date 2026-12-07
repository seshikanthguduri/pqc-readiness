# PQC Readiness: Inventory First, Then Migrate

## Overview

A small, working toolkit for starting a post-quantum cryptography (PQC)
migration in a platform or Kubernetes environment. A scanner builds the
crypto inventory: every certificate and TLS reference it can read, its
algorithms, its expiry, and whether it is QUANTUM-VULNERABLE, PQC-READY,
or SYMMETRIC-OK, scored by harvest now, decrypt later priority. A plan
generator turns that inventory into an ordered migration plan mapped to
the NIST standards. A demo runs a real hybrid key exchange, X25519 plus
ML-KEM-768, so the target state is something you can execute, not just
cite. Python 3.12, standard library first, with tests.

The trigger is public: in December 2026 the NSA urged organizations to
move encrypted systems to post-quantum standards now, because traffic
recorded today can be decrypted later. The standards are final: ML-KEM
for key establishment (FIPS 203), ML-DSA for signatures (FIPS 204),
SLH-DSA as the conservative signature fallback (FIPS 205), and the CNSA
2.0 timelines behind them. What most environments do not have yet is the
list. This repo builds the list.

## The problem

You cannot migrate what you have not listed. Certificates live in PEM
files, in TLS secrets, behind ingress controllers, and in cert-manager
resources, and nobody's spreadsheet of them is current. The migration
question that matters first is not "which algorithm" (the standards
answered that) but "what do we run, where, and which of it can an
adversary record today and read later." Priority follows from that:
external facing and long lived first.

## What is in here

| Path | What it does |
|------|--------------|
| `scanner/scan.py` | Inventory scanner: PEM certs via the openssl CLI, manifests via PyYAML. Classifies each asset and prints one-line findings with the fix in the line |
| `scanner/fixtures/` | Generated fixtures: an RSA cert, an ECDSA cert, an ML-DSA cert, a manifest set (Ingress, two cert-manager Certificates, a TLS Secret), an apiserver EncryptionConfiguration |
| `demo/hybrid_exchange.py` | Working hybrid exchange: X25519 + ML-KEM-768, HKDF combiner, AES-256-GCM round trip, every step printed |
| `plan/migration_plan.py` | Reads scanner JSON, emits a Markdown migration plan ordered by HNDL priority, each step with a checkable done-when |
| `tests/test_pqc.py` | 8 tests: classification, priority ordering, plan mapping, the demo round trip |
| `docs/case-study.md` | Problem, options, what was built and why, rule catalogue, limits |
| `docs/validation.md` | Real captured output from the fixtures, the demo, and the tests |
| `docs/Medium_Article_PQC.md` | The writeup that goes with this repo |

## A finding, verbatim

```
scanner/fixtures/rsa-cert.pem PQC001 signature algorithm sha256WithRSAEncryption is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
```

## Run it

```bash
python3 scanner/scan.py scanner/fixtures/                 # exits 1: vulnerable assets found
python3 scanner/scan.py scanner/fixtures/ --json inventory.json
python3 plan/migration_plan.py inventory.json
python3 demo/hybrid_exchange.py                            # needs the cryptography package
python3 -m pytest tests/ -q                                # 8 tests
```

The scanner needs only Python and the openssl CLI for certificates, plus
PyYAML for manifests. The demo needs the `cryptography` package, which
is where ML-KEM lives on a machine whose OpenSSL predates 3.5. See
`docs/validation.md` for exactly what was installed and run here.

## Honest scope

This is an inventory and planning tool with fixtures, not a migration.
It reads files you hand it; it does not scan a live cluster, a cloud
account, or traffic, and it cannot see the certificate an ingress
actually serves unless you export that certificate and scan the file
(the scanner flags that case instead of guessing quietly). The demo's
combiner is a teaching construction in the spirit of X-Wing, not a
standardized hybrid scheme and not production code. CA, library, and
vendor support for the NIST standards is real but uneven, and the plan
says "as your CA support allows" because that is the truth of it today.

## License

MIT
