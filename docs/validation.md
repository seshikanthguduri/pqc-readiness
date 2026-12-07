# Validation

Real captured output, run locally against the shipped fixtures. Nothing here is illustrative; every block is a command that ran. Fingerprints in the demo transcript change on every run because the keys are fresh; the lengths and the round trip result do not.

## Tooling found on the build machine

Checked before anything was built:

```
$ python3 --version
Python 3.12.3
$ openssl version
OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13)
$ python3 -c "import oqs"
ModuleNotFoundError: No module named 'oqs'
$ pip3 install cryptography   (the stock Python had no cryptography module)
cryptography 51.0.1
```

What that means, honestly:

- OpenSSL 3.0.13 has no post-quantum support (ML-KEM and ML-DSA arrived in OpenSSL 3.5), and liboqs is not installed. The openssl CLI can still read an ML-DSA certificate's metadata and prints its algorithm as the OID 2.16.840.1.101.3.4.3.18, which the scanner maps to ML-DSA-65. It cannot load that certificate's public key.
- The Python `cryptography` package, version 51.0.1, was installed with pip for this build. It carries a real ML-KEM-768 and ML-DSA, and the demo uses them. Without that package the demo cannot run; it exits with a message saying so rather than falling back to a simulation.
- pytest was likewise installed with pip to run the suite.

## Fixtures

Generated locally, private keys deleted after generation:

```
openssl req -x509 -newkey rsa:2048, 825 days, SAN api.example.com     -> scanner/fixtures/rsa-cert.pem
openssl req -x509 -newkey ec P-256, 90 days, SAN internal.corp.internal -> scanner/fixtures/ecdsa-cert.pem
ML-DSA-65 self-signed cert written with the cryptography package       -> scanner/fixtures/mldsa-cert.pem
Written by hand: an Ingress, two cert-manager Certificates, a TLS Secret -> scanner/fixtures/manifests.yaml
Written by hand: apiserver EncryptionConfiguration, one 32 byte aesgcm key -> scanner/fixtures/encryption-config.yaml
```

## Scanner over all fixtures (exit 1: vulnerable assets found)

```
scanner/fixtures/rsa-cert.pem
  kind: certificate  subject: CN = api.example.com, O = Example Platform
  signature: sha256WithRSAEncryption  public key: RSA 2048-bit  expires: 2029-03-11 (824 days left)
  key exchange: classical: TLS falls back to RSA key transport or ECDHE groups
  classification: QUANTUM-VULNERABLE  hndl priority: CRITICAL (score 100)
  scanner/fixtures/rsa-cert.pem PQC001 signature algorithm sha256WithRSAEncryption is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/rsa-cert.pem PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/rsa-cert.pem PQC003 harvest now, decrypt later priority is CRITICAL: external facing with long lived key material. Fix: move this asset to the front of the migration plan; every month of delay is another month of traffic an adversary can store. Source: docs/case-study.md#rule-catalogue
scanner/fixtures/manifests.yaml:payments/payments-web tls->payments-tls
  kind: manifest-ingress  subject: payments.example.com
  signature: served from the referenced TLS secret  public key: RSA 2048-bit (from Certificate resource)  expires: None (None days left)
  key exchange: classical: TLS falls back to RSA key transport or ECDHE groups
  classification: QUANTUM-VULNERABLE  hndl priority: HIGH (score 70)
  scanner/fixtures/manifests.yaml:payments/payments-web tls->payments-tls PQC001 signature algorithm key behind the TLS secret (RSA 2048-bit (from Certificate resource)) is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/manifests.yaml:payments/payments-web tls->payments-tls PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/manifests.yaml:payments/payments-web tls->payments-tls PQC003 harvest now, decrypt later priority is HIGH: external facing. Fix: move this asset to the front of the migration plan; every month of delay is another month of traffic an adversary can store. Source: docs/case-study.md#rule-catalogue
scanner/fixtures/manifests.yaml:payments/payments-cert
  kind: manifest-certificate  subject: payments.example.com
  signature: set by issuer at signing time  public key: RSA 2048-bit  expires: None (None days left)
  key exchange: classical: TLS falls back to RSA key transport or ECDHE groups
  classification: QUANTUM-VULNERABLE  hndl priority: HIGH (score 70)
  scanner/fixtures/manifests.yaml:payments/payments-cert PQC001 signature algorithm declared private key RSA 2048-bit is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/manifests.yaml:payments/payments-cert PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/manifests.yaml:payments/payments-cert PQC003 harvest now, decrypt later priority is HIGH: external facing. Fix: move this asset to the front of the migration plan; every month of delay is another month of traffic an adversary can store. Source: docs/case-study.md#rule-catalogue
scanner/fixtures/ecdsa-cert.pem
  kind: certificate  subject: CN = internal.corp.internal, O = Example Platform
  signature: ecdsa-with-SHA256  public key: EC 256-bit (P-256)  expires: 2027-03-07 (89 days left)
  key exchange: classical: TLS falls back to RSA key transport or ECDHE groups
  classification: QUANTUM-VULNERABLE  hndl priority: MEDIUM (score 40)
  scanner/fixtures/ecdsa-cert.pem PQC001 signature algorithm ecdsa-with-SHA256 is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/ecdsa-cert.pem PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact. Source: docs/case-study.md#rule-catalogue
scanner/fixtures/manifests.yaml:platform/internal-cert
  kind: manifest-certificate  subject: internal.corp.internal
  signature: set by issuer at signing time  public key: ECDSA 256-bit  expires: None (None days left)
  key exchange: classical: TLS falls back to RSA key transport or ECDHE groups
  classification: QUANTUM-VULNERABLE  hndl priority: MEDIUM (score 40)
  scanner/fixtures/manifests.yaml:platform/internal-cert PQC001 signature algorithm declared private key ECDSA 256-bit is broken by Shor's algorithm on a cryptographically relevant quantum computer. Fix: reissue with ML-DSA (FIPS 204) signatures, or SLH-DSA (FIPS 205) for long lived roots, as your CA support allows; an untrusted signature makes every other control on the connection decoration. Source: docs/case-study.md#rule-catalogue
  scanner/fixtures/manifests.yaml:platform/internal-cert PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact. Source: docs/case-study.md#rule-catalogue
scanner/fixtures/mldsa-cert.pem
  kind: certificate  subject: CN = pqc.example.com, O = Example Platform
  signature: ML-DSA-65  public key: ML-DSA-65  expires: 2027-12-07 (364 days left)
  key exchange: signature only; pair with ML-KEM key establishment (FIPS 203)
  classification: PQC-READY  hndl priority: NONE (score 0)
scanner/fixtures/encryption-config.yaml:default/apiserver-encryption aesgcm key key1
  kind: encryption-config  subject: apiserver encryption at rest
  signature: n/a (symmetric)  public key: AES-256 via aesgcm  expires: None (None days left)
  key exchange: n/a (symmetric)
  classification: SYMMETRIC-OK  hndl priority: NONE (score 0)
summary: PQC-READY=1, QUANTUM-VULNERABLE=5, SYMMETRIC-OK=1
```

## Plan generated from that inventory

```
# Post-Quantum Migration Plan

Generated from a scanner inventory. Order is harvest now, decrypt later priority: external facing and long lived first, because that traffic is the easiest to record and the longest worth keeping.

Assets needing migration: 5. Assets already fine: 2.

## Step 1: scanner/fixtures/rsa-cert.pem

- Current state: RSA 2048-bit with sha256WithRSAEncryption; classification QUANTUM-VULNERABLE; HNDL priority CRITICAL (score 100).
- Replacement: signatures -> ML-DSA (FIPS 204) for certificates and code signing; SLH-DSA (FIPS 205) where the signed artifact must stay verifiable for a decade or more; key establishment -> hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS terminator, ML-KEM only once client support allows.
- Done when: a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, and the replacement certificate or configuration is the one served in production, not staged beside it.

## Step 2: scanner/fixtures/manifests.yaml:payments/payments-web tls->payments-tls

- Current state: RSA 2048-bit (from Certificate resource) with served from the referenced TLS secret; classification QUANTUM-VULNERABLE; HNDL priority HIGH (score 70).
- Replacement: signatures -> ML-DSA (FIPS 204) for certificates and code signing; SLH-DSA (FIPS 205) where the signed artifact must stay verifiable for a decade or more; key establishment -> hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS terminator, ML-KEM only once client support allows.
- Done when: a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, and the replacement certificate or configuration is the one served in production, not staged beside it.

## Step 3: scanner/fixtures/manifests.yaml:payments/payments-cert

- Current state: RSA 2048-bit with set by issuer at signing time; classification QUANTUM-VULNERABLE; HNDL priority HIGH (score 70).
- Replacement: signatures -> ML-DSA (FIPS 204) for certificates and code signing; SLH-DSA (FIPS 205) where the signed artifact must stay verifiable for a decade or more; key establishment -> hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS terminator, ML-KEM only once client support allows.
- Done when: a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, and the replacement certificate or configuration is the one served in production, not staged beside it.

## Step 4: scanner/fixtures/ecdsa-cert.pem

- Current state: EC 256-bit (P-256) with ecdsa-with-SHA256; classification QUANTUM-VULNERABLE; HNDL priority MEDIUM (score 40).
- Replacement: signatures -> ML-DSA (FIPS 204) for certificates and code signing; SLH-DSA (FIPS 205) where the signed artifact must stay verifiable for a decade or more; key establishment -> hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS terminator, ML-KEM only once client support allows.
- Done when: a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, and the replacement certificate or configuration is the one served in production, not staged beside it.

## Step 5: scanner/fixtures/manifests.yaml:platform/internal-cert

- Current state: ECDSA 256-bit with set by issuer at signing time; classification QUANTUM-VULNERABLE; HNDL priority MEDIUM (score 40).
- Replacement: signatures -> ML-DSA (FIPS 204) for certificates and code signing; SLH-DSA (FIPS 205) where the signed artifact must stay verifiable for a decade or more; key establishment -> hybrid X25519 + ML-KEM-768 (FIPS 203) at the TLS terminator, ML-KEM only once client support allows.
- Done when: a scanner re-run no longer classifies this asset QUANTUM-VULNERABLE, and the replacement certificate or configuration is the one served in production, not staged beside it.

## No action

- scanner/fixtures/mldsa-cert.pem: PQC-READY (ML-DSA-65). Revisit at the next inventory run; standards and support move.
- scanner/fixtures/encryption-config.yaml:default/apiserver-encryption aesgcm key key1: SYMMETRIC-OK (AES-256 via aesgcm). Revisit at the next inventory run; standards and support move.

## Standing rules

- New certificates and keys are issued PQC or hybrid by default; classical only with a written exception and an expiry date on it.
- The inventory re-runs on every certificate change and at least monthly, so the plan is a diff, not a document that ages.
- A step is done when the scanner says so against production, not when a ticket says so.
```

## Hybrid demo transcript

```
Hybrid key exchange: X25519 + ML-KEM-768, AES-256-GCM
1. X25519 exchange done. Shared secret 32 bytes, sha256:9afe4ff8ca274c1d (both sides identical)
2. ML-KEM-768 encapsulation done. Ciphertext 1088 bytes, shared secret 32 bytes, sha256:18af3f3ed273f885 (both sides identical)
3. HKDF-SHA256 combiner over both secrets. Session key 32 bytes, sha256:4fd1319d2b3bf01e
4. AES-256-GCM encrypt: 29 byte plaintext -> 45 byte ciphertext (12 byte nonce, 16 byte tag)
5. AES-256-GCM decrypt: recovered plaintext matches the original: True
   plaintext: 'inventory first, then migrate'
Result: a session key that needs both halves broken before it falls.
```

## Test suite

```
tests/test_pqc.py::test_rsa_cert_is_quantum_vulnerable_and_critical PASSED [ 12%]
tests/test_pqc.py::test_ecdsa_internal_cert_scores_below_the_external_rsa PASSED [ 25%]
tests/test_pqc.py::test_mldsa_cert_is_pqc_ready_with_no_findings PASSED  [ 37%]
tests/test_pqc.py::test_aes256_encryption_config_is_symmetric_ok PASSED  [ 50%]
tests/test_pqc.py::test_manifest_ingress_inherits_its_certificate_resource PASSED [ 62%]
tests/test_pqc.py::test_classify_algorithm_mapping PASSED                [ 75%]
tests/test_pqc.py::test_plan_orders_by_hndl_priority_and_maps_to_standards PASSED [ 87%]
tests/test_pqc.py::test_hybrid_demo_round_trip PASSED                    [100%]
============================== 8 passed in 0.68s ===============================
```

## Honest scope

The fixtures are small by design: one asset per classification, so a reader can see exactly which input produces which priority. The scanner's external facing test is a hostname suffix heuristic (names ending in .internal, .local, .lan, or .svc count as internal), which is a sorting aid, not a network truth. The demo proves the primitives compose; it is not a TLS handshake and protects nothing.
