#!/usr/bin/env python3
"""hybrid_exchange.py: a working hybrid post-quantum key exchange.

Two parties run a classical X25519 exchange and an ML-KEM-768 (FIPS 203)
encapsulation in parallel, combine both shared secrets with HKDF-SHA256,
and use the result as an AES-256-GCM key for an encrypt and decrypt round
trip. The session stays secure if either half holds: X25519 protects
against today's attackers, ML-KEM against a future quantum one. That is
the hybrid construction TLS deployments are rolling out for exactly the
harvest now, decrypt later problem.

What is real here, checked on the build machine:
- X25519, ML-KEM-768, HKDF, and AES-256-GCM all run for real through the
  Python `cryptography` package (version 51.0.1 when this was written).
- The system OpenSSL on the same machine is 3.0.13, which predates PQC
  support (that arrived in OpenSSL 3.5), and liboqs is not installed.
  The demo therefore uses `cryptography`, not the openssl CLI.
- The combiner is a teaching construction: HKDF over the concatenation
  of the two shared secrets, in the spirit of the X-Wing combiner. It is
  not a byte for byte implementation of any standardized hybrid scheme,
  and it is not production code. Do not protect real traffic with it.

Run: python3 demo/hybrid_exchange.py
"""

import hashlib
import os
import sys

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    print("The Python 'cryptography' package is required and is not installed.")
    print("On this machine it was installed with: pip3 install cryptography")
    sys.exit(2)


def fingerprint(data):
    """Short SHA-256 fingerprint so the transcript never prints secrets."""
    return hashlib.sha256(data).hexdigest()[:16]


def run_exchange():
    """Run one hybrid exchange and return a dict of the moving parts."""
    # Classical half: X25519.
    alice_x = x25519.X25519PrivateKey.generate()
    bob_x = x25519.X25519PrivateKey.generate()
    alice_x_shared = alice_x.exchange(bob_x.public_key())
    bob_x_shared = bob_x.exchange(alice_x.public_key())
    assert alice_x_shared == bob_x_shared

    # Post-quantum half: ML-KEM-768. Bob encapsulates to Alice's key;
    # note that `cryptography` returns (shared secret, ciphertext).
    alice_kem = mlkem.MLKEM768PrivateKey.generate()
    kem_shared_bob, kem_ciphertext = alice_kem.public_key().encapsulate()
    kem_shared_alice = alice_kem.decapsulate(kem_ciphertext)
    assert kem_shared_alice == kem_shared_bob

    # Combiner: HKDF-SHA256 over both secrets, domain separated by label.
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pqc-readiness hybrid demo v1")
    session_key = hkdf.derive(alice_x_shared + kem_shared_alice)

    # Use it: AES-256-GCM round trip.
    message = b"inventory first, then migrate"
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, message, None)
    recovered = AESGCM(session_key).decrypt(nonce, ciphertext, None)
    assert recovered == message

    return {
        "x25519_shared": alice_x_shared,
        "kem_ciphertext": kem_ciphertext,
        "kem_shared": kem_shared_alice,
        "session_key": session_key,
        "message": message,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "recovered": recovered,
    }


def main():
    parts = run_exchange()
    print("Hybrid key exchange: X25519 + ML-KEM-768, AES-256-GCM")
    print(f"1. X25519 exchange done. Shared secret {len(parts['x25519_shared'])} bytes, "
          f"sha256:{fingerprint(parts['x25519_shared'])} (both sides identical)")
    print(f"2. ML-KEM-768 encapsulation done. Ciphertext {len(parts['kem_ciphertext'])} bytes, "
          f"shared secret {len(parts['kem_shared'])} bytes, "
          f"sha256:{fingerprint(parts['kem_shared'])} (both sides identical)")
    print(f"3. HKDF-SHA256 combiner over both secrets. Session key "
          f"{len(parts['session_key'])} bytes, sha256:{fingerprint(parts['session_key'])}")
    print(f"4. AES-256-GCM encrypt: {len(parts['message'])} byte plaintext -> "
          f"{len(parts['ciphertext'])} byte ciphertext (12 byte nonce, 16 byte tag)")
    print(f"5. AES-256-GCM decrypt: recovered plaintext matches the original: "
          f"{parts['recovered'] == parts['message']}")
    print(f"   plaintext: {parts['recovered'].decode()!r}")
    print("Result: a session key that needs both halves broken before it falls.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
