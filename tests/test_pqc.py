"""Tests for the scanner classification, the HNDL priority, the plan
ordering, and the hybrid demo. Run: python3 -m pytest tests/ -q
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scan = load("scan", "scanner/scan.py")
plan = load("migration_plan", "plan/migration_plan.py")
FIXTURES = ROOT / "scanner" / "fixtures"


def fixture_assets():
    assets = []
    for path in sorted(FIXTURES.iterdir()):
        assets.extend(scan.scan_path(path))
    return {a["asset"]: a for a in assets}


def test_rsa_cert_is_quantum_vulnerable_and_critical():
    assets = fixture_assets()
    rsa = next(a for a in assets.values() if a["asset"].endswith("rsa-cert.pem"))
    assert rsa["classification"] == "QUANTUM-VULNERABLE"
    assert rsa["priority"] == "CRITICAL"
    assert rsa["external_facing"] is True
    assert any("PQC001" in f for f in rsa["findings"])
    assert any("PQC003" in f for f in rsa["findings"])


def test_ecdsa_internal_cert_scores_below_the_external_rsa():
    assets = fixture_assets()
    rsa = next(a for a in assets.values() if a["asset"].endswith("rsa-cert.pem"))
    ec = next(a for a in assets.values() if a["asset"].endswith("ecdsa-cert.pem"))
    assert ec["classification"] == "QUANTUM-VULNERABLE"
    assert ec["external_facing"] is False
    assert ec["priority_score"] < rsa["priority_score"]


def test_mldsa_cert_is_pqc_ready_with_no_findings():
    assets = fixture_assets()
    ml = next(a for a in assets.values() if a["asset"].endswith("mldsa-cert.pem"))
    assert ml["signature_algorithm"] == "ML-DSA-65"
    assert ml["classification"] == "PQC-READY"
    assert ml["priority"] == "NONE"
    assert ml["findings"] == []


def test_aes256_encryption_config_is_symmetric_ok():
    assets = fixture_assets()
    enc = next(a for a in assets.values() if a["kind"] == "encryption-config")
    assert enc["classification"] == "SYMMETRIC-OK"
    assert "AES-256" in enc["public_key"]


def test_manifest_ingress_inherits_its_certificate_resource():
    assets = fixture_assets()
    ingress = next(a for a in assets.values() if a["kind"] == "manifest-ingress")
    assert ingress["classification"] == "QUANTUM-VULNERABLE"
    assert "Certificate resource" in ingress["public_key"]
    assert ingress["external_facing"] is True


def test_classify_algorithm_mapping():
    assert scan.classify_algorithm("sha256WithRSAEncryption") == "QUANTUM-VULNERABLE"
    assert scan.classify_algorithm("ecdsa-with-SHA256") == "QUANTUM-VULNERABLE"
    assert scan.classify_algorithm("ML-DSA-65") == "PQC-READY"
    assert scan.classify_algorithm("SLH-DSA-SHA2-128s") == "PQC-READY"
    assert scan.classify_algorithm("ML-KEM-768") == "PQC-READY"
    assert scan.classify_algorithm("AES-256") == "SYMMETRIC-OK"


def test_plan_orders_by_hndl_priority_and_maps_to_standards():
    assets = fixture_assets()
    text = plan.build_plan({"assets": list(assets.values())})
    steps = [line for line in text.splitlines() if line.startswith("## Step")]
    assert len(steps) == 5
    assert "rsa-cert.pem" in steps[0]
    assert "ML-DSA (FIPS 204)" in text
    assert "ML-KEM-768 (FIPS 203)" in text
    assert "SLH-DSA (FIPS 205)" in text
    assert "Done when:" in text
    assert text.index("## No action") > text.index(steps[-1])


def test_hybrid_demo_round_trip():
    demo = load("hybrid_exchange", "demo/hybrid_exchange.py")
    parts = demo.run_exchange()
    assert parts["recovered"] == parts["message"]
    assert len(parts["x25519_shared"]) == 32
    assert len(parts["kem_shared"]) == 32
    assert len(parts["kem_ciphertext"]) == 1088
    assert len(parts["session_key"]) == 32
