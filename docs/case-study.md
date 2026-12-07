# Case Study: PQC Readiness Starts With the Inventory

## The problem

On December 2, 2026, the NSA issued an advisory urging organizations to
transition encrypted systems to post-quantum standards, and industry
groups echoed it in a joint statement the same week. The standards are
not the bottleneck: NIST finalized ML-KEM (FIPS 203) for key
establishment, ML-DSA (FIPS 204) for signatures, and SLH-DSA (FIPS 205)
as the hash-based signature fallback in 2024, and CNSA 2.0 sets the
transition timelines for national security systems, with the commercial
world following the same curve.

The bottleneck is more basic. A quantum computer that breaks RSA and
elliptic curve crypto does not exist yet at the relevant scale, but the
attack does not wait for it. Harvest now, decrypt later: an adversary
records encrypted traffic today and decrypts it when the machine
arrives. That makes some of today's traffic already spent, and it makes
the order of migration a risk decision, not an administrative one.
External facing services with long lived key material go first, because
anyone can record them and the recordings stay valuable longest.

None of that sequencing is possible without an inventory, and the
inventory is the part most environments are missing. Certificates and
keys are scattered across PEM files, Kubernetes TLS secrets, ingress
definitions, and cert-manager resources. This repository builds the
first three steps of the response: list what you run, score it by
harvest risk, and turn the list into an ordered plan whose target state
is demonstrated in running code.

## Options considered

### Option A: Start migrating the known big services

Pick the obvious public endpoints, switch them to hybrid key exchange,
and work outward. Fast start, and the usual failure: the unknown assets
stay unknown, and they are rarely the tidy ones. Migration programs
stall on discovery either way; the only choice is whether discovery
happens first, on purpose, or later, by accident.

### Option B: Wait for vendor and CA support to mature

True that support is uneven. Also true that recorded traffic does not
care: every month of waiting is another month of harvestable sessions
on the classical endpoints. Waiting is a decision to accept that debt
in exchange for an easier migration later. Sometimes right for a given
asset, wrong as a default.

### Option C: Inventory, priority, plan, and a working target demo (chosen)

Scan what can be read from files and manifests, classify it against the
standards, score it by harvest risk, and generate the plan from the
inventory so the plan cannot drift from the facts. Pair it with a
hybrid exchange demo that runs for real, so "the target" is executable
evidence rather than a slide. The migration itself still belongs to
CAs, load balancers, and vendors; this makes sure it starts from a
list that is true.

## Recommendation

Option C. It is the only option where the first artifact is the thing
every later decision depends on, and where the plan regenerates from
the inventory instead of aging beside it.

## Rule catalogue

| Rule | What it catches | Why it exists |
|------|-----------------|---------------|
| PQC001 | Signature algorithm broken by Shor's algorithm (RSA, ECDSA, EdDSA) | An untrusted signature undermines every other control on the connection |
| PQC002 | Classical key establishment on a TLS asset | Sessions can be recorded today and decrypted when a quantum computer arrives |
| PQC003 | High harvest priority: external facing, long lived key material | That traffic is the easiest to record and stays valuable the longest |
| PQC004 | Symmetric key below the AES-256 class | Grover's algorithm halves effective symmetric strength; full length keys mostly survive |
| PQC005 | A TLS secret referenced but never supplied to the scanner | An inventory entry nobody has read is a guess with a priority attached |

## What was built and why

**The scanner** reads certificates through the openssl CLI rather than
a crypto library, because openssl is already on every platform host
and the inventory tool should run where the certs live. It maps the
NIST PQC OIDs by number, because an OpenSSL older than 3.5 prints the
OID for an ML-DSA certificate instead of a name; that turns out to be
enough to classify it. Manifests are read for what they declare:
cert-manager key algorithms, ingress TLS references (linked to the
Certificate resource that backs them when both are present), and
apiserver encryption key lengths.

**The priority score** is deliberately small: vulnerable, external,
long lived, in that order of weight. It exists to sort a plan, not to
pretend to be a risk model.

**The plan generator** maps each vulnerable asset to its standard
replacement and gives every step a done-when that a scanner re-run can
check. A plan step is done when the inventory says so, not when a
ticket says so.

**The demo** runs the hybrid construction the standards point at:
X25519 for today, ML-KEM-768 for the quantum case, HKDF over both, and
an AES-256-GCM round trip on the result. It uses the Python
`cryptography` package because that is where a real ML-KEM exists on a
machine with OpenSSL 3.0. The combiner is a teaching construction in
the spirit of X-Wing, labeled as such in the code.

## Risks and limits

- The scanner reads files. It does not discover certificates in a live
  cluster, a cloud account, or a load balancer, and it cannot see what
  an ingress actually serves unless that certificate is exported and
  handed to it. PQC005 exists to keep that gap visible.
- Classification is algorithm level. It says nothing about key custody,
  rotation hygiene, or whether a PQC-ready certificate chains to
  anything a client trusts.
- Support is uneven in the real world: many CAs cannot issue ML-DSA
  certificates yet, and client support for ML-KEM in TLS varies by
  platform and version. The plan's replacement text says "as your CA
  support allows" on purpose.
- The demo is a proof of the primitive, not a TLS stack. Do not protect
  real traffic with it.

## Validation

See `docs/validation.md` for captured output: the scanner over all
fixtures, the plan it generates, the hybrid demo transcript, and the
test suite, plus the exact tooling found on the build machine.
