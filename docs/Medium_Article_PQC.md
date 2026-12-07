# The NSA Said Hurry. So I Built the Inventory First.

## Why the first step of a post-quantum migration is a list, not an algorithm

On December 2, 2026, the NSA published an advisory urging organizations to move their encrypted systems to post-quantum standards, and industry groups backed it with a joint statement the same week. The wording was not the usual someday language. It said now, and it said it to everyone running encrypted systems, not just defense contractors.

The standards underneath the advisory are already final. NIST published ML-KEM for key establishment (FIPS 203), ML-DSA for signatures (FIPS 204), and SLH-DSA as the conservative signature fallback (FIPS 205) back in 2024. CNSA 2.0 puts timelines on top of them. So the algorithms are chosen. What almost nobody I talk to has is the list of what they actually run.

I run platform infrastructure. My certificates and keys live where everyone else's live: PEM files on hosts, TLS secrets in clusters, ingress definitions, cert-manager resources, an encryption config for the apiserver. Ask me to migrate all of it to post-quantum standards and my first honest answer is that I cannot enumerate "all of it" from memory, and neither can you. So I built the enumeration.

## The attack that does not wait for the computer

The reason the advisory says now, about machines that do not exist yet at the needed scale, has a name: harvest now, decrypt later.

An adversary does not need a quantum computer today. They need storage. They record encrypted traffic as it crosses networks they can see, and they keep it. When a cryptographically relevant quantum computer arrives, the recorded sessions open. The data most worth stealing has a long shelf life: health records, financial data, state secrets, anything still sensitive in fifteen years.

That one fact turns migration order into a risk decision. A public endpoint with a long lived certificate is being recorded by anyone who wants it, starting now, and every month of delay adds a month of recordings. An internal service with a ninety day certificate is a different problem entirely. Same algorithm family, completely different urgency. Any plan that treats them as one line item is not a plan. It is a wish with a Gantt chart.

## Inventory before migration, because the list is the plan

Here is the sequence I trust, and it is boring on purpose.

**One: list everything.** Every certificate, every TLS reference, every declared key, with its algorithm, key size, and expiry. Not the spreadsheet from the last audit. A scan, run against the files and manifests as they are today.

**Two: classify against the standards.** RSA, ECDSA, and friends are quantum vulnerable; Shor's algorithm ends them. ML-KEM, ML-DSA, and SLH-DSA are the ready column. AES-256 mostly survives, because Grover's algorithm only halves symmetric strength. Three buckets, no nuance theater.

**Three: score by harvest risk.** External facing first, long lived key material next. That ordering is the whole harvest now, decrypt later argument expressed as a sort key.

**Four: generate the plan from the list.** Each vulnerable asset mapped to its replacement standard, each step with a done-when a re-scan can check. The plan is a diff against the inventory, so it cannot quietly drift away from the facts.

## What I built

A small toolkit, in the open, that does those four steps.

**The scanner** reads PEM certificates through the openssl command line tool, because openssl is already on every host I have ever been handed, and it reads Kubernetes manifests for what they declare: cert-manager key algorithms, ingress TLS references, apiserver encryption key lengths. Every vulnerable asset gets findings in the format I use in my other tooling. One line: what is wrong, how to fix it, why the rule exists. This one is real output against a fixture:

`rsa-cert.pem PQC002 key establishment for this asset is classical, so TLS sessions can be recorded today and decrypted later. Fix: enable hybrid key exchange, X25519 plus ML-KEM-768 (FIPS 203), at the load balancer or ingress; recorded traffic is the one migration debt you cannot repay after the fact.`

One detail from building it that I did not expect: my machine's OpenSSL is 3.0, which predates post-quantum support, and it cannot load an ML-DSA certificate's public key. But it prints the algorithm OID, and the OID is enough to classify the cert as ready. The tooling gap is real and it is also smaller than it looks, which turned out to be the theme of the whole build.

**The plan generator** takes the scanner's JSON and emits the ordered migration plan. Signatures go to ML-DSA, long lived roots to SLH-DSA, key establishment to hybrid ML-KEM, each step ending with the same done-when: a re-run of the scanner no longer calls this asset vulnerable, and the replacement is the thing actually served in production, not staged beside it.

**The demo** is the part I cared about most. A migration plan that points at algorithms nobody on the team has ever executed is a rumor. So the repo includes a working hybrid key exchange: X25519 and ML-KEM-768 run side by side, both shared secrets feed an HKDF combiner, and the result drives an AES-256-GCM round trip. It runs. The transcript shows a 1,088 byte ML-KEM ciphertext, two 32 byte shared secrets, and a recovered plaintext that matches. The target state is not a slide. It is a program that exits zero.

## What this is not

It is a scanner and a planner with fixtures, not a migration. It reads files you hand it. It does not reach into a live cluster, and it cannot see the certificate your ingress actually serves unless you export that certificate and scan the file. The scanner says so, out loud, with a finding of its own, because an inventory entry nobody has read is a guess with a priority attached.

The honest limits are bigger than my tooling, and the advisory does not mention them. Many certificate authorities cannot issue an ML-DSA certificate today. Client support for ML-KEM in TLS varies by platform and version. The demo's combiner is a teaching construction in the spirit of X-Wing, not a standardized scheme, and you should not protect real traffic with it. The migration itself will be uneven, vendor by vendor, for years. None of that changes the first step, because the first step needs none of them. It needs a list.

## The rule I kept

You cannot migrate what you have not listed, and the recording has already started. The NSA advisory, the NIST standards, and the timelines are all, underneath the policy language, the same sentence: the inventory is overdue. Build the list, sort it by what an adversary can record today, and let the plan write itself from there.

The scanner, the plan generator, the hybrid demo, and the full case study are here: https://github.com/seshikanthguduri/pqc-readiness
