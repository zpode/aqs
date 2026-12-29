# AQS threat model

**Applies to:** AQS-CS-17 (the default) and AQS-CS-22, with notes for CS-18, CS-20 and CS-21. **Status:** research; nothing here has been independently reviewed. Where this document and a profile specification disagree, the specification is normative and this document is in error.

## 1. What AQS protects

Two peers that have pinned each other's public identities out of band establish an authenticated session, then exchange records.

| Asset | Property sought |
| --- | --- |
| Application records | confidentiality, integrity, replay and reorder protection, key commitment |
| Session keys | secrecy, forward secrecy, independence across sessions |
| Peer identity | mutual authentication; no session completes with an impostor |
| Profile choice | no downgrade, because profiles are never negotiated |

## 2. Adversaries considered

1. **Harvest now, decrypt later.** A passive attacker records traffic today and gains a large quantum computer later.
2. **Active network attacker.** Reads, drops, reorders, modifies, replays and injects messages; can open many connections.
3. **Cryptanalytic breakthrough on one foundation.** A new algorithm, whether found by people or with AI assistance, breaks module lattices, *or* quasi-cyclic codes, *or* the elliptic-curve discrete log, but not all of them. This is the case AQS's assumption diversity is designed for.
4. **Long-term key theft after the fact.** The attacker steals a peer's ML-DSA-87 key (and, for CS-22, its static KEM keys) after sessions have ended.
5. **Stolen chain state.** The attacker obtains a peer's exported continuity chain.
6. **Malicious authenticated peer.** A legitimate peer that misbehaves within the protocol.
7. **Remote timing observer.** Measures handshake and record timing over the network.

## 3. What each profile is designed to provide

These are design goals backed by repository tests, not proven theorems.

**Confidentiality of session keys** (CS-17, CS-20, CS-21, CS-22). The attacker must break ML-KEM-1024 **and** HQC-256 **and** X448. Where a PSK or a continuity chain is in use, the attacker must also obtain it. All of these values enter a dual-PRF KMAC256 extract over a SHA3-512 transcript. CS-18 has two foundations, ML-KEM-1024 and P-256, plus the PSK and chain. **Against adversary 1:** X448 and P-256 fall to a quantum computer, so confidentiality then rests on the post-quantum KEMs (two of them in CS-17 and CS-22).

**Forward secrecy.** Every handshake uses fresh ephemeral KEM and X448 keys. Stealing long-term keys or chain state (adversaries 4 and 5) does not reveal past sessions, because the ephemeral secrets are erased.

**Authentication.**

| Profile, mode | To impersonate a peer, the attacker needs |
| --- | --- |
| CS-17, CS-18 | an ML-DSA-87 forgery for that peer, **and**, once the pair shares a continuity chain or PSK, that value too |
| CS-20, CS-21 | ML-DSA-87 (composite in CS-21) **and** SLH-DSA forgeries, plus the chain or PSK once held |
| CS-22 full | an ML-DSA-87 forgery **and** a break of the peer's static ML-KEM-1024 key **and** of its static HQC-256 key, plus the chain or PSK once held |
| CS-22 resumed | the chain value (and the PSK, if configured). **No public-key assumption is involved** |

Against adversary 3, a lattice-only breakthrough is enough to impersonate a peer at first contact in CS-17 and CS-18. It is not enough in CS-20, CS-21 or CS-22 full mode.

**Integrity and replay** (adversary 2):
- Handshake challenges are single-use, enforced by an `IAqsCs7ReplayStore`.
- Records carry sequence numbers and are refused on replay or reorder.
- A commitment tag is verified in constant time before AEAD decryption, with AES-256-GCM-SIV underneath.
- Phase keys ratchet, and an ML-KEM-1024 key update heals a compromised phase.

**Downgrade** (adversary 2):
- Each profile has its own message magic, suite byte and record marker, and refuses every other profile's messages.
- A peer that holds a chain refuses an offer that drops it.
- CS-22's mode byte is bound into the offer, the share, the chain binder and the transcript.

**Availability under concurrency.** Overlapping handshakes for one peer pair cannot desynchronize the chain: each side commits only if the chain is unchanged since the handshake read it. Before this was fixed (2026-12-28), a reordered completion could lock a pair out permanently.

## 4. Known limits

1. **No proof** of any profile's composition, and no external review.
2. **CS-22 resumed mode reduces authentication to chain secrecy** (adversary 5). Store chain state encrypted, and keep `maximumResumptions` low.
3. **Side channels** (adversary 7, and local attackers). .NET and BouncyCastle are trusted for constant-time behavior. HQC decapsulation has not been assessed, and CS-22's HQC keys are long-lived. CS-22 decapsulates under static keys only after verifying the peer's ML-DSA-87 signature. That keeps unauthenticated attackers from querying those keys, but not adversary 6, and not an attacker who can forge ML-DSA-87.
4. **Denial of service** (adversary 2). Before any client authentication, a server performs key encapsulations and an ML-DSA-87 signature in reply to a 9–25 KB offer, and its reply is larger than the offer (CS-22 full: 36.7 KB against 24.9 KB). Rate-limit before calling `Respond`.
5. **Replay protection depends on the deployment's store.** Only an in-memory test store exists. A multi-node deployment needs a shared, durable one.
6. **Trust bootstrap.** Identities are pinned out of band. There is no certificate, revocation or rotation lifecycle.
7. **Pre-standard HQC and non-validated modules.** HQC-256 is the round-4 submission. BouncyCastle 2.7.0 is not FIPS 140-3 validated, and the .NET ML-DSA SPKI APIs used are evaluation-only.

## 5. Out of scope

- **Compromise of a running endpoint:** memory disclosure, malware, or a debugger on a peer.
- **Physical and fault-injection attacks.**
- **Traffic analysis:** message sizes, timing patterns and connection metadata are not hidden.
- **An adversary that breaks every foundation a profile uses**, for example lattices, codes and elliptic curves together for CS-22. Such an adversary breaks AQS. **AQS makes no claim of security against unbounded or "superintelligent" adversaries.** Its claims are exactly the hardness assumptions above.
- **Misuse that the API cannot prevent:** reusing one replay store context across deployments, storing chain state or static keys unencrypted, or ignoring the research-status warnings.
