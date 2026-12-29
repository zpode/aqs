# AQS Technical Guide

**Document:** AQS-TG-001  
**Status:** Advanced Quantum-Safe Cryptography engineering guide, draft 0.1  
**Profile:** AQS-256 research program / AQS-CS-17 (default for new sessions), AQS-CS-22, AQS-CS-21, AQS-CS-20, AQS-CS-19, AQS-CS-18 (supported, opt-in), AQS-CS-16, AQS-CS-15, AQS-CS-14, AQS-CS-13, AQS-CS-12, and AQS-CS-11 high-parameter handshake profiles carrying the AES-256-GCM-SIV record layer  
**Runtime:** .NET 10  
**Audience:** Cryptography reviewers, implementers, platform engineers, and security evaluators

**Profile naming:** `AQS-CS-x` means AQS Crypto Strength profile series. The suffix is a version/profile identifier, not a quantified security strength or assurance score. `AQS-CS-2` does not mean level 2 cryptographic strength; the current scoped component assurance maturity score is AAMS 5/10 (not a strength rating).

**Terminology:** “Advanced Quantum-Safe Cryptography” (AQS) is the name of this project and its protocol family. It is a name, not evidence that any profile is post-quantum secure.

> **Status and claims.** AQS-CS-17 is the default profile for new sessions. It closes the three gaps Section 26 found when CS-16 was assessed against the Ericsson submission to the NIST Workshop on Guidance for KEMs. **Gap C is the one that changes the security argument:** HQC-256 joins ML-KEM-1024 in the combiner, so key agreement now rests on two unrelated problems — module lattices and the decoding of random quasi-cyclic codes — and a single advance against Module-LWE no longer takes key agreement and authentication together. **Gap A** replaces P-256 with X448 (RFC 7748). **Gap B** moves the whole key schedule, including record keys and the commitment tag, to KMAC256 and SHA3-512, so no SHA-2 remains above the record AEAD. CS-16's dual-PRF extract, key commitment, usage limits, continuity chain, mutual ML-DSA-87 authentication, optional PSK, exporter and healing key updates are all retained, and all profiles reject lower suites and are never negotiated. The combiner is `ss_mlkem ‖ ss_hqc ‖ ss_x448 ‖ psk ‖ chain`. The repository includes normative specifications ([CS-11 v1.1](AQS-CS-11-Specification.md), [CS-12 v1.0](AQS-CS-12-Specification.md), [CS-13 v1.0](AQS-CS-13-Specification.md), [CS-14 v1.0](AQS-CS-14-Specification.md), [CS-15 v1.0](AQS-CS-15-Specification.md), [CS-16 v1.0](AQS-CS-16-Specification.md), [CS-17 v1.0](AQS-CS-17-Specification.md), [CS-18 v1.0](AQS-CS-18-Specification.md), [CS-19 v1.0](AQS-CS-19-Specification.md), [CS-20 v1.0](AQS-CS-20-Specification.md)), vectors from an independent spec-derived implementation, a component crypto inventory and migration map, 55-group local test evidence (**all 55 also pass on Linux once OpenSSL 3.5 is present**, including AQS-CS-20 on the platform SLH-DSA engine; on stock Ubuntu 24.04 with OpenSSL 3.0.13, 40 pass and 16 provider-dependent groups skip), and local benchmarks. **`AqsCertificationService` runs the algorithm self-tests and reports this posture programmatically; it issues no certification and cannot — see Section 31.**
>
> **Three supported profiles, chosen by constraint rather than by number.** CS-17 is the bootstrap default and the only one with a second KEM, which is the only mechanism here that survives a quantum adversary attacking confidentiality; it costs a non-FIPS third-party dependency and a wire format that will change when HQC is standardized. **CS-18** is CS-16 plus the Keccak schedule alone, with no dependency and a stable wire format, for deployments that cannot take BouncyCastle. **CS-19** is CS-18 plus composite MLDSA87-ECDSA-P384-SHA512 identities, so impersonation needs two signature forgeries — but the classical half falls to Shor, so that margin is against a classical break only. Section 29 gives the decision table.
>
> **CS-17 buys assumption diversity by spending implementation assurance, and that trade is not obviously right for every deployment.** It is the first AQS profile to depend on a third-party library: .NET has no X448 and no second KEM, so X448 and HQC-256 come from BouncyCastle, which is **not** a FIPS-validated build. **HQC is not yet a published NIST standard** — NIST selected it in March 2025 and this is the round-4 parameter set, so these bytes will very likely not match the eventual standard and CS-17 must be expected to need a breaking revision. All third-party use is confined to one file. **CS-16 remains supported and remains BCL-only** for anyone who judges the trade wrong. CS-17 is also about **5.2× larger on the wire** (offer 8,916 B, response 20,685 B), which rules it out for constrained networks.
>
> **Gaps A and B do not make AQS stronger**, and Section 27.2 says so at length: the combiner concatenates, so P-256 never weakened CS-16, and KMAC256 is not cryptanalytically stronger than HMAC-SHA-512. Their value is a smaller assumption footprint and alignment with de facto standards. **No new primitive mathematics is introduced.** **No superiority over AES-256 or ChaCha20-Poly1305 on strength is established** — the record AEAD is still AES-256-GCM-SIV. **No resistance to arbitrary future AI, AGI or superintelligence is claimed.** **ML-DSA-87 authentication is still lattice-only**, which is now the largest open gap, having replaced the key-agreement monoculture; SLH-DSA remains unavailable. The score stays at **AAMS 5/10**. Still open: authentication diversity, independent formal proof and review, durable distributed replay, certificate/trust lifecycle, cross-platform provider validation, FIPS/CNSA/PCI validation, and production approval. Section 22 compares CS-14 with ML-KEM-1024 alone; Section 23 covers the CS-15 chain; Section 24 states that a session is not storage; Section 25 covers CS-16's three mechanisms; Section 26 is the assessment that produced CS-17; Section 27 states what CS-17 changes and what it costs; Section 28 states why no profile is removed, how the legacy write path is retired instead, and which gaps a base-class-library-only build can still close.

## Profile lineage

| Profile | Defined role in this research tree | Status |
| --- | --- | --- |
| AQS-CS-1 | Foundational record candidate: HKDF-SHA-512 plus AES-256-GCM-SIV, without the CS-2 outer commitment tag. | Historical design baseline; no separate CS-1 wire/API implementation is currently present. |
| AQS-CS-2 | CS-1 record construction plus an outer HMAC-SHA-512 key/context commitment target and versioned envelope. | Implemented candidate; commitment property is not proved. |
| AQS-CS-3 | CS-2 records with ML-KEM-768 + P-256 ECDH setup, transcript-derived directional keys, and bilateral key confirmation. | Implemented research candidate; identity authentication and custom-combiner proof are absent. |
| AQS-CS-4 | CS-3 session with strict sequential framing; sequence and frame header are included in record AAD. | Implemented research candidate; replay/order protection is process/session-local and not a new cipher primitive. |
| AQS-CS-5 | CS-4 plus ML-DSA-65 server signature over the canonical CS-3 transcript; client verifies a pinned/trusted server signature before sending key confirmation. | Implemented research candidate; trust provisioning, client identity, and formal authentication/composition proofs remain external/open. |
| AQS-CS-6 | CS-5 plus client ML-DSA-65 signature over the same hybrid transcript and a digest of the client verification-key SPKI; server verifies it before accepting client key confirmation. | Implemented research candidate; both key trust decisions and identity authorization remain caller supplied. No proof or certification. |
| AQS-CS-7 | CS-6 plus canonical context binding client/server identities, profile/version, fixed suite, epoch, issue/expiry times, and a 32-byte challenge; server requires atomic challenge consumption. | Implemented research candidate with a replay-store interface; only an in-memory test double is supplied. Durable distributed challenge issuance/consumption, key authorization, formal proof, and certification remain open. |
| AQS-CS-8 | CS-7 protocol and wire format unchanged; replaces the byte-oriented GHASH/POLYVAL kernel loop with an equivalent two-`ulong` scalar implementation. | Preserve exact RFC 8452 output and reduce kernel work while retaining a simple differential reference. No primitive-security increase is claimed. |
| AQS-CS-9 | CS-7/CS-8 wire and field math retained; tune the AES-CTR provider batch to 128 blocks by default and move final challenge freshness authority into the replay store. | Preserve wire output while reducing provider-call overhead; avoid trusting a caller-supplied clock for one-use challenge consumption. Both are implementation/protocol assurance changes, not primitive-strength increases. |
| AQS-CS-11 | New AQH11 handshake and envelope marker using ML-KEM-1024, ML-DSA-87, P-256 ECDH, transcript-bound key derivation, and CS-7 challenge/replay context. | Implemented research candidate; current local tests pass. It is not a new cipher primitive or a proven security-strength increase. Exact combiner conformance, distributed replay, independent review, cross-platform support, robust multi-run benchmarks, and certification remain open. |
| AQS-CS-12 | CS-11 primitives with both ML-DSA-87 SPKIs bound into the transcript, proof that the client signing key matches the bound key, freshness recheck before challenge consumption, and a one-way traffic ratchet every 2^16 records (generation derived from the authenticated sequence number; no new wire field). Record keys are cached per generation. Distinct `AQH12` offer and record marker 12. | Implemented research candidate (default until CS-13). Spec v1.0, independent reference vectors across a ratchet boundary, and handshake attack tests pass. Not a new primitive and not a primitive-strength increase. Ratchet/key-binding formal models, SLH-DSA co-signature, and all CS-11 gates remain open. |
| AQS-CS-13 | CS-12 handshake with `AQH13`/marker 13 plus a 64-byte root key. Sessions add a client-initiated ML-KEM-1024 key update (`RK_p = HMAC-SHA-512(UT_p, RK_{p-1} ‖ ss)`) for post-compromise healing against a passive attacker, an `AQF5` frame with an authenticated 32-bit key phase and record type, the CS-12 ratchet restarted per phase, and a full HMAC-SHA-256 commitment tag. | Implemented research candidate (default until CS-14). Spec v1.0, independent vectors across a key update, a three-update handshake test, and downgrade tests pass. Not a new primitive. Healing does not hold against an active attacker holding stolen state during an update. Update-combiner proof, SLH-DSA, and all CS-11 gates remain open. |
| AQS-CS-14 | New handshake with ephemeral ML-KEM-1024 and ephemeral-ephemeral P-256 ECDH (forward secrecy against long-term key theft; the server holds only an ML-DSA-87 key). The combiner is exactly HKDF-SHA-512 over `ss_kem ‖ ss_ecdh ‖ psk`, with an optional 256-bit PSK whose identity is bound in the transcript. Adds a key exporter. Distinct `AQH14`/`AQR14` messages, marker 14, and `AQF6` frames; CS-13 session, key updates, and commitment. | Implemented research candidate and bootstrap default. Spec v1.0, independent vectors in both PSK modes, and handshake, PSK-binding, tampering, replay, and downgrade tests pass. Construction-level parity with ML-KEM-1024, and stronger only with a PSK (Section 22). Composition proof, independent review, and all earlier gates remain open. |
| AQS-CS-17 | Closes the three gaps of the Section 26 assessment. **HQC-256 joins ML-KEM-1024 in the combiner** (`ss_mlkem ‖ ss_hqc ‖ ss_x448 ‖ psk ‖ chain`), so key agreement rests on two unrelated problems; **X448** replaces P-256; the key schedule, record keys and commitment tag move to **KMAC256 and SHA3-512**, removing SHA-2 above the AEAD. `AQH17`/`AQR17`, marker 17, `AQF9` frames. | Implemented research candidate and bootstrap default. Spec v1.0, independent vectors from a from-scratch Keccak/cSHAKE/KMAC implementation checked against SP 800-185 Sample 4, and X448 RFC 7748, HQC round-trip, combiner-dependence and downgrade tests pass. **First profile with a third-party dependency (BouncyCastle, not FIPS-validated), and HQC is not yet a published standard, so a breaking revision is expected.** Authentication is still lattice-only. All earlier gates remain open. |
| AQS-CS-18 | **CS-16 with Gap B alone**, and nothing else. Transcript to SHA3-512, every derivation step to KMAC256, including record keys and the commitment tag. Keeps P-256 and the single ML-KEM, so the wire format is byte-for-byte CS-16's: offer 1712, response 6297. `AQH18`/`AQR18`, marker 18, `AQFA` frames. | Implemented research candidate, supported for new sessions. Spec v1.0, independent vectors, and a structural test that the offer and share stay CS-16-sized, so no second KEM can have crept in. **Needs no dependency beyond .NET 10.** Closes the packaging mistake in CS-17, which bundled a dependency-free change with two that need one. Adds no security over CS-16 against a lattice break: Section 29.2. Lattice monoculture, composition proof and independent review remain open. |
| AQS-CS-19 | **CS-18 with composite MLDSA87-ECDSA-P384-SHA512 identities.** Both halves must verify, bare ML-DSA-87 keys are rejected at both ends, and the response **length-prefixes the signature** because composite signatures are variable length (4729–4731). `AQH19`/`AQR19`, marker 19, `AQFB` frames. | Implemented research candidate, supported for new sessions. Spec v1.0, independent vectors, and tests covering variable-length parsing, truncation and refusal of lattice-only identities. **Needs no dependency beyond .NET 10**, but `CompositeMLDsa` is evaluation-only (`SYSLIB5006`). **ECDSA-P384 falls to Shor, so this is a classical-fallback margin, not post-quantum authentication diversity.** Costs +105 bytes and +3.13 ms. Confidentiality is unchanged from CS-18. |
| AQS-CS-20 | **CS-17 with SLH-DSA-SHAKE-256f (FIPS 205) alongside ML-DSA-87.** Both signatures are made over the same transcript and both must verify; identities are a pair of public keys and a bare ML-DSA-87 SPKI is refused at both ends. With CS-17's two KEM foundations retained, **key agreement and authentication each rest on two unrelated post-quantum problems.** `AQH20`/`AQR20`, marker 20, `AQFC` frames. | Implemented research candidate. Spec v1.0, independent vectors, and tests that corrupt each signature separately to prove neither alone suffices. **Closes the post-quantum authentication-diversity gate that every earlier round left open.** Costs **+203 ms and +49,856 bytes per handshake** — 42× CS-17's time. **Not deployable on most hosts: `System.Security.Cryptography.SlhDsa` needs Windows CNG support or OpenSSL 3.5+, and fails closed otherwise.** Independence of the two signature problems is heuristic, and both rely on Keccak at the primitive level. |
| AQS-CS-16 | CS-15's wire format unchanged, with three assurance mechanisms: a **dual-PRF extract** (`PRK = HMAC(TH, IKM) XOR HMAC(IKM, label ‖ TH)`) that removes reliance on HMAC being a dual-PRF; a **key-committing record layer** stated normatively and verified before any AEAD decryption; and **enforced per-phase usage limits** (2^32 application records, 2^40 bytes) that fail closed on application records while leaving the key-update control record free, so a spent phase fails closed and not stuck. `AQH16`/`AQR16`, marker 16, `AQF8` frames. | Implemented research candidate and bootstrap default. Spec v1.0, independent vectors in all three combiner modes publishing **both extract terms separately**, and dual-PRF, commitment, usage-limit and budget-reset tests pass. Answers three stated ML-KEM gaps (Section 25); adds no primitive and no strength claim over AES-256 or ChaCha20-Poly1305. M1's combiner independence is heuristic. Lattice monoculture, composition proof, independent review and all earlier gates remain open. |
| AQS-CS-15 | CS-14's handshake plus a **continuity chain**: 32 bytes of per-peer state mixed into the combiner as a fourth input (`ss_kem ‖ ss_ecdh ‖ psk ‖ chain`), advanced from the handshake PRK and bound by an HMAC-SHA-512 binder over the offer. Exploits the one property a KEM cannot have, since ML-KEM is stateless by construction. Fail-closed against stripping; recovers from a one-step desynchronization. Distinct `AQH15`/`AQR15` messages, marker 15, and `AQF7` frames. | Implemented research candidate and bootstrap default. Spec v1.0, independent vectors in all three combiner modes, and continuity, fail-closed, desync-recovery, binder-replay and downgrade tests pass. Stronger than ML-KEM-1024 alone against a quantum attacker once a chain exists, without provisioning (Section 23). Composition proof, independent review, and all earlier gates remain open. |

Optimization round 12 applies to every profile with an unchanged wire format. POLYVAL uses a hardware carry-less multiply when one is available, with the CS-8 scalar kernel as fallback and test oracle: x86 PCLMULQDQ is verified on Windows and Linux, and ARM64 PMULL is implemented but not yet run on ARM64 hardware.

**Platform evidence:**

| Platform | Groups | Notes |
| --- | --- | --- |
| Windows x64, .NET 10.0.14 | 55 pass | All groups |
| Linux (WSL2 Ubuntu 24.04) x64, .NET 10.0.14, OpenSSL 3.0.13 | 40 pass, 16 skipped | Handshakes skipped because ML-KEM/ML-DSA need OpenSSL 3.5+. The fail-closed check passes. Reproduce with `tools/Run-LinuxValidation.sh` |
| Linux (WSL2 Ubuntu 24.04) x64, .NET 10.0.14, **OpenSSL 3.5.3** | **55 pass, 0 skipped** | Every group, with **AQS-CS-20 running on `System.Security.Cryptography.SlhDsa`** rather than the test adapter. The only configuration here in which the whole suite runs. Set up with `tools/Setup-LinuxOpenSsl35.sh` (no root, no compiler, system OpenSSL untouched), then `tools/Run-LinuxValidation.sh`, which prefers it automatically |
| ARM64 | not run | No hardware available |

Profile numbers are format/version labels, not security rankings. CS-17 is the current research implementation candidate, but none of CS-1 through CS-17 is production-ready. A future production profile requires a frozen interoperable specification, stable standardized dependencies, two-way peer authentication, persistent/system-level rollback and replay controls where needed, formal composition analysis, independent review, and applicable certification evidence.

## AQS assurance maturity score: Level 5 component evidence, Level 10 target

**Scope of this score:** the AQS-CS-11 through AQS-CS-14 library component, specifications, tests, vectors, benchmark artifact, and migration handoff on the recorded Windows x64/.NET 10 reference host. It does not score any adopter's full enterprise, cloud, PKI, firmware, hardware-root, vendor, or data estate. The separate adopter checklist in [AQS-Crypto-Inventory-and-Migration.md](AQS-Crypto-Inventory-and-Migration.md) remains required for deployment readiness.

The **AQS Assurance Maturity Score (AAMS)** measures evidence maturity for this precise component scope. It is not cryptographic strength, security bits, probability of compromise, production readiness, or an algorithm ranking. Score the highest consecutive gate for which evidence exists; do not average partial gates. Standardized primitives do not make a custom composition standardized, approved, or validated.

CIRG recommends continuing PQC migration, choosing the highest security level each application can support, hybrids across distinct mathematical foundations, agility, broader standardized diversity, and transparent collaborative cryptanalysis. NSA's December 2026 guidance adds crypto inventory/risk triage, prioritizing firmware signatures and hardware roots, acquisition of validated products, fielded-system plans, capacity for agility, and tracking vulnerable systems. NIST IR 8547 sets risk-prioritized federal milestones and recommends ML-KEM-768 as its default balance while allowing other sets for higher security or practical constraints. Federal deadlines do not automatically apply to all private organizations. [CIRG](https://cirg.org/statements/1/), [NSA guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf).

| Level | Evidence gate | AQS-CS-11 to CS-14 component assessment |
| ---: | --- | --- |
| 1 | Intended use, assets, attacker capabilities, scope, and claims are documented. | Complete; the spec limits claims and states trust/provider/replay boundaries. |
| 2 | Runnable candidate passes selected known-answer, negative, and end-to-end behavior tests. | Complete; 26 local .NET 10 validation groups pass, including CS-11 to CS-14 handshakes, PSK binding, the exporter, records, replay, downgrade, key-substitution attempts, the ratchet boundary, three in-session key updates, and canonical context export/parse. |
| 3 | A versioned normative profile freezes algorithms, encoding, bounds, state transitions, and failure behavior for the scoped implementation. | Complete: [CS-11 v1.1](AQS-CS-11-Specification.md) and [CS-12 v1.0](AQS-CS-12-Specification.md), [CS-13 v1.0](AQS-CS-13-Specification.md), and [CS-14 v1.0](AQS-CS-14-Specification.md). Earlier this row claimed CS-11 v1.0, which omitted the record-key derivation, acceptance window, state machine, and usage limits, so that claim was premature. Exactness is now evidenced by vectors from a separate standard-library Python implementation written only from the specifications and RFC 8452. The .NET code reproduces them byte for byte, and real sessions open the reference frames. These are repository specifications, not RFCs or standards approvals. |
| 4 | Component standards/parameter rationale, provider result, and scoped resource evidence are recorded; constraints and downgrade policy are explicit. | Complete for the reference host: FIPS 203/204 and RFC 8452 component references, a parameter rationale tied to CIRG's highest-supportable-level recommendation and NIST IR 8547, strict per-profile selection, local .NET 10 provider execution, and median-of-rounds CS-11 to CS-14 handshake, record, and key-update measurements are recorded. Broader platform/provider qualification and application-specific sizing remain outside this component scope. |
| 5 | A complete component cryptographic inventory and consumer migration handoff identify assumptions, dependencies, legacy paths, operational boundaries, and adopter evidence needed. | Complete for the library scope, CS-11 to CS-14, in [AQS-Crypto-Inventory-and-Migration.md](AQS-Crypto-Inventory-and-Migration.md). It is not proof that an adopter has completed an enterprise inventory or migration. |
| 6 | Independent game-based analysis and concrete bounds cover primitive use, combiner, multi-user setting, and exact composition. | Open: no formal proof or concrete end-to-end bound. |
| 7 | Independent protocol analysis covers authentication, transcript/suite binding, downgrade, replay, key confirmation, epochs, failure, and recovery. | Open: tests exist, but there is no mechanized protocol proof or durable distributed replay-store evidence. |
| 8 | Binary correspondence, constant-time behavior, side channels, memory/fault handling, and supported provider/platform evidence are independently assessed. | Open: no binary-level or cross-platform independent evidence. |
| 9 | Independent cryptanalysis is reproducible and records target, parameters, tools/model versions, effort/resources, unsuccessful and successful results, and disclosure. | Open: no independent CS-11 to CS-14 cryptanalysis campaign or public effort ledger. |
| 10 | Sustained external scrutiny, interoperability, production operations, and applicable certification pass for a frozen release and declared deployment scope. | Long-term target; no FIPS, CNSA 2.0, PCI DSS, or broad production approval is claimed. |

**Current score: 5/10 AAMS for the scoped library component only (CS-11 to CS-14).** Repository artifacts and local reference-host runs support Levels 1–5. Level 6 needs an independent game-based analysis with concrete bounds, so repository work alone cannot raise the score further. Deployment readiness is **not scored**: adopters still need their own inventory, risk ranking, validated-product assessment, PKI/firmware migration, durable replay service, platform tests, and compliance evidence. Selecting ML-KEM-1024/ML-DSA-87 follows CIRG's recommendation to use the highest level an application can support, and NIST IR 8547 permits it; deployments confirm they can carry the sizes, and a lower choice needs a recorded constraint. Matching CNSA 2.0 algorithm names does not make AQS CNSA-compliant.
## 1. Record layer retained from AQS-CS-2

AQS-CS-2 is the foundational record-protection baseline in the AQS-256 research program; CS-11 is the current high-parameter session candidate. It binds a caller-provided shared secret, transcript hash, profile, key epoch, envelope header, and application associated data into a key schedule and authenticated record operation. It derives separate AEAD and commitment keys, then authenticates the nonce, context, and complete AEAD body with an additional 256-bit truncated HMAC-SHA-512 tag. This composition targets a key-and-context commitment property; the property remains unproved for this exact construction.

The protocol’s primitives have distinct roles:

| Primitive | Role in the candidate | Security basis and limit |
| --- | --- | --- |
| AES-256 | Block-cipher primitive inside AES-256-GCM-SIV | 256-bit key. This does not mean every property has 256-bit strength; the AEAD tag is 128 bits and the construction has usage bounds. |
| POLYVAL | Authentication/hash field operation used by AES-GCM-SIV | Its implementation in this project is custom code and needs vector, implementation, and side-channel review. It is not an additional independent security layer. |
| AES-256-GCM-SIV | Authenticated encryption with nonce-misuse resistance | Published construction in RFC 8452. Repeated nonces are intended to cause limited leakage, including equality leakage, rather than the catastrophic failures associated with ordinary GCM nonce reuse. It remains bounded. RFC 9771 distinguishes the base mode from fully committing variants; AQS adds a separate outer commitment layer that needs its own proof. |
| HKDF-SHA-512 | Derives separate 256-bit AEAD and commitment keys from supplied secret material | Standard extract-and-expand KDF pattern with distinct labels. It cannot create entropy or make a weak/shared input secret strong. |
| HMAC-SHA-512 envelope tag | Candidate key-and-context commitment layer | HKDF-separated key; 256-bit truncated tag covers a domain label, nonce, length-delimited AAD, and full AEAD body. Targets full commitment but CMT-4 remains unproved. |
| SHA-512 transcript hash | Input to key derivation and envelope binding | The caller must supply a correctly computed hash of a canonical, authenticated handshake transcript. A hash alone does not authenticate that transcript. |
| Random 96-bit nonce | Per-record nonce generated by `AqsCipher` | Randomness and per-key volume still need a deployment budget. GCM-SIV tolerates accidental reuse better than ordinary GCM; it does not make nonce management irrelevant. |

ML-KEM is **not** an encryption primitive or an AEAD. It is a key-encapsulation mechanism that establishes shared secret material. The AQS-CS-2 API accepts secret bytes from its caller and does not demonstrate a handshake. AQS-CS-3 adds a research handshake described below; it does not remove the requirements for authenticated identities, a reviewed combiner, and protocol proofs.

## 2. Protocol flow

```text
External authenticated handshake (not implemented here)
    -> caller supplies shared secret S and transcript hash TH
    -> HKDF-SHA-512 derives separate K_aead and K_commit keys by epoch
    -> AQS-Cipher creates header and random 96-bit nonce
    -> AES-256-GCM-SIV seals plaintext with header/context as AAD
    -> HMAC-SHA-512 commitment covers nonce, AAD, and the complete AEAD body
    -> envelope = header || ciphertext || 128-bit AEAD tag || 256-bit commitment tag
```

The key schedule uses HKDF-SHA-512 Extract, followed by independently labeled Expand calls:

```text
PRK = HMAC-SHA-512(key = TH, data = S)
K_aead = first_32_bytes(HMAC-SHA-512(PRK,
    "AQS-CS-2 record key AES-256-GCM-SIV" || uint64_be(epoch) || 0x01))
K_commit = first_32_bytes(HMAC-SHA-512(PRK,
    "AQS-CS-2 envelope commitment HMAC-SHA-512" || uint64_be(epoch) || 0x01))
```

This is HKDF-SHA-512 Extract followed by separate one-block Expand calls for two 32-byte keys. Distinct profile/purpose labels and epoch values separate the keys. The exact algorithm and byte encoding are versioned research details and must be frozen before interoperability claims.

For the record operation:

```text
record_context = header || uint64_be(application_aad_length) || application_aad
record_aad = "AQS-CS-2" || TH || uint64_be(epoch)
             || uint64_be(|record_context|) || record_context
K_aead = HKDF-Expand(PRK, "AQS-CS-2 record key AES-256-GCM-SIV" || uint64_be(epoch), 32)
K_commit = HKDF-Expand(PRK, "AQS-CS-2 envelope commitment HMAC-SHA-512" || uint64_be(epoch), 32)
body = AES-256-GCM-SIV.Encrypt(K_aead, nonce, plaintext, record_aad)
commit = Truncate_256(HMAC-SHA-512(K_commit, "AQS-CS-2 envelope commitment v1"
         || nonce || uint64_be(|record_aad|) || record_aad || uint64_be(|body|) || body))
envelope_body = body || commit
```

The public header is passed as associated data and is covered by the outer commitment through that AAD. Decryption verifies the commitment in constant time before calling AES-GCM-SIV; the AEAD tag is then verified before plaintext release. The expected key ID, key epoch, and transcript hash are supplied by the caller and checked before authenticated decryption. The key ID is a lookup hint, not secret key material and not authority to choose an arbitrary key. Trusted key-service policy must resolve it to the expected key and epoch.

## 3. Envelope format

The current envelope is a binary format, not a text encoding:

| Offset | Size | Field | Meaning |
| --- | ---: | --- | --- |
| 0 | 4 | Magic | ASCII `AQSC` |
| 4 | 1 | Version | `1` |
| 5 | 1 | Reserved | Currently emitted as `0`; receivers reject other values |
| 6 | 1 | Profile marker | Currently emitted as `2` for AQS-CS-2 |
| 7 | 8 | Key epoch | Unsigned big-endian epoch |
| 15 | 2 | Key ID byte length | Unsigned big-endian length, 1–128 |
| 17 | variable | Key ID | Strict UTF-8, 1–128 bytes |
| next | 12 | Nonce | Random 96-bit nonce |
| next | 64 | Transcript hash | SHA-512 digest bytes |
| next | variable | Ciphertext | Same length as plaintext |
| next | 16 | AEAD tag | AES-256-GCM-SIV authentication tag |
| final | 32 | Commitment tag | Truncated HMAC-SHA-512 over the nonce, length-delimited AAD, and ciphertext plus AEAD tag |

The fixed portion is 93 bytes plus the key ID. The minimum total envelope is therefore 141 bytes plus key ID length (93-byte fixed header, one or more key-ID bytes, and 48 bytes of tags). The header bytes, application AAD length, and application AAD are authenticated. Format parsing and key-selection failures return rejection before plaintext is released.

Example display shape (values abbreviated; this is not a test vector):

```text
AQSC | version/profile | epoch | key-id-length | key-id | nonce | transcript-hash
     | ciphertext ... | 16-byte AEAD tag | 32-byte commitment tag
```

Do not derive a key version from an untrusted envelope and accept it automatically. The caller should apply an allowlisted key-ID/epoch policy, retrieve the corresponding historical key material from trusted key custody, and pass the expected identity and epoch to the decryptor. Decrypt old records only while policy retains the required old key; rotation does not re-encrypt historical data by itself.

## 4. .NET implementation map

The implementation is currently divided across three physical source files in the `System.Aqs.Cipher` project:

| Source file | Namespace(s) | Responsibility |
| --- | --- | --- |
| `src/System.Aqs.Cipher/AqsKeyControl.cs` | `System.Aqs.Control` | Key records, lifecycle/policy abstractions, and repository/custody plumbing. It does not turn a software service into an HSM. |
| `src/System.Aqs.Cipher/AqsAlgorithms.cs` | `System.Aqs.Cipher.Algorithms` | AES-256-GCM-SIV implementation, Advanced Quantum-Safe Cryptography key schedule, envelope construction, and encryption entry point. |
| `src/System.Aqs.Cipher/AqsDecryption.cs` | `System.Aqs.Provider` | Authenticated record opening, envelope checks, and staged plaintext release. |

The project targets `net10.0` and uses the .NET shared framework cryptographic API for AES and HMAC. The GCM-SIV orchestration and POLYVAL code are in the project. “Self-contained” here means no third-party NuGet cryptography package; it does not mean independent of the .NET runtime, operating system, provider, hardware, or compiler.

Decryption buffers candidate plaintext internally, verifies the tag with a fixed-time comparison, and only copies plaintext to the destination after successful authentication. The caller remains responsible for protecting the destination after release. Authentication cannot protect plaintext on a compromised endpoint.

## 5. How to evaluate the security differentiator

The comparisons must be property-specific. AES-256-GCM and ChaCha20-Poly1305 are established AEAD constructions; ML-KEM is a KEM. They do different jobs and do not have one common “strength” score. RFC 9771 lists full-committing variants of GCM and GCM-SIV, so AQS must compare its outer-tag composition against those published alternatives before claiming an advantage.

| Comparison | AQS-CS-2 question | Demonstration required | What a positive result would mean |
| --- | --- | --- | --- |
| Versus AES-256-GCM | What happens when a nonce repeats under the same key? | Run a controlled, identical-key repeated-nonce campaign over repeated and distinct plaintext/AAD; verify confidentiality leakage is limited as specified for GCM-SIV and authentication continues to reject modifications. Check the RFC 8452 bound and supported usage limits. | Evidence of a narrower failure mode under nonce accidents. It does not show AES-256-GCM is broken or that GCM-SIV wins on every metric. |
| Versus ChaCha20-Poly1305 | What changes for nonce misuse, throughput, and platform behavior? | Use the same misuse tests and benchmark harness on the same runtime and hardware. Review the exact usage rules and construction claims for each algorithm. | A measured property/throughput trade-off for tested configurations, not a universal ranking. |
| Alongside ML-KEM | Does a PQ KEM secret safely feed the record-key schedule? | Integrate an approved ML-KEM parameter set in a specified, authenticated handshake; prove KEM/combiner/KDF composition and transcript binding; test fail-closed negotiation. | Evidence for post-quantum key establishment under stated assumptions. It does not make AES-GCM-SIV itself a PQ KEM. |
| Key commitment | Can one ciphertext be accepted under distinct keys? | Use an AEAD with an explicit key-commitment theorem or prove the selected construction’s commitment property in the required model; test multi-key attacks against the exact format. | A scoped commitment claim. AQS-CS-2 implements a candidate outer commitment tag; CMT-4 remains unproved. |
| Speed | Is AQS faster on target machines? | Benchmark .NET AES-GCM, ChaCha20-Poly1305, and AES-GCM-SIV with matched input sizes, AAD, key setup, concurrency, and CPU paths; report latency, throughput, allocations, and variance. | A result tied to measured hardware/runtime. No speed theorem exists. |

The candidate targets two scoped differentiators: **misuse resistance relative to ordinary GCM when nonce uniqueness fails** and **key-and-context commitment of the serialized envelope**. The latter is not established as CMT-4 until formally proved. A second potential system-level benefit is transcript, epoch, and context binding, but this is only meaningful after a complete authenticated protocol supplies trustworthy values. The candidate has no demonstrated advantage over ML-KEM: ML-KEM provides a different service.

### AQS Context-Key Envelope Commitment (AQS-CKEC)

AQS-CKEC is the profile-level name for the candidate property: an identical serialized envelope should not validate under two distinct tuples of shared secret, transcript, epoch, nonce, application AAD, and plaintext. The extra HMAC tag is keyed separately from AES-GCM-SIV and covers the nonce, length-delimited authenticated context, and complete AEAD body. The decryption path checks it before invoking AEAD decryption.

AQS-CKEC maps to the established full-commitment notion CMT-4 in [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771.html); it is not a new primitive or hardness assumption. It is only an implementation target until a proof covers the exact key derivation, encoding, HMAC PRF assumption, 256-bit tag truncation, chosen-key/adaptive access, and multi-user collision terms. A 256-bit tag does not imply 256-bit commitment security; generic collision terms may have a birthday ceiling near 128 bits. No CMT-4 claim is made today.

## 6. Composition proof target

The desired argument is a game-based composition proof for the exact record protocol and, later, its handshake. At a high level, an adversary’s advantage would be reduced to terms for the KEM, key derivation, AEAD, authentication/protocol, nonce/state handling, and modeling/implementation gap. This outline is not a bound until every game, query limit, loss factor, and term is formally specified.

The proof should establish, in order:

1. **KEM security:** Replace the real KEM shared secret using the security game for the chosen ML-KEM profile. This is currently an open obligation because ML-KEM is not integrated.
2. **KDF security:** Show HKDF-SHA-512 derives two pseudorandom, domain-separated 256-bit keys for the exact secret distribution, transcript salt, purpose labels, and epoch. The proof must not assume HKDF manufactures entropy.
3. **AEAD security:** Apply the published AES-256-GCM-SIV confidentiality/integrity and nonce-misuse results in the matching model and within their usage limits.
4. **Commitment security:** Prove AQS-CKEC in an explicit game and map it to CMT-1 or CMT-4. Account for KDF, truncation, adaptive-query, chosen-key, multi-user collision, and reduction-loss terms.
5. **Handshake/protocol security:** Prove authenticated transcript agreement, suite selection, key confirmation, replay behavior, downgrade rejection, and hybrid-required failure behavior. None are implemented by the record class alone.
6. **State and format security:** Prove trusted key-ID/epoch resolution, stale-epoch rejection, canonical parsing, and nonce/data budgets across concurrency, restart, restore, and multiple instances.
7. **Code correspondence:** Relate the mathematical model to the exact .NET source, compiled binary, runtime provider and supported machine paths. Unit tests are not this proof.

Information-theoretic perfect secrecy is not claimed. This design is computational cryptography. There is no theorem that makes it impossible for an arbitrary future attacker to break; security is conditional on assumptions, implementation, state, and operational boundaries.

### Two-pass growth review and selected opportunity

**Pass 1 — record layer.** AQS-CS-2 adds an outer HMAC commitment target, but that tag is a custom composition layer with a full extra pass over the record. RFC 9771 already identifies full-committing variants of GCM and GCM-SIV. Before expanding the custom construction, compare AQS-CKEC against those published variants and their exact CMT-4 models. Keep the HMAC layer only if its proof, interoperability, and benchmark results justify the additional format and implementation complexity.

**Pass 2 — key-establishment and protocol layer.** The current API accepts a shared secret from its caller; it does not execute ML-KEM, authenticate a peer, or confirm that both peers derived the same keys. This is the largest security gap in the whole profile. The strongest next profile target is an authenticated PQ/traditional hybrid key-establishment flow, using a reviewed combiner, transcript-bound independent keys, explicit bilateral key confirmation, and fail-closed negotiation. Such a profile could aim to retain session-key confidentiality if either the classical or PQ component remains secure, under the exact combiner proof. RFC 9954 and RFC 10024 specify TLS-specific hybrid mechanisms; their analysis does not automatically apply to a custom protocol. For a non-TLS protocol, use NIST SP 800-227 guidance and prove the exact construction. NIST recommends key confirmation as part of secure KEM use. [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)

CS-4 is the ordered record layer inherited by later profiles. Profile labels denote wire/profile versions, not strength scores. CS-3 establishes the research session; CS-4 adds ordered record framing as described below.

## AQS-CS-3 hybrid handshake implementation

The implementation uses the .NET 10 `MLKem768` provider API and ephemeral P-256 ECDH. The client imports the server's ML-KEM-768 and P-256 SubjectPublicKeyInfo values, creates an ephemeral P-256 key, encapsulates to the server ML-KEM key, and sends a canonical `AQH3` offer containing the suite identifier, ephemeral P-256 SPKI, and ML-KEM ciphertext. The server validates/decapsulates the offer, derives the ECDH secret, and both sides hash the domain-separated, length-prefixed offer, caller context, and server public-key encodings into a transcript hash.

The candidate combiner uses HKDF-SHA-512 with the transcript hash as salt and a domain-separated, length-prefixed concatenation of the ML-KEM and ECDH shared secrets as input key material. Separate labels and the epoch derive client-to-server and server-to-client record roots plus client and server confirmation keys. Client and server confirmation values are HMAC-SHA-512 tags truncated to 32 bytes over role-specific labels and the transcript hash. The session APIs select the matching directional root for sealing and opening and use profile marker 3 in the record envelope. CS-2 and CS-3 envelopes are distinct profiles and are not automatically interoperable.

**API flow:** client calls `AqsCs3ClientHandshake.Start(...)`, sends `Offer`, computes/sends `CreateClientConfirmation()`, verifies the server confirmation with `Complete(...)`, then uses the returned client session. Server calls `AqsCs3ServerHandshake.Accept(...)` with its private ML-KEM/P-256 keys and client confirmation; it returns the server confirmation and server session only after client confirmation succeeds. Dispose handshake/session objects promptly to clear owned secret buffers.

**Limits and security status:** `protocolContext` is caller supplied and is not authenticated by this library. Callers must bind trusted peer identities, roles, protocol/version and negotiation data, key identifiers, and a fresh one-use challenge into that context; validate the server public keys through an external trust mechanism; and enforce fail-closed negotiation and replay state. Key confirmation proves possession/agreement on the derived key, not the identity of the peer. The code does not provide certificates, signatures, downgrade policy, anti-replay storage, recovery, or cross-process state. The HKDF concatenation combiner is a research construction and has no proof here that either component alone suffices. .NET marks the ML-KEM SPKI import/export APIs used by this implementation as evaluation-purpose (`SYSLIB5006`); the local warning suppression does not change that status, and runtime/provider availability differs by platform. No claim of FIPS validation, NIST profile conformance, post-quantum security of the whole protocol, CMT-4 commitment, or superiority is made.

## AQS-CS-4 ordered record framing

Wrap each completed CS-3 directional session in `AqsCs4Session`. CS-4 emits `AQF4 || uint64_be(sequence) || CS3-envelope`. Each direction starts at sequence zero and accepts only its exact next sequence. The 12-byte frame header and a 32-bit length-prefixed application AAD are passed as the inner record's AAD, so changing the sequence/header invalidates authentication. Failed, duplicate, and out-of-order records do not advance receive state. Sequence numbers never wrap; after the maximum value, the session is exhausted and must be replaced.

The receive counter is in memory and scoped to one session object. Applications must establish a new authenticated session after process restart and must handle durable/global replay requirements above this library. CS-4 has no downgrade negotiation or persistent exactly-once delivery guarantee. The wrapper takes ownership of and disposes its underlying CS-3 session. It adds protocol-level replay/order protection; it does not change the AEAD or increase primitive security strength.

## AQS-CS-5 transcript authentication

The CS-5 client creates a CS-3 hybrid offer, then verifies an ML-DSA-65 signature made with the server authentication key over `"AQS-CS-5 server authentication ML-DSA-65 v1" || transcriptHash`. The transcript hash covers the CS-3 domain, length-prefixed caller context, server ML-KEM-768 and P-256 SPKIs, and the complete canonical offer. Only after signature verification does the client produce its CS-3 key confirmation. After the server validates that confirmation, both peers complete the usual server confirmation and obtain CS-4 ordered record sessions.

The client must fetch the ML-DSA-65 SPKI from a configured trust store, certificate-validation path, or securely pinned configuration. Supplying an attacker-controlled key defeats identity authentication. The context must bind the intended peer identity, roles, protocol/profile and policy, trusted key identifiers, and a fresh one-use challenge. CS-5 authenticates the server to the client; it does not authenticate the client to the server. No CS-5 negotiation or fallback logic exists: applications must select CS-5 explicitly and reject fallback when policy requires it. The signature authenticates transcript data under the supplied key; it does not prove that the custom hybrid combiner is secure.

The .NET 10 ML-DSA APIs used are marked evaluation-purpose (`SYSLIB5006`), as are the ML-KEM SPKI APIs in CS-3. Local warning suppressions do not make the APIs stable or validated. ML-DSA protects authentication under its standardized assumptions; it does not increase AES-256 key-search strength, make ML-KEM stronger, or establish a combined post-superintelligence security level.

## AQS-CS-6 mutual identity proof flow

CS-6 layers client ML-DSA-65 authentication on the CS-5/CS-4 flow. The client first verifies the server signature, then signs a client message containing a CS-6 role-specific domain label, SHA-512 digest of the client ML-DSA public-key SPKI, and the transcript hash. The server imports the client verification key from a caller-provided trust input, checks the algorithm is ML-DSA-65, verifies the signature, and only then validates the existing client key-confirmation tag. Both peers finish server key confirmation and obtain ordered CS-4 sessions. A tampered client signature is rejected before the server session is returned.

The server must authorize the exact trusted client SPKI for the requested identity/role; passing an attacker-controlled SPKI makes signature verification meaningless as identity authorization. CS-6 does not define certificate parsing, identity mapping, client key registration, revocation, key rotation, access-control policy, or durable replay/epoch state. Context must bind both identities, roles, exact profile/suite, policy, and fresh challenge, and the caller must enforce no downgrade. The implementation makes no new cipher primitive and no security claim beyond the selected ML-DSA and existing primitives under their assumptions.

## 7. Performance engineering

Security properties and speed are separate evaluation tracks. AES-GCM-SIV authenticates plaintext to form a synthetic IV before counter encryption, and the current POLYVAL implementation is bit-serial. It may be slower than hardware-accelerated AES-GCM or ChaCha20-Poly1305, especially for large messages. No performance claim should be made before measurement.

Benchmark at minimum:

- Small records (for example 64 B, 256 B, and 1 KiB) and large buffers (64 KiB and 1 MiB).
- Encryption and decryption separately, with and without key-schedule setup included.
- Empty, typical, and larger associated data.
- Single-thread latency percentiles and multi-thread throughput with fixed worker counts.
- Allocated bytes/op, CPU utilization, runtime and OS versions, and whether AES and carry-less-multiplication acceleration are available.
- Release builds on every supported target. Preserve raw results and source/binary hashes locally.

The current AES-CTR stage now builds up to 32 counter blocks in a bounded stack buffer and asks the .NET AES provider to encrypt the batch. This reduces per-block provider-call overhead for longer records while keeping the RFC 8452 counter values unchanged. A new boundary test covers partial blocks and lengths around the 32-block batch boundary. This is an implementation optimization, not a new security feature; it has not yet been benchmarked, so an actual throughput gain remains to be measured.

Further optimization work includes reducing per-record allocation and evaluating a verified carry-less-multiply implementation for POLYVAL where supported. Any optimized path must pass RFC vectors, differential tests against an independent implementation, malformed-input tests, and side-channel review. Preserve a portable path with the same semantics. Performance work cannot change the construction’s security claims.

## 8. Key lifecycle and application integration

The key ID and epoch in the envelope identify which key record the caller expects. They do not contain the key. A service should:

1. Generate or obtain KEM material through a specified, approved source and authenticated protocol.
2. Derive or unwrap key material according to the selected suite and keep it in the narrowest practical process boundary.
3. Assign a non-secret key ID and monotonic policy epoch; store metadata and wrapped key material through a key repository/KMS/HSM integration.
4. On decrypt, validate the format and policy, resolve only the expected historical version, and pass the expected key ID/epoch/transcript hash to `AqsEnvelopeDecryptor`.
5. Rotate the active key for new records; retain old key versions only as long as required for authorized reads or re-encrypt data under a migration process.
6. Reject unknown profile versions, unexpected epochs, malformed headers, failed tags, and unapproved classical-only fallback.

The envelope’s epoch comparison is not a global anti-rollback system: the caller-provided expected epoch must come from protected, current policy state. Database rollback detection needs a separately protected monotonic checkpoint or equivalent mechanism. Do not place raw keys in logs, key IDs, metrics, test fixtures, or exception messages.

## 9. Current evidence and gaps

Current code tests include AES-GCM-SIV known-answer behavior, round trips, tag/ciphertext tampering, output clearing, parameter rejection, candidate transcript/epoch/AAD binding, envelope key identity checks, stale-epoch rejection, commitment-tag mutation and wrong-secret rejection, and key-service fakes. These establish selected implementation behaviors only; they do not prove commitment security.

The following remain open before any production claim:

- Full suite specification and frozen interoperable vectors.
- Independent review and stable cross-platform support for the evaluation-purpose .NET ML-KEM/ML-DSA APIs; CS-6 has mutual signatures but no certificate/trust lifecycle or identity authorization policy.
- Formal or independently reviewed hybrid-combiner analysis, including the claimed “either component” security goal.
- Authenticated identity/key binding, downgrade policy, fresh challenge management, replay protection, and protocol state-machine proof for CS-3.
- Formal KEM/KDF/AEAD/protocol composition proof with concrete security bounds.
- Formal proof of the key-and-context envelope commitment target; CMT-4 remains unclaimed.
- Independent cryptographic and implementation review.
- Binary-level constant-time, memory, fault, concurrency, and cross-platform evidence.
- Nonce/data-limit policy, global epoch/rollback authority, and disaster recovery tests.
- CS-4 ordered framing is session-local: crash/restart requires a fresh authenticated session; there is no persisted replay ledger or distributed exactly-once guarantee.
- CS-5/CS-6 trust-store/key-pinning lifecycle, certificate/revocation rules, authentication-key rotation, and identity-to-key authorization need a separate reviewed policy.
- Matched performance benchmark and optimized-path validation.
- Applicable certification and compliance assessment. A document or API design alone does not establish PCI DSS, FIPS, or other compliance.

Until these gaps close, use AQS-CS-1 through AQS-CS-9 for local research and controlled test data only. For production, choose reviewed, supported standard suites and key-management services that meet the deployment’s requirements.

## 10. References

- [RFC 8452: AES-GCM-SIV](https://www.rfc-editor.org/rfc/rfc8452.html) — construction, limits, and nonce-misuse-resistant authenticated encryption.
- [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html) — HKDF definition; AQS uses its SHA-512 instantiation.
- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final) — ML-KEM role and standardized parameter sets.
- [RFC 9771: Properties of AEAD Algorithms](https://www.rfc-editor.org/rfc/rfc9771.html) — distinct AEAD security properties including misuse resistance, commitment, and release of unverified plaintext.
- [AQS security research and composition-proof target](AQS-Research-Plan.md) — full threat model, research status, proof outline, and adoption gates.

## 11. AQS-CS-7 identity-bound, fresh-challenge handshake

AQS-CS-7 wraps the existing CS-6 mutual-authenticated hybrid handshake. It does not alter AES-256-GCM-SIV, ML-KEM-768, P-256 ECDH, HKDF-SHA-512, or ML-DSA-65. Its intended benefit is protocol-level: both signatures and the existing key confirmation bind a single canonical context, and the server refuses to return an accepted session until the challenge has been atomically consumed.

The three selected opportunities are:

1. **Remove opaque-context ambiguity.** `AqsCs7HandshakeContext` canonically encodes the profile/version, fixed suite (`ML-KEM-768 + P-256 / HKDF-SHA-512 / ML-DSA-65 / AES-256-GCM-SIV`), client and server identities, nonzero epoch, issue and expiry times, and a 32-byte challenge. Identity strings must be UTF-8 in Unicode NFC form and at most 512 bytes each. The context lifetime is at most five minutes.
2. **Bind freshness to authentication.** The complete context is included in the CS-3 transcript, both CS-5/6 signatures, and derived key-confirmation and traffic-key schedule. Changing identity, epoch, time, challenge, profile, or suite changes the authenticated transcript.
3. **Require one-use server state.** The server challenge must first be recorded with `IAqsCs7ReplayStore.TryIssue`; acceptance requires `TryConsume`. The production store must verify exact issued context and atomically claim it across replicas with durable state. A process-local hash set or cache does not satisfy this contract.

Canonical context wire encoding is `AQS7 || version(1) || epoch(uint64_be) || issuedAtUnixSeconds(int64_be) || expiresAtUnixSeconds(int64_be) || challenge(32) || clientIdLength(uint16_be) || serverIdLength(uint16_be) || clientId(UTF-8 NFC) || serverId(UTF-8 NFC)`. The `AQS7` marker/version fixes the profile and suite; unknown versions, invalid lengths, invalid UTF-8, noncanonical identities, excess lifetime, and trailing bytes are rejected. `AqsCs7HandshakeContext.Parse` is the receiver-side decoder.

`AqsCs7ClientHandshake.Start` takes the typed context. The client proof carries the exact serialized context, client ML-DSA SPKI, signature, and CS-3 confirmation. `AqsCs7ServerHandshake.Accept` compares that context against the server-issued expected context, checks its time window, validates the CS-6 signatures and key confirmation, then calls the replay store. A failed claim disposes the candidate session and returns no session. Consuming after signature/key-confirmation verification avoids letting unauthenticated packets burn valid challenges, at the cost of doing cryptographic work for a replay.

The test suite covers canonical encoding/round-trip, unknown-version and expired-challenge rejection, identity-context mismatch without challenge consumption, successful session traffic, and duplicate challenge rejection. The test replay store is process-local and deliberately only demonstrates the interface behavior. No persistent SQL/KMS-backed replay-store implementation is included. The challenge issuer, trusted-key/identity authorization, clock authority, revocation, profile negotiation, and distributed crash/failover semantics remain deployment responsibilities and open review items. CS-7 is not a formal replay proof and has no production, FIPS, PCI, or NIST profile approval.

Three local CUDA model passes helped prioritize the protocol gaps. The Phi-4 ONNX run produced 465, 799, and 602 output tokens at approximately 66.1, 72.0, and 71.9 tokens/second. The model output was treated as brainstorming, not evidence; generic or technically unsuitable suggestions were discarded. The .NET validation executable passed 15 groups, including the new CS-7 group. This supports implementation behavior only. AAMS was 2/10 at the CS-7 checkpoint; the scoped component score is now 5/10 after CS-11 evidence artifacts were added. No claim is made that CS-7 is stronger than AES-256, ChaCha20-Poly1305, ML-KEM, or any prior AQS profile in primitive security bits.

## 12. AQS-CS-8 equivalent scalar GHASH/POLYVAL optimization

### Research result

The current AQS record path already uses AES-256-GCM-SIV (RFC 8452), so the highest-value symmetric-core change found was an implementation optimization of its POLYVAL/GHASH finite-field kernel, not a new cipher. The existing byte-oriented bit-serial multiplication performed 128 bit rounds with a 16-byte inner loop. CS-8 expresses the identical field recurrence with two 64-bit words and fixed 128 rounds. Each selected bit is still applied through an all-zero/all-one mask; there is no data-indexed lookup table and no secret-dependent loop bound. This is source-level reasoning only; binary-level constant-time evidence is still open.

The old byte-oriented routine remains as an internal reference for differential tests. The production POLYVAL path uses the scalar routine. The .NET AES provider still supplies AES block encryption, and the external record/tag format is unchanged. Therefore CS-8 is wire-compatible with CS-7 records; no `AQS8` wire marker or new algorithm identifier is emitted.

### Evidence

The validation executable checks 1,024 deterministic random state/key/block triples against the retained reference routine and runs the existing RFC 8452 AES-256-GCM-SIV known-answer vector. In one local .NET Release microbenchmark, 50,000 kernel block operations took 22.19 ms for the scalar routine and 62.92 ms for the reference routine (about 2.84× lower elapsed time for this kernel on this run). This is not a controlled benchmark, a full AEAD/handshake throughput figure, or a cross-platform performance promise. It does not demonstrate greater cryptographic strength.

### Why this is not new cipher math

A new round function, neural transform, extra permutation, or larger tag would add assumptions and implementation surface without a defensible strength theorem. NIST SP 800-232 now standardizes Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, and Ascon-CXOF128 for constrained-device use; that is a legitimate alternative primitive family to benchmark for a constrained target, not a demonstrated upgrade over AES-256-GCM-SIV or a reason to combine permutations. This desktop/server profile has no Ascon implementation or measured target need, so CS-8 keeps the existing reviewed construction and optimizes its equivalent kernel. [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final)

The AEAD properties are distinct: misuse resistance, key commitment, and full commitment each need a named security game and evidence. RFC 9771 gives the vocabulary; it does not prove the custom AQS outer commitment or the CS-7/CS-8 composition. [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771.html)

CS-8 still inherits every CS-7 limitation: the production implementation must provide durable atomic `TryIssue` and `TryConsume`, identity-to-key authorization, trusted challenge timing, profile policy, and distributed recovery. The optimized field kernel does not provide more than the underlying AES-256-GCM-SIV security, does not raise the 128-bit tag strength, and does not establish post-quantum or post-superintelligence immunity. Keep CS-8 research-only pending exact proofs, multi-platform differential vectors, independent side-channel/binary review, reproducible full-record benchmarks, and external cryptanalysis.

## 13. AQS-CS-9 CTR batching and replay clock ownership

CS-9 keeps the RFC 8452 counter block format and changes only the number of counter blocks passed to each AES ECB provider call. The batch size is now an internal tuning parameter from 1 to 256 blocks; the production default is 128. Stack buffers are sized to the smaller of the requested batch and remaining message blocks, so short records do not reserve the maximum stack space. Counter arithmetic remains the RFC-defined little-endian 32-bit increment; nonce bits and the high-bit mask are preserved. No new cipher math is introduced. The temporary AES key copy and CTR counter/keystream stack buffers are cleared in `finally` on success or exception.

For the local Release microbenchmark, 16 MiB of CTR work measured: batch 1, 352.82 ms; 8, 43.76 ms; 32, 17.64 ms; 64, 15.97 ms; 128, 12.43 ms; 256, 13.25 ms. These measurements include repeated key assignment, are from one machine/run, and cover the CTR kernel only. They support selecting 128 for this implementation target; they are not a performance guarantee for other machines or an end-to-end AEAD result.

The replay-store contract no longer accepts a caller-provided time value on `TryConsume`. The server performs an early local expiry check and the store receives only the exact expected context; a production store must use its own authoritative clock, confirm that the exact context was issued, and atomically consume the unique challenge. The local fake checks 64 concurrent claims and confirms exactly one wins. No durable distributed replay-store adapter is supplied, so production replay safety still depends on a correct external implementation.

The validation executable passes 17 groups. Full host metadata, commands, and both kernel benchmark tables are in [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md). CS-9 remains research-only: benchmark evidence is local and preliminary; binary-level side-channel analysis, cross-architecture tests, a durable distributed store, protocol proof, and independent cryptanalysis remain open. No claim is made that CS-9 increases AES-256, ML-KEM, or AEAD security strength.

## 14. 2026 mathematics review

Review dated 2026-12-23: the reported BSD rank result, ETH refutation, and theoretical module-lattice quantum algorithms do not justify changing the CS-9 cipher math. The lattice paper describes its algorithms as impractical for current ML-KEM parameter sets, and public NCSC/CSA assessments say the published work is not a practical threat to deployed ML-KEM/ML-DSA. The BSD rank statement does not solve finite-field ECDLP; ETH changes results that rely on ETH, not automatically cryptographic hardness; and the Alpöge-Claude RH/GRH announcement remains a claim under mathematical scrutiny, with no cryptographic consequence established. CS-10 is an assurance-hardened revision only; no novel-cipher or superiority claim is warranted. Keep the current construction research-only while tracking concrete attack costs and closing the proof, replay, interoperability, and binary-review gates. Full source assessment and references: [research plan, section 30](AQS-Research-Plan.md#30-review-of-2026-mathematical-claims-and-aqs-implications).


Implementation note: the AES wrapper now clears temporary managed key-assignment copies, and record-key derivation clears stack scratch in `finally` and clears partial outputs on exceptions. This is memory-exposure hardening only; it does not change CS-9 outputs, cryptographic assumptions, or security strength. Release build succeeded; the test suite still needs to be run for this change. Details are in [research plan, section 31](AQS-Research-Plan.md#31-implementation-refinement-after-the-2026-math-review).

## 15. AQS-CS-10 research revision

Two review passes mapped the 2026 AI-assisted HAWK and reduced-round AES findings to AQS's actual components, then checked whether the reported Möbius Bridge attack idea could transfer constructively. It did not yield a supported cipher-strengthening transform. CS-10 keeps the CS-9 cryptographic construction and adds exception-safe cleanup of AES/POLYVAL/decryption scratch plus provider disposal on setup failure. It is an assurance-hardening revision, not a new cipher and not a security-strength increase. At that CS-10 checkpoint the test suite had not yet run; the later CS-11 validation run now passes all 18 groups, including the CS-10 code paths. See [research plan, section 32](AQS-Research-Plan.md#32-two-pass-2026-cryptanalysis-review-and-cs-10-disposition).


## 16. CIRG lattice-assessment alignment

CIRG's November 30, 2026 assessment of Anthropic's lattice findings ([cirg.org/statements/1](https://cirg.org/statements/1/)) separates an asymptotic quantum algorithm for certain structured module lattices from a practical attack on ML-KEM/ML-DSA. Even 2^1000 quantum operations would be far below the attack's cost against the smallest parameter sets. CIRG reports no classical improvement against mainstream lattice systems and new theoretical support for unstructured lattices. AQS maps each recommendation to a concrete position:

| CIRG recommendation | AQS position | Status |
| --- | --- | --- |
| Continue the PQ transition | CS-17 is the default for new sessions, with ephemeral ML-KEM-1024 and HQC-256 and no downgrade; CS-11 to CS-15 are legacy for new sessions | Met (research scope) |
| Choose the highest security level each application can support | ML-KEM-1024 / ML-DSA-87 by default. The attack's speedup grows with ring degree *n*, while ML-KEM/ML-DSA scale rank *k* at *n* = 256. A lower set needs a recorded constraint. Costs are measured (about 5 ms handshake, 1,568-byte ciphertext, 4,627-byte signature) | Met |
| Hybrids across different mathematical foundations | **KEM:** CS-17 (default), CS-20 and CS-21 combine ML-KEM-1024 (module lattices) with HQC-256 (codes). **Authentication:** CS-20 and CS-21 add SLH-DSA (hash-based, FIPS 205) beside ML-DSA-87, at up to 50–55× CS-17's handshake time (Windows, no platform SLH-DSA backend) cost. CS-22 full mode adds static ML-KEM-1024 and HQC-256 (code-based) authentication keys beside ML-DSA-87, at about 1.6× (Section 35). CS-19's composite ECDSA half is classical only. HQC is pre-standard and supplied by BouncyCastle, not a validated module | **Met for KEMs by the default; met for authentication only in opt-in CS-20/CS-21 and CS-22 (full mode).** Re-assessed in Section 34 |
| Agile systems | Per-profile offer magic, suite and record markers; explicit entry points; versioned specs and vectors; migration map; monitoring triggers ([research plan, Section 33.5](AQS-Research-Plan.md#335-cryptanalysis-monitoring-triggers)) | Met (mechanism); replacement drill open |
| Standardize diverse public-key systems | Outside AQS control; AQS tracks HQC, FrodoKEM, and Classic McEliece status | Tracked |
| Share what was tried, what resisted, and the effort | Review passes, discarded suggestions, and benchmark hotspots are recorded ([research plan, Section 35.2](AQS-Research-Plan.md#352-two-pass-research)). An independent cryptanalysis ledger remains open (AAMS Level 9) | Partial |

NIST IR 8547 sets risk-based federal milestones. NSA's December 2026 advisory calls for crypto inventory, risk triage, firmware/root-of-trust planning, validated acquisition, and crypto-agility capacity. See [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), [NSA guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), and [research plan, Section 33](AQS-Research-Plan.md#33-alignment-with-cirgs-lattice-assessment-and-recommendations).


## 17. AQS-CS-11 high-parameter suite

CS-11 uses ML-KEM-1024, ML-DSA-87, P-256 ECDH, and the existing AES-256-GCM-SIV record layer. The four-argument `AqsSessionBootstrap.StartClient(...)` overload starts CS-11 explicitly; the default for new sessions is now CS-14 (Section 22). Neither entry point has a downgrade or fallback parameter. Its `AQH11` offer and profile marker are distinct; parsing accepts only the exact CS-11 suite, and the handshake rejects ML-KEM-768 or ML-DSA-65 rather than downgrading. It uses the CS-7 canonical identity/challenge codec and replay-store interface, while signing and deriving keys from a CS-11-specific transcript. This is a parameter/profile upgrade, not a new cipher or demonstrated increase in security over the standardized primitives. The combiner is HKDF-SHA-512-shaped and still needs independent review for exact NIST SP 800-227/SP 800-56C conformance. Local .NET 10 validation passes, including the independent reference vectors (CS-11 spec Section 9), CS-11 authenticated record round trip, and downgrade checks; cross-platform validation and robust multi-run performance characterization remain open; preliminary local measurements are recorded. Full specification and adoption gates: [research plan, section 34](AQS-Research-Plan.md#34-aqs-cs-11-high-parameter-suite-implementation).


## 18. Basic encryption and decryption usage (CS-17 default; CS-16, CS-15, CS-14, CS-13, CS-12 and CS-11 similar)

The program below is complete and runs as-is. It plays both peers in one process so that every value is defined, and each step notes which side runs it and what goes over the wire. In a real deployment the client and server run separately, and each step's output is sent over your transport. Keys come from your KMS/PKI instead of being generated per run.

Project file (references the library and acknowledges the .NET evaluation-purpose ML-KEM/ML-DSA APIs):

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <!-- .NET marks the ML-KEM/ML-DSA SPKI APIs as evaluation-purpose. -->
    <NoWarn>SYSLIB5006</NoWarn>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="path/to/aqs/src/System.Aqs.Cipher/System.Aqs.Cipher.csproj" />
  </ItemGroup>
</Project>
```

`Program.cs`:

```csharp
using System.Security.Cryptography;
using System.Text;
using System.Aqs.Cipher.Algorithms;

if (!MLKem.IsSupported || !MLDsa.IsSupported)
{
    Console.WriteLine("This platform has no ML-KEM/ML-DSA provider; AQS-CS-14 fails closed.");
    return;
}

// ---- One-time provisioning (normally done by your KMS/PKI, not per session) ----
// Each side has only an ML-DSA-87 identity key. Key agreement is ephemeral, so the server holds
// no long-term ML-KEM or ECDH key that could later expose recorded sessions.
using MLDsa serverIdentity = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
using MLDsa clientIdentity = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);

// Public keys each side must already trust (pinned, or validated through your PKI).
byte[] serverIdentitySpki = serverIdentity.ExportSubjectPublicKeyInfo();
byte[] clientIdentitySpki = clientIdentity.ExportSubjectPublicKeyInfo();

// Optional: a 256-bit pre-shared key provisioned to both sides out of band. Mixing it in means an attacker
// must break ML-KEM-1024 *and* steal this key. Omit it (pass null) if you cannot manage PSKs.
using var psk = new AqsCs17Psk("tenant-acme/psk-2026-12"u8, RandomNumberGenerator.GetBytes(32));

// Continuity chain: per-peer state that accumulates secrecy across handshakes (Section 23). Each side keeps
// its own. On first contact it holds nothing and the handshake equals CS-14; from the second handshake on,
// breaking it also requires reading this state out of the endpoint. Persist Export() encrypted at rest and
// reload it with Import(); a chain kept only in memory restarts from first contact on every process start.
using var clientChain = new AqsCs17ContinuityChain(serverIdentitySpki, clientIdentitySpki);
using var serverChain = new AqsCs17ContinuityChain(serverIdentitySpki, clientIdentitySpki);

// Demo-only replay store. Production needs a durable store shared by every server replica.
var replayStore = new DemoReplayStore();

// ---- Handshake. Each "send" below is one message over your transport. ----
// 1. Server issues a one-use challenge context, records it, and sends its bytes to the client.
AqsCs7HandshakeContext serverContext = AqsCs7HandshakeContext.Create("client.example", "server.example", epoch: 1);
if (!replayStore.TryIssue(serverContext)) throw new InvalidOperationException("Challenge issue failed.");
byte[] contextOnWire = serverContext.Export();

// 2. Client parses the context and sends its offer (ephemeral ML-KEM-1024 and P-256 public keys, PSK identity,
//    chain index and, once a chain exists, a binder proving the client holds its secret).
AqsCs7HandshakeContext clientContext = AqsCs7HandshakeContext.Parse(contextOnWire);
using AqsCs17ClientHandshake client = AqsSessionBootstrap.StartClient(
    serverIdentitySpki, clientIdentitySpki, clientContext, clientChain, psk);
byte[] offerOnWire = client.Offer;

// 3. Server looks up the PSK named in the offer, encapsulates, runs ECDH, signs, and sends its response.
byte[] pskIdentity = AqsCs17Offer.ReadPskIdentity(offerOnWire);   // use it to find the PSK in your key store
ulong chainIndex = AqsCs17Offer.ReadChainIndex(offerOnWire);     // use it to find this peer's chain state
using AqsCs17ServerHandshake server = AqsCs17ServerHandshake.Respond(
    serverIdentity, clientIdentitySpki, offerOnWire, serverContext, serverChain, psk);
byte[] responseOnWire = server.Response;

// 4. Client verifies the server and sends its proof (context, signature, key confirmation).
using AqsCs17ClientProof proof = client.VerifyServerAndCreateClientProof(responseOnWire, clientIdentity);

// 5. Server verifies the client, consumes the challenge, and sends its key confirmation.
using AqsCs17ServerAcceptance accepted = server.Accept(proof, replayStore);
AqsCs17Session serverSession = accepted.Session;   // owned by 'accepted'

// 6. Client verifies the server confirmation; both sides now hold matching sessions.
//    Accept (step 5) and Complete here are also where each side advances its continuity chain.
using AqsCs17Session clientSession = client.Complete(accepted.ServerConfirmation);
Console.WriteLine($"chain index now: client={clientChain.Index} server={serverChain.Index}");

// ---- Key agreement only: export a key for your own use (e.g. a storage or channel key). ----
byte[] clientKey = clientSession.ExportKeyingMaterial("storage-key", "orders-db/v1"u8, 32);
byte[] serverKey = serverSession.ExportKeyingMaterial("storage-key", "orders-db/v1"u8, 32);
Console.WriteLine($"exported keys match: {clientKey.AsSpan().SequenceEqual(serverKey)}");
CryptographicOperations.ZeroMemory(clientKey);
CryptographicOperations.ZeroMemory(serverKey);

// ---- Records ----
byte[] message = Encoding.UTF8.GetBytes("database=orders;mode=readonly");
byte[] aad = Encoding.UTF8.GetBytes("tenant=acme;setting=database-connection;schema=1");
// Names the key of this live channel, so both ends agree which session key a record belongs to.
// It is not a data-encryption key for stored data: these records die with the session (Section 24).
// CS-17 also caps how much may be sealed under one key phase; past the cap, run a key update (Section 25).
const string keyId = "channel-orders-v17";

// Client -> server.
byte[] envelope = clientSession.Encrypt(keyId, message, aad);
byte[] output = serverSession.Decrypt(keyId, envelope, aad); // authenticates first; throws on failure
Console.WriteLine($"server received: {Encoding.UTF8.GetString(output)}");

// Server -> client uses the other direction's keys and sequence.
byte[] reply = serverSession.Encrypt(keyId, "ack"u8, aad);
Console.WriteLine($"client received: {Encoding.UTF8.GetString(clientSession.Decrypt(keyId, reply, aad))}");

// A replayed record fails closed.
bool replayAccepted = serverSession.TryOpen(keyId, envelope, new byte[envelope.Length], out _, aad);
Console.WriteLine($"replay accepted: {replayAccepted}");

// ---- Healing key update (CS-14). Run it periodically, e.g. every N minutes or records. ----
// Client sends a request carrying a fresh ML-KEM-1024 encapsulation key.
byte[] updateRequest = clientSession.CreateKeyUpdateRequest();
// Server opens it with Open (not Decrypt) and must send the Reply frame next.
AqsCs17Inbound atServer = serverSession.Open(keyId, updateRequest);
// Client opens the response; both send directions are now in the new key phase.
AqsCs17Inbound atClient = clientSession.Open(keyId, atServer.Reply!);
Console.WriteLine($"key update: server saw {atServer.Kind}, client saw {atClient.Kind}");

// Records continue unchanged; each receiver switches phase on the first new-phase record.
byte[] healed = clientSession.Encrypt(keyId, "after update"u8, aad);
Console.WriteLine($"server received: {Encoding.UTF8.GetString(serverSession.Decrypt(keyId, healed, aad))}");
// A receive loop that may see control records uses Open and checks Kind.
AqsCs17Inbound next = clientSession.Open(keyId, serverSession.Encrypt(keyId, "ack 2"u8, aad), aad);
if (next.Kind == AqsCs17RecordKind.Application)
    Console.WriteLine($"client received: {Encoding.UTF8.GetString(next.Plaintext)}");

CryptographicOperations.ZeroMemory(output);
CryptographicOperations.ZeroMemory(message);
CryptographicOperations.ZeroMemory(envelope);

/// <summary>Process-local replay store for this example only; not restart- or replica-safe.</summary>
sealed class DemoReplayStore : IAqsCs7ReplayStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, byte[]> _issued = new(StringComparer.Ordinal);
    private readonly HashSet<string> _consumed = new(StringComparer.Ordinal);

    public bool TryIssue(AqsCs7HandshakeContext context)
    {
        if (context.ExpiresAtUtc <= DateTimeOffset.UtcNow) return false;
        lock (_sync) return _issued.TryAdd(Convert.ToHexString(context.Challenge), context.Export());
    }

    public bool TryConsume(AqsCs7HandshakeContext context)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now < context.IssuedAtUtc.AddSeconds(-30) || now >= context.ExpiresAtUtc) return false;
        string key = Convert.ToHexString(context.Challenge);
        byte[] presented = context.Export();
        lock (_sync)
        {
            bool issued = _issued.TryGetValue(key, out byte[]? stored) &&
                CryptographicOperations.FixedTimeEquals(presented, stored);
            return issued && _consumed.Add(key);
        }
    }
}
```

Expected output:

```text
exported keys match: True
server received: database=orders;mode=readonly
client received: ack
replay accepted: False
key update: server saw KeyUpdateRequest, client saw KeyUpdateResponse
server received: after update
client received: ack 2
```

This program was compiled with warnings treated as errors and run on .NET 10.0.16 (Windows x64) on 2026-12-24. On a platform without ML-KEM/ML-DSA providers it prints the fail-closed message and exits.

CS-16 is started through `AqsCs16ClientHandshake.Start` with the same arguments and is the profile to use when the BouncyCastle dependency is unwanted (Section 27.3); it uses only the .NET base class library. CS-15 is started through `AqsCs15ClientHandshake.Start`; its wire format and behavior are unchanged, and only the key schedule, the stated commitment property and the usage caps differ (Section 25). CS-13 and CS-12 use the earlier handshake, in which the server also holds long-term ML-KEM-1024 and P-256 keys. Start with `AqsCs13ClientHandshake.Start(serverIdentitySpki, clientIdentitySpki, serverKemSpki, serverP256Spki, clientContext)`, then call `AqsCs13ServerHandshake.CreateServerSignature(serverIdentity, clientIdentitySpki, serverKemSpki, serverP256Spki, offer, serverContext)` and `AqsCs13ServerHandshake.Accept(serverKem, serverP256, serverIdentitySpki, serverKemSpki, serverP256Spki, offer, serverContext, clientIdentitySpki, proof, replayStore)`. CS-12 uses the same calls with `AqsCs12` types, and its sessions have no key update or exporter. Neither profile has handshake forward secrecy. For CS-11, use the four-argument `AqsSessionBootstrap.StartClient(serverIdentitySpki, serverKemSpki, serverP256Spki, clientContext)`, then `AqsCs11ServerHandshake.CreateServerSignature(serverIdentity, serverKemSpki, serverP256Spki, offer, serverContext)` and `AqsCs11ServerHandshake.Accept(serverKem, serverP256, serverKemSpki, serverP256Spki, offer, serverContext, clientIdentitySpki, proof, replayStore)`. CS-11 sessions are `AqsCs4Session` and use the same `Encrypt`/`Decrypt`/`TryOpen` calls.

PSK: omit the `psk` argument on both sides to run without one. The server must pass a PSK exactly when the offer names one. Read the identity with `AqsCs17Offer.ReadPskIdentity`, look up the matching key, and pass it to `Respond`. A missing, extra, or wrong PSK fails the handshake. A wrong key fails at key confirmation, leaving the challenge unconsumed. Use 32 random bytes, never a password.

Key agreement only: after the handshake, `ExportKeyingMaterial(label, context, length)` gives both sides the same key. Different labels or contexts give independent keys. Erase exported keys when you no longer need them.

Key updates: only the client calls `CreateKeyUpdateRequest`, and only one may be outstanding. A receiver that can get control records must call `Open` for every inbound frame. When `Kind` is `KeyUpdateRequest`, it must send `Reply` before any other record. `Decrypt` and `TryOpen` refuse control records without consuming them. An update that authenticates but cannot be processed closes the session. Update often enough to bound the window after a state compromise; an update costs about 0.2 ms and 3.5 KB on the reference host.

`Encrypt` returns the framed, authenticated envelope. `Decrypt` checks framing, sequence, key ID, epoch, transcript binding, AAD, and authentication before returning plaintext; it throws `CryptographicException` if verification fails. The receiver must use the matching session, key ID, and byte-for-byte identical AAD. For callers that prefer an output buffer and explicit failure result, `TryOpen` remains available.

AAD is visible and must not contain secrets. Encode structured metadata canonically (for example, fixed field order and explicit lengths) so both sides produce identical bytes. Do not reuse a session for another handshake or reset its sequence state. Dispose sessions when finished.

**Session records are not storage.** A record returned by `Encrypt` can only be opened by the peer session that is live at the time, in order. Session keys exist in memory alone, `Dispose` erases them, the ratchet and key updates retire keys one way, and a new handshake derives entirely different keys. Persisting these envelopes and expecting to read them later does not work. Section 24 shows what to do instead.

If your application does persist a record for a short-lived, in-session reason, keep the envelope unchanged: it is self-describing apart from the key. The key ID in it is a lookup identifier, not the key itself; key resolution and authorization belong to the application's key service. Historical records must be opened with their original profile/key/session context before re-encrypting them in the current profile. The bootstrap does not automatically convert old ciphertext.

## 19. AQS-CS-12 protocol-assurance profile

Specification: [AQS-CS-12-Specification.md](AQS-CS-12-Specification.md). Design record: [research plan, Section 35](AQS-Research-Plan.md#35-aqs-cs-12-authentication-key-binding-sequence-scheduled-ratchet-and-optimization-round-12).

- **Authentication-key binding.** The transcript is `SHA-512(DOMAIN12 ‖ L‖context ‖ L‖serverMldsa87Spki ‖ L‖clientMldsa87Spki ‖ L‖serverKemSpki ‖ L‖serverP256Spki ‖ L‖offer)`. A server signature made for one client key does not verify for a client that bound another, and a client cannot sign with a key other than the one it bound. Both cases are tested.
- **Freshness at commit.** The server rechecks the challenge window immediately before atomic consumption.
- **Traffic ratchet.** Generation `g = seq / 2^16`. `TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-12 traffic ratchet" ‖ epoch ‖ g+1))`, and `TK_g` is erased. This bounds each AEAD key to 2^16 records (random-nonce collision about 2^-65 per key) and gives forward secrecy for earlier generations within a session. No wire field is added.
- **Performance.** Record keys are derived once per generation. With PCLMULQDQ POLYVAL, the reference host measured, as medians of 5 rounds × 200: 128-byte round trips about 0.012–0.013 ms (CS-11: 0.017–0.021 ms), and 64 KiB about 0.39–0.40 ms for both profiles. Handshake medians were 5.25 ms (CS-12) and 5.19 ms (CS-11). See [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md).
- **Not changed.** Primitives, commitment construction, context codec, frame layout, and limits. CS-12 makes no primitive-strength claim.

## 20. AQS-CS-13 post-compromise healing profile

Specification: [AQS-CS-13-Specification.md](AQS-CS-13-Specification.md). Design record: [research plan, Section 36](AQS-Research-Plan.md#36-aqs-cs-13-post-compromise-healing-key-update-and-optimization-round-13).

- **Root key and key update.** The handshake also outputs `RK_0` (64 bytes). The client sends a fresh ML-KEM-1024 encapsulation key in a type-1 record, and the server answers with the ciphertext in a type-2 record. Both sides derive `UT_p = SHA-512("AQS-CS-13 key update v1" ‖ TH ‖ p ‖ ek ‖ ct)`, `RK_p = HMAC-SHA-512(UT_p, RK_{p-1} ‖ ss)`, and new directional traffic keys. Each side switches its send direction right after the response and its receive direction on the first authenticated record of the new phase. Old roots, keys, the decapsulation key, and `ss` are erased.
- **What it buys.** A passive attacker who copies the session state loses access after the next update. CS-12's ratchet cannot do this, because its next key is computable from the current one. It does **not** defend against an active attacker holding the stolen state during the update (spec Section 2).
- **Frame.** `AQF5 ‖ seq ‖ phase ‖ type` (17 bytes), all in the record AAD. The ratchet restarts at each phase.
- **Optimization round 13.** The commitment tag is the full HMAC-SHA-256 output instead of truncated HMAC-SHA-512, the same 32 bytes over the same input. The CTR keystream XOR is vectorized for all profiles. Measured CS-13 vs CS-12 record round-trip medians: 128 B about 22% faster, 4 KiB 28–33%, 64 KiB 42–45%. See [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md).
- **Not changed.** Primitives, handshake messages, context codec, AEAD, and limits. CS-13 makes no primitive-strength claim.

## 21. How the AQS-CS-13 primitives are composed and used

> **CS-14 note.** CS-14 (Section 22) keeps everything in this section except the handshake. Its ML-KEM-1024 and P-256 keys are ephemeral, the server has no long-term KEM or ECDH key, and the combiner input is `ss_kem ‖ ss_ecdh ‖ psk` with no domain or length framing. Sections 21.2 steps 3–4, 21.3, and 21.5 apply to CS-14 unchanged, with `AQS-CS-14` labels.

CS-13 introduces no new primitive. Each standard algorithm has one job, and HMAC-SHA-512 joins their outputs in four stages: handshake, key derivation, records, and key update. Exact byte formats are in [AQS-CS-13-Specification.md](AQS-CS-13-Specification.md), Sections 3–6. The independent reference [tools/aqs_cs11_reference.py](../tools/aqs_cs11_reference.py) `--cs13` reproduces every value.

### 21.1 What each primitive does

| Primitive | Standard | Job in CS-13 |
| --- | --- | --- |
| ML-KEM-1024 | FIPS 203 | Post-quantum shared secret `ss_kem` in the handshake. A fresh ML-KEM-1024 key pair also supplies the secret `ss` in every in-session key update. |
| P-256 ECDH | SP 800-56A | Classical shared secret `ss_ecdh`. It is a hedge: an attacker needs both P-256 and ML-KEM broken to recover the keys. It is not a second post-quantum foundation. |
| ML-DSA-87 | FIPS 204 | Each side signs the handshake transcript to authenticate itself. Both public keys are inside the transcript. |
| SHA-512 | FIPS 180-4 | Transcript hash `TH`, which binds identities, challenge, epoch, both ML-DSA keys, the KEM and P-256 keys, and the offer. It also produces the update transcript `UT_p`. |
| HMAC-SHA-512 | FIPS 198-1 | The key schedule (extract/expand), key confirmations, the traffic ratchet, and the root-key update. |
| AES-256-GCM-SIV | RFC 8452 | Record encryption and authentication with a random 96-bit nonce. A repeated nonce reveals only whether two plaintexts were equal. |
| HMAC-SHA-256 | FIPS 198-1 | 32-byte commitment tag over the whole record. It ties a ciphertext to one key and context. |

### 21.2 Composition, stage by stage

```text
1. Handshake
   client: (ct, ss_kem) = ML-KEM-1024.Encaps(server KEM key)
           ss_ecdh      = ECDH(client ephemeral P-256 key, server P-256 key)
   TH  = SHA-512(DOMAIN13 ‖ ctx ‖ server ML-DSA SPKI ‖ client ML-DSA SPKI ‖ KEM SPKI ‖ P-256 SPKI ‖ offer)
         (every field length-prefixed)
   sig = ML-DSA-87.Sign("AQS-CS-13 <server|client> authentication ML-DSA-87 v1" ‖ TH), one per side

2. Extract  = HKDF-SHA-512-Extract(salt = TH, IKM)
   PRK = HMAC-SHA-512(key = TH, DOMAIN13 ‖ L(ss_kem) ‖ ss_kem ‖ L(ss_ecdh) ‖ ss_ecdh)

   Expand   = HKDF-SHA-512-Expand(PRK, info = "AQS-CS-13 <label>" ‖ uint64 epoch)
   TK_c2s, TK_s2c, client/server confirm keys : 32 bytes each
   RK_0 (label "root")                        : 64 bytes

3. Each record (per direction)
   PRK_rec    = HMAC-SHA-512(key = TH, TK)
   AEAD_KEY   = expand(PRK_rec, "AQS-CS-13 record key AES-256-GCM-SIV")
   COMMIT_KEY = expand(PRK_rec, "AQS-CS-13 envelope commitment HMAC-SHA-256")
   AAD    = "AQS-CS-13" ‖ TH ‖ epoch ‖ envelope header ‖ seq ‖ phase ‖ type ‖ user AAD
   body   = AES-256-GCM-SIV(AEAD_KEY, random nonce, plaintext, AAD)
   commit = HMAC-SHA-256(COMMIT_KEY, domain ‖ nonce ‖ AAD ‖ body)
   frame  = "AQF5" ‖ seq ‖ phase ‖ type ‖ envelope header ‖ body ‖ commit

   Ratchet every 2^16 records (the old key is erased):
   TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-13 traffic ratchet" ‖ epoch ‖ phase ‖ g+1))

4. Key update p (the client starts it, inside the encrypted session)
   client → server : type-1 record carrying a fresh ML-KEM-1024 encapsulation key ek
   server → client : type-2 record carrying ct; both sides now hold ss
   UT_p = SHA-512("AQS-CS-13 key update v1" ‖ TH ‖ p ‖ L(ek) ‖ ek ‖ L(ct) ‖ ct)
   RK_p = HMAC-SHA-512(key = UT_p, RK_{p-1} ‖ ss)
   TK^(p) per direction = HKDF-SHA-512-Expand(RK_p, "AQS-CS-13 <direction> phase" ‖ epoch ‖ p)
   The old root, old keys, the ML-KEM decapsulation key, and ss are erased.
```

The handshake keys, `RK_0`, and the phase keys are byte-identical to the output of .NET's `HKDF.DeriveKey` and `HKDF.Expand` with SHA-512 on the CS-13 vectors (checked 2026-12-24). An implementer can therefore use any RFC 5869 HKDF library for these steps. Exact conformance to SP 800-56C and SP 800-227 for the hybrid combiner still needs independent review. The ratchet step and `RK_p` are plain HMAC calls, not HKDF.

### 21.3 Why it is built this way

- **Two-secret combiner.** Both shared secrets enter one extract, keyed by the transcript hash. An attacker must break both ML-KEM-1024 and P-256 to learn the keys. Changing any transcript input, such as an identity, key, challenge, or offer byte, changes every derived key, so one party's key cannot be substituted for another's.
- **Label separation.** Every derived key carries its own label, the epoch, the profile name, and where relevant the phase and generation. A key for one role, direction, epoch, phase, or profile can never serve as another.
- **Encrypt, then commit over everything.** GCM-SIV provides confidentiality and integrity. The HMAC-SHA-256 commitment covers the full AAD and ciphertext body, not just the GCM-SIV tag. That matters because POLYVAL is linear, so tags alone are easy to collide.
- **Two ways to protect keys over time.**
  - The ratchet protects the *past*: earlier keys cannot be computed from current ones.
  - The ML-KEM update protects the *future*: after a passive state compromise, keys are secure again from the next update on.
- **Root-key update.** `RK_p` is intended to stay secret if either the new ML-KEM secret or the previous root is secret. This property is targeted, not proven ([research plan, Section 36.5](AQS-Research-Plan.md#365-remaining-gates-for-cs-13)).

### 21.4 How to use it

The complete runnable program in [Section 18](#18-basic-encryption-and-decryption-usage-cs-17-default-cs-16-cs-15-cs-14-cs-13-cs-12-and-cs-11-similar) uses CS-14. The CS-13 calls, in outline:

```csharp
// Handshake: context → offer → server signature → client proof → server confirmation
var client = AqsCs13ClientHandshake.Start(serverIdSpki, clientIdSpki, serverKemSpki, serverP256Spki, ctx);
byte[] sig = AqsCs13ServerHandshake.CreateServerSignature(serverId, clientIdSpki, serverKemSpki, serverP256Spki, client.Offer, ctx);
var proof = client.VerifyServerAndCreateClientProof(sig, clientId);
var accepted = AqsCs13ServerHandshake.Accept(serverKem, serverP256, serverIdSpki, serverKemSpki, serverP256Spki,
                                             client.Offer, ctx, clientIdSpki, proof, replayStore);
var clientSession = client.Complete(accepted.ServerConfirmation);
var serverSession = accepted.Session;

// Records
byte[] frame = clientSession.Encrypt("dek-1", plaintext, aad);
byte[] data  = serverSession.Decrypt("dek-1", frame, aad);   // throws on any tampering

// Healing key update, run on a schedule
byte[] request = clientSession.CreateKeyUpdateRequest();
AqsCs13Inbound atServer = serverSession.Open("dek-1", request);   // send atServer.Reply next
clientSession.Open("dek-1", atServer.Reply!);                     // both sides are now in the new phase
```

Caller rules:

1. Pin or validate both ML-DSA-87 public keys before the handshake.
2. Use a durable replay store shared by every server replica. The demo store is process-local.
3. If control records can arrive, pass every inbound frame to `Open` and branch on `Kind`.
4. Choose a key-update interval, by time or record count. An update costs about 0.2 ms and 3.5 KB on the reference host.
5. Never reuse a session for another handshake, and dispose sessions when finished.

### 21.5 Limits

- An **active** attacker who holds stolen state during an update can replace `ek` or `ct` and defeat that update. A signed update is a candidate for CS-14.
- Only module lattices provide post-quantum foundations here. SLH-DSA, HQC, and FrodoKEM wait on validated providers (Section 16).
- This is a research profile with AAMS 5/10. It has no formal proof and no certification, and it makes no claim of being stronger than AES-256, ChaCha20-Poly1305, or ML-KEM.

## 22. AQS-CS-14: key-agreement parity with ML-KEM-1024

Specification: [AQS-CS-14-Specification.md](AQS-CS-14-Specification.md). Design record: [research plan, Section 37](AQS-Research-Plan.md#37-aqs-cs-14-key-agreement-parity-with-ml-kem-1024).

### 22.1 The question

If an application needs only key agreement, is AQS at least as good as using ML-KEM-1024 directly? In CS-11 to CS-13 it was not:

- **No handshake forward secrecy.** The client encapsulated to the server's long-term ML-KEM key and ran ECDH against its long-term P-256 key. Recorded handshakes could be decrypted if those keys were stolen later. Ephemeral ML-KEM, the standard way to use it for key exchange, does not have this weakness.
- **Non-standard combiner framing.** The combiner was HKDF-shaped, with a domain string and lengths inside the key input, rather than the plain concatenation that SP 800-56C Rev. 2 and SP 800-227 describe.

### 22.2 What CS-14 changes

| Change | Before (CS-11 to CS-13) | CS-14 |
| --- | --- | --- |
| ML-KEM-1024 use | Client encapsulates to the server's long-term key | Client sends an ephemeral `ek`; the server encapsulates and returns `ct` |
| P-256 ECDH | Client ephemeral × server long-term | Ephemeral × ephemeral |
| Server long-term keys | ML-KEM-1024, P-256, ML-DSA-87 | ML-DSA-87 only (authentication) |
| Combiner | `HMAC-SHA-512(TH, domain ‖ L ‖ ss_kem ‖ L ‖ ss_ecdh)` | `HKDF-SHA-512-Extract(salt = TH, ss_kem ‖ ss_ecdh ‖ psk)`, then HKDF-Expand |
| Second post-quantum input | none | Optional 256-bit PSK (symmetric, so neither lattice- nor ECC-based) |
| Key-agreement API | none | `ExportKeyingMaterial(label, context, length)` |
| Transcript | Server's long-term public keys and the offer | Both identities, both ephemeral keys, `ct`, and the PSK identity |

### 22.3 How it now compares with ML-KEM-1024 alone

| Attacker | ML-KEM-1024 alone (ephemeral) | CS-14, no PSK | CS-14 + PSK |
| --- | --- | --- | --- |
| Quantum; ML-KEM-1024 holds | secure | secure (**parity**) | secure |
| Classical; ML-KEM-1024 broken (math or bug) | broken | secure while P-256 holds | secure |
| Quantum; ML-KEM-1024 broken | broken | broken | secure while the PSK is secret (**stronger**) |
| Long-term key stolen later | n/a | secure (forward secrecy) | secure unless ML-KEM is broken *and* the PSK is stolen |

ML-KEM-1024 on its own also provides no authentication, record protection, replay protection, or key updates. CS-14 adds all of these.

**What is and is not claimed.** The parity and "stronger" rows follow from the standard argument for concatenation combiners: the HKDF output stays pseudorandom while any one input secret is unknown. That argument is published for such combiners, and SP 800-227 reflects it. CS-14 binds `ek` and `ct` into the transcript, as robust combiners do. It is not yet a reviewed proof of this composition. CS-14 therefore has **construction-level parity**, not ML-KEM-1024's years of public analysis. Only independent review, AAMS level 6 and above, can close that difference.

### 22.4 Cost

- **Handshake.** The median is 5.66–5.77 ms against CS-13's 5.59–5.61 ms, about 1–3% slower. The server response grows from 4,627 to 6,297 bytes, and the offer from 1,670 to 1,676 bytes plus the PSK identity.
- **Records and key updates.** These cost the same as in CS-13.
- **Server operations.** The server no longer stores or rotates long-term KEM or ECDH keys.

### 22.5 When to use which

- **Key agreement only:** use CS-14 and `ExportKeyingMaterial`. Add a PSK where you can provision and rotate one, since that is the only configuration stronger than ML-KEM-1024 alone against a quantum attacker.
- **Encrypted sessions:** use CS-14 sessions directly, with periodic key updates.
- **Where certification is required:** use a FIPS 140-3 validated ML-KEM-1024 module and a standard protocol (for example TLS 1.3 with hybrid ML-KEM). AQS is a research profile.

## 23. AQS-CS-15: the continuity chain, and the one thing ML-KEM cannot do

### 23.1 The gap this exploits

Section 22 ended honestly: CS-14 matched ML-KEM-1024 in construction, but beat it only where an operator could provision an external PSK. The question for this round was whether there is a property of ML-KEM that a protocol can exploit without inventing new mathematics.

There is, and it is structural rather than a flaw in the design: **ML-KEM is stateless.** A KEM is a memoryless, one-shot object. Each encapsulation stands entirely on Module-LWE at that moment, and no parameter set changes this, because a KEM has nowhere to keep anything between calls. Candidates that were considered and rejected for this round:

- **Decapsulation failures** (δ ≈ 2⁻¹⁷⁴). Too small to build on.
- **Misbinding.** ML-KEM with the expanded private-key format is neither MAL-BIND-K-CT nor MAL-BIND-K-PK (Schmieg, ePrint 2024/523), and FIPS 203 dropped the round-3 Kyber hash of the ciphertext into the shared secret. AQS already binds the whole transcript, including both ephemeral public keys and the ciphertext, so this is a property AQS already has rather than a new gain.
- **Assumption diversity.** NIST selected HQC in 2025 as a code-based backup precisely because ML-KEM rests on one structured-lattice family. Adding a second KEM would be the textbook answer, but no validated HQC or Classic McEliece implementation is available here, and writing one would be new primitive math, which this program does not do.

Statelessness is the exploitable one, and it delivers most of what the HQC answer would: a second secret whose security rests on an assumption unrelated to lattices and curves.

### 23.2 What CS-15 adds

Each side keeps 32 bytes per peer, the **continuity chain**, and the combiner takes it as a fourth input:

```
PRK = HMAC-SHA-512(salt = TH, IKM = ss_kem ‖ ss_ecdh ‖ psk ‖ chain)
chain_next = HKDF-Expand(PRK, "AQS-CS-15 continuity" ‖ epoch, 32)
```

Four properties follow from where `chain_next` comes from:

1. **It accumulates.** Handshake n depends on n-1, which depends on n-2, back to first contact. An attacker must defeat every link.
2. **It is forward secure.** Each side erases the value it advances past, so reading today's chain says nothing about closed sessions.
3. **It self-heals.** `chain_next` is derived from the PRK, which depends on that handshake's ephemeral ML-KEM and ECDH secrets. An attacker who reads the chain but misses one later handshake loses it permanently. **A stolen static PSK never recovers; a chain does.**
4. **It needs no provisioning.** The chain bootstraps itself from `0³²` on first contact, where the handshake is exactly CS-14.

Two rules keep it honest. Continuity is **fail-closed**: a peer holding a chain rejects an offer that carries none, so an attacker cannot strip it back to CS-14. And an offer naming a chain carries an HMAC-SHA-512 **binder** over the chain secret, the chain index and that offer's ephemeral keys, so a captured binder is useless anywhere else.

### 23.3 How it compares with ML-KEM-1024 alone

| Attacker | ML-KEM-1024 alone | CS-14 | CS-15, chain established |
| --- | --- | --- | --- |
| Quantum, ML-KEM unbroken | secure | secure | secure |
| Classical, ML-KEM broken | broken | secure (P-256) | secure |
| Quantum, ML-KEM broken, no endpoint access | broken | broken without a PSK | **secure** |
| Quantum, ML-KEM broken, chain read from an endpoint | broken | broken | broken while held; recovers at the first unobserved handshake |
| Long-term keys stolen later | n/a | secure | secure |

The third row is the point: against an attacker who records traffic now and breaks lattices later but never touches the endpoints, CS-15 holds where ML-KEM-1024 alone does not, and unlike CS-14's PSK it needs nothing provisioned.

**What is not claimed.** That row rests on the standard argument that a concatenation combiner survives as long as one input does, instantiated with HMAC-SHA-512 as a PRF. It is not proved or independently reviewed for this construction, which is why the score stays at **AAMS 5/10**. ML-KEM-1024's public analysis, standard status and validated implementations are still unmatched.

### 23.4 Cost

Measured on the reference host (`DOTNET_TieredCompilation=0`, n = 40): handshake medians were 5.932 ms for CS-14, 5.605 ms for chainless CS-15 and 5.940 ms with a chain, a spread smaller than run-to-run noise, because ML-KEM, ECDH and ML-DSA dominate. The chain adds one HMAC-SHA-512 and one 32-byte expand. The offer grows from 1671 to 1712 bytes; the server message is unchanged at 6297 bytes. Stored state is 98 bytes per peer. Records and key updates are untouched.

### 23.5 What it costs you operationally

This is the first AQS profile that requires durable state, and that is a real obligation:

- Store the chain **encrypted at rest** and treat it as key material: it is the input that survives a break of ML-KEM and P-256.
- Back it up **in step with the peer**. Restoring a stale chain is a desynchronization, not a silent downgrade.
- A pair can recover from the server being **one** handshake ahead, which is the only gap the protocol can reach. Anything larger fails closed and needs re-enrollment.
- Replicas sharing one client identity must share the chain store, or hold distinct identities.
- Stateless clients gain nothing. For them, CS-15 behaves as CS-14 on every connection, and a PSK remains the only way to beat ML-KEM-1024 alone.
- Compromise is outgrown, not detected: neither side learns that the chain was read.

### 23.6 When to use which

- **Long-lived pairs that reconnect** (service to service, device to fleet): CS-15 with a persisted chain. This is where the advantage lives.
- **Key agreement only:** CS-15 with `ExportKeyingMaterial` and a chain; add a PSK too where you can provision one, which also covers the first contact.
- **Stateless or one-shot clients:** CS-14, or CS-15 with a null chain, which is the same thing.
- **Where certification is required:** a FIPS 140-3 validated ML-KEM-1024 module and a standard protocol, for example TLS 1.3 with hybrid ML-KEM. AQS remains a research profile.

## 24. Data at rest: what a session cannot do for you

### 24.1 The rule

**An AQS session protects a live channel. It is not a storage format.** Encrypt something with `session.Encrypt` today, come back in thirty days, and it will not open. This is by design, not a defect, and four separate mechanisms enforce it:

- **Session keys live in memory only.** There is no save, serialize or resume on a session. `Dispose` erases all key state, and so does process exit.
- **A new handshake gives different keys.** CS-14 and CS-15 derive nothing from a long-term key-establishment key, which is exactly what gives them forward secrecy. Tomorrow's handshake cannot reconstruct today's keys.
- **Keys retire inside a live session too.** The ratchet advances every 2^16 records and a key update replaces the phase; both are one way. A record that outlives its generation cannot be reopened even by the session that made it.
- **Records are ordered.** Sequence numbers and the replay store mean a stored frame cannot simply be presented again later.

Checked on 2026-12-24: a record sealed in one CS-15 session, with both sessions then disposed, is refused by a fresh CS-15 session between the same two identities.

### 24.2 What to do instead

Let the session agree a key, then take custody of that key yourself:

```csharp
// During the session: derive a durable key and put it in your KMS.
byte[] archiveKey = session.ExportKeyingMaterial("archive-key", "invoices/2026"u8, 32);

// Seal with the record API, which takes a caller-held key.
var aqs = new AdvancedQuantumCipherStandard();
byte[] context = SHA512.HashData("archive:invoices/2026"u8);   // your own stable context
byte[] nonce = RandomNumberGenerator.GetBytes(12);
byte[] atRest = aqs.Seal(archiveKey, context, keyEpoch: 1, nonce, plaintext);

// Thirty days later, a new process, no session: the same key, context, epoch and nonce.
bool opened = aqs.TryOpen(archiveKey, context, 1, nonce, atRest, output, out int written);
```

Three things decide whether this is still readable later:

- **The key must survive, and AQS cannot re-derive it.** The session it came from is gone. If the KMS loses `archiveKey`, the data is gone with it.
- **The context must be stable and agreed.** It is yours to choose, and the library does not specify it. Two services that each invent their own context produce data neither can open, and they find out thirty days later. Write it down, version it, and derive it the same way everywhere.
- **`TryOpen` needs the epoch and nonce too.** Store them with the ciphertext. It fails closed if any input differs.

The envelope itself is self-describing: the `AQSC` header carries the epoch, key ID, nonce and transcript hash, so a side-car for those is not strictly needed. The header is verified against values you supply rather than read out of the envelope, so an adopter who wants to recover them from stored bytes must parse the header themselves.

### 24.3 Where AQS should stop

For anything you genuinely need in thirty days, let AQS do the key agreement and let a validated implementation do the archive encryption. This library is a research profile at AAMS 5/10: no formal proof, no independent review, no FIPS validation. `AdvancedQuantumCipherStandard` is the right shape for an at-rest envelope, and it is not the right assurance level to guard a seven-year archive. Retention policy, key rotation for stored data, and crypto-agility for re-encryption are all the adopter's, and none of them are solved here.

### 24.4 Why resumable sessions are refused

The obvious shortcut is to serialize a session so it can be rebuilt later. This profile will not do that, and the request should be declined if it is raised.

Stored session state is precisely what an attacker who seizes a disk or a backup later wants. Writing session keys down undoes the forward secrecy that CS-14 and CS-15 were built to provide, and it would undo the continuity chain's forward secrecy as well, since the chain's value is that superseded secrets are erased. The answer to "let me decrypt it later" is an exported key under your key management, where custody, rotation and authorization are explicit, not a session that quietly outlives its handshake.


## 25. AQS-CS-16: three ML-KEM gaps, and what AQS does about them

CS-15 diversified what goes *into* the combiner. CS-16 reduces what the construction *assumes*, and supplies two properties a bare KEM never provides. This section states the gaps, the mechanisms, and — at equal length — what is not claimed.

### 25.1 The three gaps

The triage asked a narrow question: what does ML-KEM, as an algorithm, either assume or decline to provide, that a profile built above it can address without inventing a primitive? Three answers survived.

**Gap 1 — structured-lattice monoculture.** ML-KEM-1024 and ML-DSA-87 both rest on module lattices. One advance against Module-LWE threatens key agreement and authentication *together*, which is a correlated failure no amount of parameter growth fixes. Anthropic's four lattice papers of 2026-11-30, with Lean 4 formalizations, give a quantum algorithm for search Module-LWE that is quasi-polynomial for every fixed rank — exactly the problem under both standards. It breaks nothing today: at standardized parameters it is reported to need more than 2^1000 operations, Cloudflare disputes the quasi-polynomial framing as exponential once the parameters scale as the standards intend, and a reproducibility study reports the quantum-assisted route incomplete. It is not an emergency. It is the right reason to want a second foundation.

**Gap 2 — ML-KEM does not commit.** FIPS 203 removed round-3 Kyber's hash of the ciphertext into the shared secret, and NIST declined to restore it. Schmieg (ePrint 2024/523) shows ML-KEM with the expanded private-key format is neither MAL-BIND-K-CT nor MAL-BIND-K-PK: an adversary holding key material can produce a ciphertext that decapsulates to the same secret under two different keys. The AEADs normally layered above make this worse rather than better — AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305 and XSalsa20/Poly1305 are all non-committing (Len, Grubbs and Ristenpart, USENIX Security 2021), which is what partitioning-oracle attacks exploit.

**Gap 3 — a KEM has no usage discipline.** ML-KEM hands over 32 bytes and says nothing about how many records, or how many bytes, may be sealed under what is derived from them. The limits exist in the literature (draft-irtf-cfrg-aead-limits) and in deployment advice, and almost nowhere in code.

A fourth finding is about AQS rather than ML-KEM, and is addressed alongside them: HKDF-Extract puts the *salt* in HMAC's key slot and the *secret* in the message, so CS-14 and CS-15 key a MAC with a public value. That is secure only if HMAC is a **dual-PRF** — an assumption the TLS 1.3 proofs make explicitly and that has never been proven for HMAC.

### 25.2 What CS-16 provides that AES-256-GCM and ChaCha20-Poly1305 do not

Read this as a list of properties, not a strength comparison. CS-16's record layer *is* AES-256-GCM-SIV; it cannot be stronger than what it is built from.

| Property | ML-KEM-1024 | AES-256-GCM | ChaCha20-Poly1305 | AQS-CS-16 |
| --- | --- | --- | --- | --- |
| Key commitment | n/a | **no** | **no** | yes (M2) |
| Shared secret binds its ciphertext | **no** | n/a | n/a | yes, via the transcript |
| Usage limits enforced by the implementation | **no** | no (advisory) | no (advisory) | yes (M3) |
| Forward secrecy | n/a | n/a | n/a | yes (CS-14) |
| Secrecy accumulates across sessions | **no** (stateless) | n/a | n/a | yes (CS-15) |
| Key schedule free of the dual-PRF assumption | n/a | n/a | n/a | yes (M1) |

### 25.3 M1: a dual-PRF extract

```
IKM        = ss_kem ‖ ss_ecdh ‖ psk ‖ chain                               // 128 bytes
PRK_salt   = HMAC-SHA-512(key = TH,  msg = IKM)                           // RFC 5869 / SP 800-56C
PRK_secret = HMAC-SHA-512(key = IKM, msg = "AQS-CS-16 dual extract v1" ‖ TH)
PRK        = PRK_salt XOR PRK_secret
```

The first term is retained unchanged so the SP 800-56C construction stays present for conformance review. The second keys HMAC with the *secret*, so it needs only the ordinary PRF assumption. XOR is the textbook OR-combiner: the result is pseudorandom if either term is. Expansion, labels and the record layer are untouched — the record layer derives from a secret traffic key rather than a public salt, so the dual-PRF question does not arise there.

**The honest caveat.** The two terms read the same `TH` and the same `IKM`, so they are not independent, and the OR-combiner argument does not transfer cleanly. The adversary controls neither input, because `TH` commits to both peers' ephemeral keys. That is a reason to believe the construction is sound, not a proof that it is. It is recorded as an open gate.

### 25.4 M2 and M3: commitment, and bounded usage

**M2.** Each record carries `HMAC-SHA-256(commitKey, domain ‖ nonce ‖ L(aad) ‖ aad ‖ L(body) ‖ body)`, truncated to 32 bytes, where `commitKey` is expanded from the same PRK as the record key and is therefore bound to the key, the transcript and the epoch. Every variable-length field is length-prefixed, so no two distinct inputs share an encoding, and the tag is checked in constant time **before** any AEAD decryption, so a wrong key produces no decryption-oracle signal. This is the shape of draft-sullivan-cfrg-raae — a commitment derived from key plus payload context, independent of whether the AEAD commits — with RFC 9771's vocabulary. The construction has been in the record layer since CS-2; what CS-16 adds is that it is now *specified* as a property and tested as one, rather than present incidentally. No shipping standard yet mandates a committing AEAD.

**M3.** Per direction, per key phase: at most 2^32 application records and 2^40 application plaintext bytes. Both are checked before a sequence number is consumed, and exceeding either throws. The refusal leaves the session usable: a key update begins a new phase with fresh budgets, and entering or adopting a phase resets both counters.

The cap binds **application records only**. The first implementation capped every record and produced a real bug, caught by its own test: the usage limit blocked the very key-update record that is meant to clear it, so the session failed *stuck* instead of *closed*. Control records are the escape hatch, are bounded independently because at most one update may be outstanding, and their bytes are still counted because the phase ends immediately afterwards.

Why these numbers: the record cap bounds how many (key, nonce) pairs exist under one phase, and the byte cap keeps a phase far below the 128-bit-block birthday regime of AES-256-GCM-SIV — the only sub-256-bit quantity anywhere in the profile. They are engineering judgment informed by draft-irtf-cfrg-aead-limits, not a bound derived for this exact composition.

### 25.5 What CS-16 does **not** fix

**The lattice monoculture, which is Gap 1 and the largest remaining gap, is not fixed.** It cannot be fixed from inside this repository. True public-key assumption diversity needs a second foundation, and every route is blocked: `SlhDsa.IsSupported` is False on the reference host, so the hash-based co-signature stays unavailable, and there is no validated HQC, FrodoKEM or Classic McEliece provider. Writing one in-house would be new primitive mathematics, which this program refuses. What exists instead is partial and worth stating precisely: from handshake 2 onward, a continuity chain or a PSK means a lattice break alone yields neither session keys nor a completed handshake, because an attacker who forges ML-DSA but lacks the chain cannot reach key confirmation. **First contact without a PSK remains lattice-only.** That is the gap, and it is the next profile's problem.

Also unchanged: M1 is unproven, M2 is not a standard, M3's defaults are judgment, and every CS-15 gate stays open — no independent proof or review of the combiner, trust on first use at first contact, durable chain state with its storage and backup obligations, compromise outgrown rather than detected, no durable distributed replay store, no certificate or trust lifecycle, OpenSSL 3.5+ needed on Linux, and no FIPS, CNSA or PCI validation.

### 25.6 Cost

Measured on the reference host (`DOTNET_TieredCompilation=0`): the extract step goes from 1.027 µs to 2.054 µs over 200,000 iterations — exactly double, being one extra HMAC-SHA-512 and a 64-byte XOR. Against a handshake that costs about 6 ms it is invisible: medians over 40 handshakes were 6.383 ms for CS-15 and 6.248 ms for CS-16, a difference smaller than run-to-run noise. M2 and M3 cost nothing measurable — the commitment tag already existed, and the caps are two integer comparisons per record. The offer stays at 1,712 bytes and the server message at 6,297 bytes: M1, M2 and M3 change no bytes on the wire.

## 26. Assessment: AQS-CS-16 against the Ericsson KEM-guidance submission (2026-12-25)

### 26.1 What was assessed, and what this document is not

Assessed against *"ML-KEM is Great! What's Missing?"* by John Preuß Mattsson, Erik Thormarker, Göran Selander, Santeri Paavolainen, Sini Ruohomaa, Juha Sääskilahti, Taylor Hartley, Helena Vahidi Mazinani and Mohsin Kahn (Ericsson), submitted to the NIST Workshop on Guidance for KEMs, 2025.

**This is a submission *to* a NIST workshop, not NIST guidance.** It is one vendor's position paper, and most of its nine items are recommendations addressed *to NIST* about what NIST should standardize, not requirements on protocol designers. Conformance with it is not conformance with anything NIST has published; NIST's own KEM recommendations are SP 800-227 (initial public draft), which this paper comments on. Nothing in this section should be cited as NIST approval, and the findings below do not change the component score, which remains **AAMS 5/10**.

Two further limits on scope. The paper **does not discuss key commitment or binding properties (MAL-BIND, LEAK-BIND), AEAD usage limits, the dual-PRF question, private-key formats or the FO transform at all.** CS-16's three mechanisms (Section 25) are therefore orthogonal to it: the paper neither endorses nor contradicts M1, M2 or M3, and the gaps it raises are a different set from the ones CS-16 answers. Items 6 and 7 below concern use cases AQS does not target.

### 26.2 Findings

| # | Item | AQS-CS-16 | Finding |
| --- | --- | --- | --- |
| 1 | An ephemeral private key shall be used in exactly one key-establishment transaction; protocols that reuse them must call them (semi-)static | Fresh ML-KEM-1024 and fresh P-256 key pair per handshake, fresh ML-KEM per key update; the server holds only an ML-DSA-87 key | **Met.** No key-establishment key is reused, and none is persisted |
| 2 | Hybridize, and use Montgomery curves: X25519/X448 "should be the sole choice" for ML-KEM hybridization | P-256 ECDH | **Not met.** See 26.4 Gap A |
| 3 | Key combiners: concatenated shared secrets with at least one NIST-approved component; more than two components expected; symmetric plus post-quantum asymmetric plus classically secure asymmetric keying | `ss_kem ‖ ss_ecdh ‖ psk ‖ chain` | **Met and exceeded.** All three classes the paper names, plus the continuity chain |
| 4 | A KDF must behave as a PRF keeping collision and preimage resistance even when the secret is known and not uniformly random. HKDF and KMAC qualify; SHA-2 and CMAC do not. "Systems relying on SHA-2 can use HMAC." KMAC should be the first-hand choice | HKDF-SHA-512 and HMAC-SHA-512; raw SHA-2 is never used as a KDF | **Requirement met, preference not met.** See 26.4 Gap B |
| 5 | A backup KEM for ephemeral-ephemeral exchange, of a **different construction** than ML-KEM (BIKE or HQC) | None | **Not met.** See 26.4 Gap C |
| 6 | Classic McEliece for static-ephemeral exchange and for protecting other keys in transit and storage | None | **Out of scope.** AQS-CS-14 and later are ephemeral-ephemeral by design, and Section 24 states that AQS sessions are not a storage format |
| 7 | A KEM or NIKE with small public keys and ciphertexts for constrained radio networks (LPWAN, 6G zero-energy devices) | 1,712-byte offer, 6,297-byte server message | **Out of scope, and AQS is unusable there.** The paper's point stands against AQS as much as against ML-KEM: these sizes rule out networks with frames of tens of bytes |
| 8 | Always hybridize symmetric keying with post-quantum asymmetric keying wherever feasible | The 256-bit PSK is optional and is always combined with both asymmetric secrets; it is never used alone | **Met** |
| 9 | "NIST should recommend continuously re-negotiating encryption keys, and chaining the negotiations, so that an adversary has to record and store an uninterrupted sequence of negotiations, and then break them in sequence" | The CS-15 continuity chain, plus CS-13 key updates | **Met.** See 26.3 |

### 26.3 Two findings worth recording

**Item 9 is independent external support for the continuity chain.** The paper's closing substantive recommendation describes CS-15's mechanism in nearly the same terms: chained negotiations that force an adversary to capture an unbroken sequence and break it in order. CS-15 was designed here for a different stated reason — that ML-KEM is stateless by construction, so cross-session accumulation is a property a KEM cannot have. The convergence matters because, until now, every argument for the chain in this repository was this repository's own. It is support from a vendor's cryptographers submitted into a NIST process, which is not a proof and not an endorsement of this implementation, but it is the first external agreement that the mechanism is worth having.

**Item 5 independently confirms the largest open gap.** "Such a backup algorithm should have a different construction than ML-KEM" is the same conclusion as Section 25.5's structured-lattice monoculture, reached independently and before the Anthropic lattice papers of 2026-11-30. The paper also makes the telecom-industry case for it directly: implementing independent cryptographic backup algorithms in advance is a long-standing guiding principle.

### 26.4 The three gaps

**Gap A — P-256 is the curve family the paper argues against.** It recommends X25519 and X448 as the sole choice for ML-KEM hybridization, citing their de facto status in TLS 1.3, DTLS 1.3, QUIC, SSH, Signal and Rosenpass, and notes both are already in SP 800-186. State the impact precisely: because the combiner concatenates secrets, P-256 **does not weaken** AQS — an attacker must break every component. What it costs is the strength of the classical backstop. Pairing ML-KEM-1024 (category 5) with P-256 leaves roughly 128-bit classical security as the fallback if lattices fall to a classical attacker, where the paper's X448 pairing would leave roughly 224-bit. Against a CRQC the ECDH half contributes nothing either way.

A platform probe on 2026-12-25 found that a named-curve Curve25519 `ECDiffieHellman` does produce a 32-byte agreement on the reference host under .NET 10. **This is not yet a usable finding.** It is Weierstrass-form ECDH on Curve25519, it reports no OID, and it has **not** been checked against the RFC 7748 §6.1 test vectors, so it must not be assumed to be X25519 or to interoperate with an X25519 peer. Verifying it against those vectors is the prerequisite for any future profile that adopts the paper's recommendation.

**Gap B — SHA-2 throughout, and unlike the other gaps this one is not blocked.** The paper applauds NIST for mandating SHA-3 in ML-KEM and ML-DSA, states that "(HMAC-)SHA-2 and AES have significant problems with side-channels" and that SHA-256 and SHA-512 are vulnerable to length extension, and asks NIST to recommend KMAC as the first-hand choice. CS-16 is HMAC-SHA-512 (twelve call sites), HMAC-SHA-256 (one) and AES-256-GCM-SIV end to end, which is squarely the family the paper is steering away from.

Two qualifications, both in AQS's favor and both narrow. The paper's **hard** requirement is that SHA-2 not be used *as a KDF*; AQS satisfies it, because derivation is HKDF-SHA-512 and HMAC-SHA-512 and raw SHA-2 is never a KDF — the paper itself says "systems relying on SHA-2 can use HMAC". And the transcript hash, which is a raw SHA-512, is computed over length-prefixed fields and consumed as an HMAC *key*, so length extension is not exploitable there.

What makes this gap different from Gaps A and C is availability. A probe on 2026-12-25 confirmed `SHA3_512.IsSupported`, `HMACSHA3_512.IsSupported`, `Kmac256.IsSupported` and `Shake256.IsSupported` are all **True** on the reference host. Unlike SLH-DSA, nothing on this platform blocks moving the key schedule to KMAC-256 or HMAC-SHA3-512. That is a new profile with new vectors, not an edit, and it is recorded as the next gate rather than done here.

**Gap C — no backup KEM, unchanged and still blocked.** As Section 25.5 states: there is no validated BIKE, HQC, FrodoKEM or Classic McEliece provider available, and implementing one here would be new primitive mathematics, which this program refuses.

### 26.5 Effect on the profile

None of these findings changes CS-16's wire format, its mechanisms or its claims, and none changes the score. Six of the nine items are met or out of scope; three are gaps, of which one (item 9) turned out to be external support for existing work and one (Gap B) is newly shown to be unblocked on this platform. The gates this assessment adds, in priority order:

1. **A KMAC-256 or HMAC-SHA3-512 key schedule**, as a new profile with new vectors. Unblocked, and the only one of the three that repository work can close.
2. **An RFC 7748 X25519 conformance check** of the platform's Curve25519 ECDH, as the prerequisite for a Montgomery-curve hybrid.
3. **A second KEM of different construction**, still blocked by provider availability, and still the largest gap.

## 27. AQS-CS-17: closing the three gaps, and what it cost

Section 26 assessed CS-16 against the Ericsson submission to the NIST Workshop on Guidance for KEMs and found three gaps. CS-17 closes all three. This section states what each one bought, what it cost, and which of the three actually improved security — because only one did.

### 27.1 The three changes

**Gap C, the second KEM.** HQC-256 joins ML-KEM-1024, so the combiner is `ss_mlkem ‖ ss_hqc ‖ ss_x448 ‖ psk ‖ chain` (184 bytes). The client generates three ephemeral key pairs per handshake and the server encapsulates against both KEM public keys. Because the combiner concatenates, an attacker must break **every** component, so key agreement now rests on two unrelated hard problems: module lattices, and the decoding of random quasi-cyclic codes. HQC is mandatory in CS-17; a deployment that does not want it uses CS-16.

**Gap A, the Montgomery curve.** X448 (RFC 7748) replaces P-256, with all-zero agreements rejected as low-order peer keys. The shared secret is 56 bytes rather than 32.

**Gap B, the Keccak schedule.** Every derivation step moves to KMAC256, and the transcript and key-update transcript to SHA3-512 — including the record key derivation and the commitment tag, so **no SHA-2 remains anywhere above the record AEAD**. KMAC's customization string supplies the domain separation that CS-16 had to encode by prepending labels. The record wire format is unchanged: same nonce, same body, same 32-byte tag in the same position, still verified before any AEAD decryption.

### 27.2 Only one of the three improved security

This matters more than the changes themselves, and it is easy to get wrong.

**Gap C did.** It removes a *correlated failure*. Before CS-17, one advance against Module-LWE threatened key agreement and authentication together. Now an attacker who breaks lattices still faces HQC for the session keys. That is a structural improvement, and it is the reason to run CS-17.

**Gap A did not, in any practical sense.** The combiner concatenates, so P-256 never weakened CS-16 — it was never the weak link, because every component must break. What X448 changes is the *fallback* if lattices fall to a classical attacker: roughly 224-bit rather than roughly 128-bit. Since 2^128 is already out of reach, the scenario where this matters is narrow. The genuine benefits are alignment with the de facto standard and some implementation-robustness margin.

**Gap B did not.** KMAC256 is not cryptanalytically stronger than HMAC-SHA-512, which is unbroken and has a PRF proof. Two things are nonetheless worth having. First, a **smaller assumption footprint**: Keccak is already a hard dependency through FIPS 203 and FIPS 204, so SHA-2 was an *extra* primitive family that AQS did not need. Second, SHA-3 is **indifferentiable from a random oracle** and Merkle–Damgård SHA-2 is not, which matters for any future analysis that models the transcript hash as one — including the ROM/QROM bounds that M1's argument would lean on. The paper's own stated reasons are weaker: length extension was never exploitable in AQS, and the SHA-2 side-channel claim targets embedded DPA threat models rather than a server-side .NET library.

### 27.3 What it cost, and when not to use CS-17

**A third-party dependency, which is the real price.** CS-11 through CS-16 used only the .NET base class library. CS-17 cannot: .NET has no X448 — its named-curve `curve25519` demands both coordinates, rejects a u-coordinate-only public key, cannot import a peer key at all, and returns an all-zero Y, so it is unusable in a protocol — and .NET has no second KEM. X448 and HQC-256 therefore come from BouncyCastle, which is **not** a FIPS-validated build, and the dependency adds supply-chain surface. All of it is confined to `AqsCs17Providers.cs` so the cost is visible and removable in one file.

**HQC is not a published standard.** NIST selected it in March 2025 and this is the round-4 parameter set. These bytes will very likely not match the eventual standard. CS-17 must be expected to need a breaking revision, and is not a migration target.

**Size.** The offer grows from 1,712 to 8,916 bytes and the server response from 6,297 to 20,685 bytes, about 5.2×, dominated by HQC-256's 7,237-byte public key and 14,421-byte ciphertext. CS-17 is unsuitable for constrained networks.

**Use CS-16 instead** when the BouncyCastle dependency is unacceptable, when FIPS validation of every component matters, when a stable wire format matters more than assumption diversity, or when the handshake must stay small. CS-16 remains supported and remains BCL-only. Start it with `AqsCs16ClientHandshake.Start`, which takes the same arguments.

### 27.4 Speed: a platform artifact, not a win

On the reference host CS-17's handshake median is **4.301 ms against CS-16's 7.407 ms** — about 3 ms *faster*, despite adding a whole second KEM. This must not be read as CS-17 being cheaper in general. The cause is that .NET's P-256 on Windows CNG is slow: about 5.24 ms for the four operations a handshake needs (1.118 ms key generation and 1.500 ms import-and-agree, twice each), where BouncyCastle's managed X448 costs about 0.89 ms for the same four. HQC-256 adds only about 1.29 ms (0.212 key generation, 0.430 encapsulation, 0.645 decapsulation). Predicted net −3.055 ms against a measured −3.106 ms, which is why the result is reported as understood rather than surprising. On a platform with fast P-256 the saving would shrink or reverse. It was not measured on Linux, because the WSL2 host has OpenSSL 3.0.13 and so has no ML-KEM provider to run a handshake with.

### 27.5 What is still open

**Authentication is still lattice-only, and is now the largest gap.** CS-17 diversified key agreement and left ML-DSA-87 alone, because there is no alternative available: `SlhDsa.IsSupported` is False on the reference host, and signing with a second scheme means a second signature on the wire on top of ML-DSA-87's 4,627 bytes. An attacker who broke Module-LWE could still forge the server signature and would then be stopped only by the continuity chain or a PSK — exactly as in CS-16. CS-17 moved the monoculture from "everything" to "authentication", which is progress, not a solution.

Also unchanged: M1's combiner independence is heuristic (now over KMAC); M2 is not a standard; M3's defaults are judgment; the X448 known-answer check verifies BouncyCastle against RFC 7748 using the same library the implementation uses, so it confirms the library against the RFC rather than being an independent reimplementation; and every CS-15 and CS-16 gate stays open — no independent proof or review, trust on first use at first contact, durable chain state with its storage and backup obligations, no durable distributed replay store, no certificate or trust lifecycle, and no FIPS, CNSA or PCI validation.

The score stays at **AAMS 5/10**. Gap C is worth having, but level 6 needs an independent game-based analysis with concrete bounds that repository work cannot supply — and the new dependency cuts the other way.

## 28. Profile lifecycle, and what a base-class-library-only build can and cannot do

### 28.1 Why no profile is removed

It is tempting to delete CS-2 through CS-16 so that consumers have no way to pick anything but the newest profile. That is the wrong instrument, for two reasons.

**It does not buy the security it appears to.** Profiles are never negotiated: every profile rejects every other marker and fails closed, so an attacker cannot force a peer down to an older suite today. The only thing deletion prevents is a developer deliberately choosing an old profile — a usability problem, not an attack — and it does not even prevent that, because the code survives in published package versions and in history.

**It would cost real evidence.** Four concrete losses: Section 27's CS-17 downgrade test builds a genuine CS-16 offer to prove a CS-17 server rejects it; the CS-8 scalar POLYVAL kernel is the differential oracle for the hardware carry-less path; the migration map's instruction to read a CS-2 envelope with the CS-2 reader needs that reader to exist, or stored data becomes unreadable; and the published CS-11 to CS-16 vectors stop being verifiable, which reduces the research record to documentation of something nobody can run.

**And the premise is false.** Higher profile numbers are a version lineage, not a security ranking — the guide has said so since CS-2. CS-16 is the *better* choice than CS-17 for any deployment that cannot take a non-FIPS-validated dependency, or that needs a wire format which will not break when NIST publishes HQC, or that cannot afford a 5.2× larger handshake.

### 28.2 The policy: retire the write path, keep the read path

| Tier | Profiles | Status |
| --- | --- | --- |
| Supported for new sessions | CS-17 (default), CS-20, CS-19, CS-18, CS-16 | A deliberate choice, not a ranking. See Sections 27.3 and 29.5. |
| Legacy for new sessions, fully supported for reading | CS-11 to CS-15, CS-2 envelopes | Client entry points carry `[Obsolete(DiagnosticId = "AQSLEGACY")]`. |
| Historical | CS-1, CS-3 to CS-10 | Documentation only. |

Only the **client entry points that start a new session** are marked. Decryptors, sessions and **server-side** entry points are deliberately left clean, so a server can keep answering unmigrated clients through a migration and stored data stays readable. This is the standard crypto-agility pattern: TLS stopped *negotiating* old versions long before anyone stopped *parsing* them.

Measured behavior for a consumer project calling `AqsCs13ClientHandshake.Start`: `warning AQSLEGACY` naming the replacement by default, and `Build FAILED` when the project sets `TreatWarningsAsErrors`. That is the outcome deletion was wanted for, without any of deletion's costs. The test project suppresses `AQSLEGACY` in one place with a written justification, because exercising the legacy profiles *is* the evidence.

### 28.3 If you stick to the base class library, which gaps can still be closed?

A fair question, since CS-17's dependency is its main cost. Probed on the reference host (.NET 10) on 2026-12-25, the answer is **one of three**.

| Gap | BCL-only? | Evidence |
| --- | --- | --- |
| **B — KMAC256 / SHA3-512 schedule** | **Yes, completely** | `SHA3_512`, `HMACSHA3_512`, `Kmac256` and `Shake256` all report `IsSupported = true`. CS-17's entire Gap B needs no third-party code. |
| **A — Montgomery curve** | **No** | `ECCurve.CreateFromFriendlyName` throws `PlatformNotSupportedException` for every one of `x25519`, `X25519`, `x448`, `X448`, `curve448`, `Curve448`, `ed25519`, `ed448`. The one name that does resolve, `curve25519`, is not RFC 7748 X25519: it demands both coordinates, rejects a u-coordinate-only public key, cannot import a peer key at all, and returns an all-zero Y. |
| **C — second KEM** | **No** | The only KEM types the BCL exports are `MLKem`, `MLKemAlgorithm`, `MLKemCng` and `MLKemOpenSsl`. There is no HQC, BIKE, FrodoKEM, Classic McEliece, NTRU or SABER. |

**This is why CS-17 bundled three changes that should arguably have been two profiles.** Gap B is free of the dependency; Gaps A and C force it. A consumer who wants the smaller assumption footprint but not BouncyCastle currently cannot have it, and that is a structural criticism of how CS-17 was packaged, not of the dependency itself. The obvious remedy is a BCL-only profile carrying Gap B alone.

**Closing A or C without a library would mean implementing the primitives here**, and that is refused on the same grounds as inventing new mathematics. RFC 7748 is published, so an X448 implementation would not be new maths — but a constant-time Montgomery ladder in managed code is a genuine engineering hazard (`BigInteger` is not constant-time), and an unvalidated hand-written implementation of a code-based KEM such as HQC would be far worse than the dependency it replaced. The programme's rule is to compose published, implemented primitives, not to write them.

### 28.4 One BCL-only option for the authentication gap

Section 27.5 names lattice-only authentication as the largest remaining gap. A probe found something that was not available in earlier rounds: **`CompositeMLDsa.IsSupported = true`**, with these parameter sets usable on this host — `MLDSA87-ECDSA-P384-SHA512`, `MLDSA87-ECDSA-P521-SHA512`, `MLDSA87-RSA3072-PSS-SHA512` and `MLDSA87-RSA4096-PSS-SHA512`. (`MLDSA87-Ed448-SHAKE256` and the brainpool sets exist but are not usable here, consistent with the absence of Ed448 above.)

Composite ML-DSA (IETF LAMPS) requires a forger to break **both** signature schemes. Used at `MLDSA87-ECDSA-P384`, an attacker who broke Module-LWE classically would still face ECDSA-P384 — and it needs no third-party library.

**Its limit must be stated with it:** the classical half falls to Shor, so this gives **no post-quantum authentication diversity**. It is the authentication analogue of Gap A — a classical-fallback margin, not a second post-quantum foundation. The only true fix is a hash-based signature, and `SlhDsa.IsSupported` is still `false`. This is recorded as a candidate gate, not as a closed gap.

## 29. AQS-CS-18 and AQS-CS-19: the dependency-free line

Section 28.3 established that of CS-17's three gaps, only Gap B can be closed with the base class library: .NET has no Montgomery curve and no second KEM. Section 28.4 recorded composite ML-DSA as a candidate. This section implements both.

### 29.1 What was built

**CS-18 = CS-16 + Gap B.** The transcript becomes SHA3-512 and every derivation step — extract, expand, confirmation, chain binder, ratchet, phase key, exporter, record key and commitment tag — becomes KMAC256. Nothing else changes. The offer is 1712 bytes and the response 6297, byte-for-byte CS-16's, and a test asserts that equality so a second KEM cannot be added without the test noticing.

**CS-19 = CS-18 + composite identities.** `MLDSA87-ECDSA-P384-SHA512` replaces bare ML-DSA-87 at both ends. The composite is one key and one signature at the API; both halves must verify. A bare ML-DSA-87 SPKI is rejected on both the client and the server path, so there is no configuration in which CS-19 degrades to one signature.

Both are base-class-library only. CS-17 remains the only profile with a third-party dependency.

### 29.2 CS-18 adds no security, and that is the honest claim

CS-18's key agreement is ML-KEM-1024 with P-256, one asymmetric foundation, exactly CS-16. Its authentication is ML-DSA-87, exactly CS-16. A module-lattice advance breaks it precisely as it breaks CS-16.

What CS-18 does is remove SHA-2 from the key schedule and narrow the assumption footprint, which is the hygiene argument the Ericsson submission makes — and it does so **for deployments that could not reach it at all**, because CS-17 had bundled it with BouncyCastle. The value is in the packaging, not the cryptography. Anyone who can run CS-17 gains nothing by moving to CS-18.

### 29.3 What CS-19 buys, and the limit that bounds it

Impersonating a CS-19 peer requires forging ML-DSA-87 **and** ECDSA-P384 over the same transcript. That defends against a classical cryptanalytic advance on module lattices, and against an implementation flaw in one provider — both real risks, and the reason the IETF composite drafts exist.

**It does not defend against a quantum adversary.** ECDSA-P384 falls to Shor. Against a CRQC, CS-19's authentication reduces to ML-DSA-87, which is CS-18. So CS-19 is the authentication analogue of Gap A, not of Gap C: a classical-fallback margin. The only construction that would give post-quantum authentication diversity is a hash-based signature, and `SlhDsa.IsSupported` remains `false` on this platform. That gate stays open.

### 29.4 Cost, measured

| | CS-17 | CS-18 | CS-19 |
| --- | --- | --- | --- |
| Handshake median (n=40) | 3.757 ms | 5.989 ms | **9.119 ms** |
| Offer bytes | 8916 | 1712 | 1712 |
| Response bytes | 20685 | 6297 | **6402** |

CS-19 costs **+105 bytes and +3.13 ms** against CS-18. The time is not signing: it is composite SPKI import, about five per handshake at +0.34 ms each over bare ML-DSA, plus +0.31 ms per signature and +0.20 ms per verification.

This corrects an earlier estimate in this work. A micro-benchmark of sign and verify alone predicted +0.44 ms, and that figure was used to judge the feature cheap before it was built. The full-handshake number is seven times larger. The feature is still worth building — +1.7% on the wire is small, and a handshake amortizes over a long session — but the decision should rest on 3.13 ms, not 0.44.

CS-17 is *faster* than both despite doing more asymmetric work, because X448 is far cheaper than P-256 on this platform; Section 27.4 explains that artifact.

### 29.5 Which profile, and why the default did not move

CS-17 and CS-19 do not contain each other. They strengthen different halves of the protocol against different adversaries.

| If your constraint is… | Use | Because |
| --- | --- | --- |
| Harvest-now-decrypt-later is the threat you are migrating against | **CS-17** | Its second KEM is the only mechanism here that still holds when the adversary has a quantum computer |
| You cannot take a third-party or non-FIPS dependency | **CS-19**, else CS-18 | Both are base-class-library only; CS-19 strictly contains CS-18 |
| You need a wire format that will not churn | **CS-18** | HQC is pre-standard, so CS-17's format will change; `CompositeMLDsa` is evaluation-only, so CS-19's may |
| You want the largest authentication margin available today | **CS-19** | Two signature schemes, at +1.7% bytes |

**The bootstrap default stays CS-17.** The threat that post-quantum migration exists to address is retroactive decryption of recorded traffic, and CS-17's second KEM is the only mechanism in this repository that addresses it. CS-19's margin is real but classical-only, and CS-19's confidentiality is strictly weaker than CS-17's. Moving the default to CS-19 would trade a quantum-relevant confidentiality property for a classical-only authentication one, which is the wrong trade for a default.

A deployment that cannot take the dependency should set CS-19 explicitly. That is a constraint-driven choice, and the library makes it explicit rather than silent.

### 29.6 A parsing bug this round avoided

CS-11 through CS-18 derive the signature length by subtraction: the response is a fixed-size share followed by a fixed-size ML-DSA-87 signature. Composite signatures are **variable length** — the ECDSA half is DER, so `MLDSA87-ECDSA-P384-SHA512` produces 4729, 4730 or 4731 bytes. Over 400 freshly generated keys the split was 90 / 214 / 96, so only about a quarter hit the maximum.

Carrying the format over unchanged would have produced a profile that failed roughly three handshakes in four, non-deterministically, and passed any test that happened to draw a maximum-length signature. CS-19 therefore length-prefixes the signature, and a test asserts both that the parser honours the field and that a truncated response is refused. The benchmark prints the observed spread so the property stays visible.

### 29.7 Gates after this round

| Gate | State |
| --- | --- |
| Gap B reachable without a dependency | **closed** by CS-18 |
| Authentication requires more than one forgery | **closed classically** by CS-19; open against a quantum adversary |
| Post-quantum authentication diversity | **open** — needs SLH-DSA, still unsupported |
| Second asymmetric foundation without a dependency | **open** — .NET ships no second KEM |
| Montgomery curve without a dependency | **open** — .NET exposes no RFC 7748 curve |
| Composition proof, independent review, formal analysis | **open**, as in every round |

## 30. AQS-CS-20: closing the post-quantum authentication gate

Every round from CS-11 to CS-19 left the same gate open: authentication rested on module lattices alone. CS-19 added a second signature but its classical half falls to Shor, so against a quantum adversary CS-19's authentication is still ML-DSA-87. Section 29.7 recorded the real fix as needing SLH-DSA, and recorded `SlhDsa.IsSupported` as `false`.

### 30.1 What changed since that was written

The gate was recorded as blocked on platform support. Re-probing found that the blocker is narrower than "unsupported": the whole `System.Security.Cryptography.SlhDsa` surface is present on .NET 10, including all twelve FIPS 205 parameter sets, `SlhDsaCng` and `SlhDsaOpenSsl`. What is missing is a **backend** — Windows CNG has not shipped SLH-DSA, and `SlhDsaOpenSsl` needs OpenSSL 3.5 or later, where this host has 3.0.13. So the profile can be written against the normative API today and will run unchanged on a host that has a backend.

### 30.2 What was built

**CS-20 = CS-17 + SLH-DSA-SHAKE-256f.** CS-17's two KEM foundations, X448 and Keccak schedule are all retained. Authentication becomes a pair:

- An identity is `uint32 len ‖ mldsa87Spki ‖ uint32 len ‖ slhDsaPublicKey`, 2686 bytes, and the **transcript binds that whole encoding**, so neither half can be substituted.
- Both peers sign the same transcript with both algorithms. Both signatures must verify; either failure aborts.
- A bare ML-DSA-87 SPKI does not parse as a CS-20 identity, so there is no configuration in which CS-20 degrades to one signature.
- SLH-DSA signatures carry the FIPS 205 context string `"AQS-CS-20 SLH-DSA-SHAKE-256f v1"`, so they cannot be replayed as signatures made by the same key for another purpose.

The result is the first profile here where **key agreement and authentication each rest on two unrelated post-quantum problems**: lattices and codes for agreement, lattices and hash functions for authentication.

### 30.3 Why SHAKE-256f, measured

FIPS 205 offers a small-signature (`s`) and a fast-signing (`f`) set at each level. Measured on this host:

| Parameter set | Public key | Signature | Keygen | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHAKE-256s | 64 B | 29,792 B | 81.3 ms | **897.6 ms** | 2.94 ms |
| SLH-DSA-SHAKE-256f | 64 B | **49,856 B** | 4.0 ms | 87.6 ms | 3.40 ms |

Both sizes match FIPS 205 Table 2 exactly. A handshake makes two signatures, so `256s` would spend about 1.8 seconds signing. CS-20 takes the extra 20,064 bytes per signature to avoid that. SHAKE rather than SHA2 keeps CS-17's property that no SHA-2 appears above the record AEAD.

### 30.4 The cost, and when it is the wrong trade

| | CS-17 | CS-20 | Delta |
| --- | --- | --- | --- |
| Handshake median (n=20) | 4.978 ms | **208.212 ms** | +203.2 ms (42×) |
| Offer bytes | 8916 | 8916 | — |
| Response bytes | 20,685 | **70,541** | +49,856 (3.4×) |

Both ends sign, so roughly 100 KB of SLH-DSA signature crosses the wire per handshake. The time is almost entirely signing: 2 x 102.4 ms, plus 2 x 2.30 ms verifying.

**This is only sensible where handshakes are rare and sessions are long.** AQS is built that way — the continuity chain and ratcheting key updates rekey a session without a new handshake, so the cost falls once per session rather than per message, and a long-lived channel amortizes 208 ms to nothing. For a workload that opens many short sessions, CS-20 is simply the wrong choice and CS-17 is the right one. The profile is not a general upgrade and is not proposed as the default.

### 30.5 What is still heuristic

The claim is that ML-DSA-87 and SLH-DSA rest on **different kinds of assumption** — structured lattice problems against unstructured hash-function security — and that no reduction between them is known. That is a strong argument and it is why NIST standardized SLH-DSA as a conservative hedge. It is not a theorem.

It is also worth being precise about what is *not* independent: SHAKE256 appears inside SLH-DSA, inside CS-20's key schedule, and inside ML-KEM and ML-DSA. The two signature schemes are independent at the level of **hard problems**, not at the level of **primitives**. A break of Keccak itself would take everything. Stating this is not a reason to avoid the construction; it is the honest boundary of the claim.

### 30.6 The platform engine, running

CS-20 was written and first tested with no host able to run its normative engine. That has since been resolved for the Linux target, which changes the evidence materially and is worth recording precisely.

Ubuntu 24.04 ships OpenSSL 3.0.13, which provides **no ML-KEM, ML-DSA or SLH-DSA**, so `tools/Run-LinuxValidation.sh` skipped all sixteen provider-dependent groups. The OpenSSL 3.5.x runtime libraries can be placed in the user's home directory with no root and no compiler — `tools/Setup-LinuxOpenSsl35.sh` extracts the prebuilt Ubuntu package, checks that the host's glibc can load it, and copies `libcrypto.so.3` and `libssl.so.3` into `$HOME/opt/openssl35/lib`. The system OpenSSL is untouched, and nothing picks the new libraries up unless `LD_LIBRARY_PATH` names them.

With that in place:

| | Stock Ubuntu 24.04 | With OpenSSL 3.5.3 |
| --- | --- | --- |
| `MLKem.IsSupported` | false | **true** |
| `MLDsa.IsSupported` | false | **true** |
| `SlhDsa.IsSupported` | false | **true** |
| AQS groups | 35 pass, 16 skip | **50 pass, 0 skip** |
| CS-20 SLH-DSA engine | test adapter | **`System.Security.Cryptography.SlhDsa`** |

Measured on the platform engine, SLH-DSA-SHAKE-256f: public key 64 B, signature 49,856 B — matching FIPS 205 Table 2 — keygen 5.4 ms, sign 79.4 ms, verify 1.94 ms. It rejects a tampered message and a signature made under a different FIPS 205 context.

This is the first configuration in this work where the suite runs with **no skipped groups at all**, and the first where CS-20's shipped code path is the one under test rather than a stand-in. Ubuntu publishes 3.5.3; any 3.5.x satisfies .NET. Pinning one exact upstream patch release would mean building from source, which needs a compiler and therefore root on a host that has neither.

### 30.6.1 What the cross-check caught

The suite verifies, where both engines exist, that a signature made by the test adapter verifies under the platform engine and vice versa. On its first run against a real OpenSSL 3.5 backend, **it failed.**

The adapter had been framing the FIPS 205 context by hand — building `0x00 ‖ len(ctx) ‖ ctx ‖ M` and signing that as a plain message. BouncyCastle's `SlhDsaSigner` already performs that framing internally, so the prefix was applied twice. The signatures were perfectly self-consistent, so every test passed; they simply were not FIPS 205 signatures. The adapter now passes the context through `ParametersWithContext` and lets BouncyCastle do the framing, and the cross-check passes in both directions.

Two things are worth drawing out. First, a self-consistent fake passes every test that only checks it against itself, which is exactly the failure mode a second independent implementation exists to catch — the same reason this repository generates its vectors from a separate Python implementation. Second, the bug was confined to test scaffolding and never touched the shipped engine, which has always passed the context straight to `SlhDsa.SignData`. Had the platform backend never been obtained, the adapter would still be wrong and nothing would have revealed it.

### 30.7 Testing a profile the platform cannot run

CS-20 calls `System.Security.Cryptography.SlhDsa`, which throws on this host. Shipping it with no test evidence behind the protocol logic was not acceptable, so the SLH-DSA engine sits behind one narrow seam — an `AqsCs20SlhDsaKey` to sign and an `AqsCs20SlhDsaVerifier` to verify, passed in explicitly at each call site rather than set as a mutable global, so no code path can have its verification swapped out by distant configuration.

The shipped engine, `AqsCs20SlhDsaBcl`, wraps `SlhDsa` and fails closed with a diagnostic naming FIPS 205 and the missing platform support. The validation suite supplies a BouncyCastle-backed engine instead, which lets it drive real handshakes and cover transcript binding over paired identities, independent verification of both signatures, the wire layout, chain advance, and refusal of single-signature peers. **That adapter is in the test project; the shipped library has no code path that reaches it.** Its FIPS 205 sizes are cross-checked against Table 2.

The suite also asserts the fail-closed behavior itself, so a host that later gains a backend exercises the platform engine instead, with no code change.

### 30.8 Gates after this round

| Gate | State |
| --- | --- |
| Post-quantum authentication diversity | **closed** by CS-20, heuristically (30.5) |
| Second asymmetric foundation for key agreement | closed by CS-17 |
| Gap B without a dependency | closed by CS-18 |
| Classical authentication margin without a dependency | closed by CS-19 |
| **SLH-DSA without a third-party library** | **closed on Linux with OpenSSL 3.5+** (30.6); open on Windows, where CNG has not shipped it |
| Second KEM / Montgomery curve without a dependency | **open** — .NET ships neither |
| Independence of the two signature problems, proven | **open** — heuristic only, and Keccak is shared |
| Composition proof, independent review, formal analysis | **open**, as in every round |

## 31. AqsCertificationService: what a library can and cannot attest about itself

The AAMS table in the preamble has sat at 5/10 for every round, because levels 6 to 10 need an independent game-based analysis, an independent protocol analysis, an independent implementation assessment, an independent cryptanalysis campaign, and a certification. The obvious question is whether any of that can be added in code.

**It cannot, and the attempt would be actively harmful.** Proof, review and certification are facts about the outside world: a published analysis with concrete bounds, findings from people who did not write the code, a CMVP certificate naming a validated module. A class that reported holding them would be a fabricated attestation — and worse than silence, because a downstream consumer could act on it in a procurement or risk decision.

What *can* be built, and now is, is a service that measures the evidence that genuinely exists and is explicit and immovable about what does not.

### 31.1 What it does

`AqsCertificationService.Evaluate()` returns an `AqsAssuranceReport` with three parts.

**Cryptographic algorithm self-tests**, in the FIPS 140-3 sense: known-answer tests for every primitive the library derives keys with, plus pairwise consistency tests for the asymmetric algorithms.

| Self-test | Known answer from |
| --- | --- |
| SHA-512 | FIPS 180-4 |
| SHA3-512 | FIPS 202 |
| HMAC-SHA-512 | RFC 4231 test case 1 |
| KMAC256 | SP 800-185 sample 4 |
| AES-256-GCM-SIV | RFC 8452 |
| AQS-CS-16 dual-PRF extract | independent reference vector |
| AQS-CS-18 dual-PRF extract (KMAC, 128-byte IKM) | independent reference vector |
| AQS-CS-20 dual-PRF extract (KMAC, 184-byte IKM) | independent reference vector |
| ML-KEM-1024 encapsulate/decapsulate | FIPS 203 |
| ML-DSA-87 sign/verify, and reject a corrupted signature | FIPS 204 |
| SLH-DSA-SHAKE-256f sign/verify, and reject a wrong FIPS 205 context | FIPS 205 |

The three key-schedule answers come from `tools/aqs_cs11_reference.py`, the separate implementation written only from the specifications, and cover every dual-extract family the library ships. A match is therefore not this library agreeing with itself — the distinction Section 30.6.1 showed to matter, when a self-consistent test adapter passed every test while not implementing FIPS 205.

`RunPowerOnSelfTests()` is the fail-closed variant: it throws a `CryptographicException` naming the failures, so a host can refuse to start rather than operate on a broken primitive.

**The AAMS gates, with the score derived rather than asserted.** `AssuranceMaturityScore` walks the gates and returns the highest *consecutive* pass, exactly as the rubric in the preamble requires. Gate 2 is wired to the self-test results, so **a failing known-answer test drops the score from 5 to 1** instead of being reported around. Gates 6 to 10 are permanently `NotEstablished`, each carrying the reason, so no amount of self-testing can push the score past 5. That ceiling is the honest part of the design.

**The attestations the library does not hold**, each with its basis: FIPS 140-3/CMVP validation, CNSA 2.0 compliance, independent cryptographic review, formal security proof, independent cryptanalysis, production approval, and interoperability certification.

### 31.2 How the over-claim is prevented structurally

Good intentions in a comment are not a control. The constraints are enforced by construction and by tests that would fail if they were loosened:

- Every `AqsExternalAttestation` is built at compile time with `Held = false`. There is no setter, no configuration key and no constructor parameter that sets one true.
- `AqsAssuranceReport` has no writable property, and the `Disclaimer` cannot be replaced.
- The known answers are `const` string literals, so no caller can rewrite them at runtime.
- A test reflects over the public surface and fails if any member would grant certification or expose a setter.
- A test asserts the score is 5, that gates 6 to 10 are `NotEstablished` with a stated reason, and that injecting a gate-2 failure truncates the score to 1.
- A test asserts the serialized JSON never contains `"held": true`.

Five validation groups cover this, and the suite is now 55 groups.

### 31.3 What it changes about the score

**Nothing. AAMS stays 5/10.** This is worth being blunt about, because a service with "certification" in its name invites the opposite reading.

The self-tests are evidence for gate 2, which was already satisfied by the validation suite. What the service adds is that the evidence is now *machine-readable and continuously checked at runtime* rather than only present as a test run on a developer's machine — which is a real step toward the kind of artifact a CMVP submission needs, and is not any part of one. Levels 6 to 10 remain exactly as open as before, and only work by people outside this repository can close them.

---

## 32. The independent-analysis submission package

AAMS levels 6 and 7 cannot be closed from inside this repository. Everything levels 1 to 5 ask for is self-produced evidence: documentation, tests, frozen specifications, parameter rationale, an inventory. Level 6 asks for something different in kind — an analysis by someone who did not write the construction — and no amount of further implementation work substitutes for it.

What *can* be done from inside is to make that analysis cheap to start. That is what [`AQS-Analysis-Submission.md`](AQS-Analysis-Submission.md) is for.

### 32.1 What it contains

| Section | Purpose |
| --- | --- |
| 0, 1 | What is being asked, in order of priority, and what is explicitly out of scope |
| 2 | The construction in brief, with the key-schedule equations and a per-profile IKM table |
| 3 | **Seven claims**, each stated as property, mechanism and *current basis* — with the specific questions an analyst should attack |
| 4 | The primitive assumptions an analyst may grant without re-establishing |
| 5 | What has already been established and by what means, so effort is not duplicated |
| 6 | Commands to reproduce the artifact set |
| 7 | Open gates and known limits, declared up front |
| 8 | Disclosure terms: no embargo, no NDA, no approval step |

The claims are M1 (dual-PRF extract), the combiner, M2 (key commitment), M3 (usage limits), the continuity chain, authentication and binding, and the key-update ratchet.

### 32.2 The basis field is the point

Each claim records why it is currently believed, and three of the seven say some version of *"construction-level reasoning only"*. Section 3.1 says outright that the dual-PRF extract is "the weakest link in the submission and the first thing to attack", and asks whether M1 improves on a plain extract at all — noting that a finding of "it adds nothing" would be valuable and should be reported as such.

This is deliberate. A submission that presents its own mechanisms as sound invites a reviewer to check the easy claims and stop. One that names its own soft spots directs effort at them.

Section 4 also records a dependence that the per-profile specifications state only implicitly: **Keccak appears inside SLH-DSA, inside ML-KEM, inside ML-DSA and inside the CS-17/18/19/20 key schedules.** CS-20's claimed signature-scheme independence is at the level of hard problems, not primitives.

### 32.3 Pinning the analyzed bytes

An analysis of "AQS" is worthless if nobody can say which AQS. [`tools/aqs_submission_manifest.py`](../tools/aqs_submission_manifest.py) records a SHA-256 digest of every specification, vector file, implementation source file and the independent reference generator, grouped by the role each plays, plus a single `submission_digest` over the whole set.

```
python tools/aqs_submission_manifest.py --out docs/analysis/aqs-analysis-manifest-v1.0.json
python tools/aqs_submission_manifest.py --verify docs/analysis/aqs-analysis-manifest-v1.0.json
```

`--verify` fails on any file that changed, went missing, **or appeared after the manifest was written** — the last because a submission set with an extra unlisted source file is no longer the set that was submitted. Verification lives in the Python tool rather than the .NET validation suite because `tools/Run-LinuxValidation.sh` copies only `src` and `tests` into its working directory, so a docs-hashing test group would fail on Linux for reasons that have nothing to do with the code.

The manifest's own `note` field states what it is not: *"This manifest attests only to which bytes were submitted. It is not a review, a proof, a certification, or evidence that any analysis has been performed."*

### 32.4 Two corrections the submission forced

Writing claims precisely enough for an outsider to attack surfaced two places where this guide and the specifications had been imprecise:

1. **The continuity binder.** A draft of the submission asked whether omitting the HQC public key from the chain binder was "an oversight with consequences". Checking `AqsCs20KeySchedule.ChainBinder` showed it binds `chainId`, the index, the ML-KEM encapsulation key, the X448 public key, **the HQC public key** and the PSK identity. The draft claim was simply false and was replaced with the accurate coverage list and a sounder question — whether the binder's position *inside* the offer that the transcript later commits to is the right ordering.

2. **The record nonce is random.** The submission originally described M3 as bounding "(key, nonce) pairs", which reads as though nonces were counter-derived. They are not: `SealWithKeys` draws a fresh 96-bit nonce from the CSPRNG for every record. That makes M3 a birthday bound rather than a counter bound, and it interacts with the ratchet in a way worth stating: since the traffic key ratchets every 2¹⁶ records, **no single AEAD key ever sees more than 2¹⁶ random nonces**, not 2³². The submission now states this and asks whether the caps are consequently conservative, correct, or beside the point.

Neither was a code defect. Both were documentation that would have sent an analyst down a wrong path, which is exactly the failure mode a submission package exists to prevent.

### 32.5 What it changes about the score

**Nothing yet. AAMS stays 5/10.**

A submission package is not an analysis, and preparing one is not evidence that anyone will perform one. What it changes is the cost of the next step: an analyst can verify the artifact set with one command, read seven precisely stated claims with their current basis, and know which assumptions are granted and which questions matter most. The score moves when someone outside this repository answers them — and not before.

---

## 33. AQS-CS-21: three signature schemes, and an optimization that is not free everywhere

CS-21 answers a gap the CS-17…CS-20 lineup left open. CS-17 and CS-20 have **key-establishment** diversity (ML-KEM plus HQC). CS-19 has an **authentication** margin (composite ML-DSA with ECDSA). No profile had both. CS-21 does: CS-17's two KEMs and X448, authenticated by the composite `MLDSA87-ECDSA-P384-SHA512` **and** `SLH-DSA-SHA2-256f`, all three mandatory.

See [`AQS-CS-21-Specification.md`](AQS-CS-21-Specification.md) for the normative detail.

### 33.1 The parameter-set choice, and the honest caveat

FIPS 205 Table 2 gives SHA2-256f and SHAKE-256f identical public keys (64 B), identical signatures (49,856 B) and identical security category (5). The choice is free on size and strength, so it was made on two other grounds:

| | SHAKE-256f | SHA2-256f |
| --- | ---: | ---: |
| Sign, platform backend (OpenSSL 3.5.3) | 85.51 ms | **37.34 ms** |
| Sign, BouncyCastle adapter | 93.00 ms | **98.16 ms** |

x86 SHA-NI accelerates SHA-256; nothing accelerates Keccak. On the platform backend that makes the **whole CS-21 handshake 2.25× faster than CS-20's** — 77.44 ms against 174.22 ms — *while CS-21 does strictly more work*, since it adds a composite signature on top.

**On the BouncyCastle fallback the gain disappears and slightly reverses: 0.95×.** That adapter's managed SHA-256 does not use SHA-NI. So the speed claim belongs to the backend, not to the profile, and the specification says so rather than quoting the flattering number alone. This was caught by running the benchmark on both engines; the Windows run alone would have suggested the optimization was worthless, and the Linux run alone would have suggested it was unconditional.

The second ground is independence. The gate-6 submission records that Keccak sits inside SLH-DSA, ML-KEM, ML-DSA **and** the key schedule, so CS-20's "two unrelated problems" claim held at the level of hard problems but not of primitives. SHA2-256f moves the hash-based signature off that shared permutation, which is the entire reason for carrying a hash-based signature at all.

### 33.2 Identity, and refusal in both directions

A CS-21 identity is the CS-20 pair encoding with a composite SPKI in place of the bare one: `uint32 len ‖ compositeSpki(2710) ‖ uint32 len ‖ slhDsaPublicKey(64)` = 2,782 bytes, bound whole into the transcript and the chain identifier.

Two refusals are asserted, and the second was found by a test failure rather than by design:

- A CS-21 server refuses a CS-17 offer, and `AqsCs21Identity.Validate` refuses a bare ML-DSA-87 SPKI, so there is no lattice-only identity to present.
- **A CS-17 client refuses a CS-21 identity**, because a composite SPKI does not parse as a bare ML-DSA-87 key. This surfaced when the downgrade test fed a CS-21 identity to `AqsSessionBootstrap.StartClient` and `MLDsa.ImportSubjectPublicKeyInfo` threw on OID 1.3.6.1.5.5.7.6.49. The behavior was correct; the test was wrong. It now asserts the refusal explicitly and uses genuine bare ML-DSA keys for the CS-17 side.

### 33.3 Variable-length signatures, again

CS-21 inherits CS-19's problem: composite signatures are 4,729–4,731 bytes because the ECDSA half is DER encoded. The response therefore carries `uint16 len(compositeSig)` ahead of it. The CS-20-derived code initially kept CS-20's fixed-size parse and a doc comment asserting "there is nothing variable to length-prefix" — which was false the moment the profile took a composite. Both were corrected, and the handshake test now reads the prefix and checks it against the measured length rather than asserting a single expected total.

### 33.4 Cost, plainly

| | CS-17 (default) | CS-20 | CS-21 |
| --- | ---: | ---: | ---: |
| Handshake, platform backend | ~5 ms | 174.22 ms | 77.44 ms |
| Response | 20,685 B | 70,541 B | 70,645 B |
| Identity | 2,614 B | 2,686 B | 2,782 B |
| Third-party dependency | BouncyCastle | BouncyCastle | BouncyCastle |
| Evaluation-only APIs | `MLKem`/`MLDsa` SPKI and PKCS#8 import/export members (SYSLIB5006) | those, plus `SlhDsa` (type) | those, plus `SlhDsa` and `CompositeMLDsa` (types) |

*Corrected 2026-12-26.* This row previously gave CS-17 as "none". The `MLKem` and `MLDsa` **types** are stable, but every key import/export member that reads or writes SPKI, PKCS#8 or PEM is evaluation-only. Removing the suppressions from CS-17 and CS-18 and rebuilding raises SYSLIB5006, which is how this was confirmed. `SlhDsa` and `CompositeMLDsa` are evaluation-only at type level.

### 33.5 What it changes about the score

**Nothing. AAMS stays 5/10.**

CS-21 is the strongest profile the family can express today, and that is a statement about composition, not about assurance. It adds a third signature scheme and therefore a third body of implementation surface in which a defect can hide; it depends on two evaluation-only APIs and one pre-standard primitive; and `AqsKeyControl` still has no composite or SLH-DSA key support, so its key material is caller-managed. It remains opt-in, and `DefaultNewSessionProfile` stays `AQS-CS-17` — for the reason given in §32 and restated here: a KEM break is retroactive, a signature break is not, and CS-17 already carries the KEM diversity that protects against the retroactive case.

## 34. Re-assessment, 2026-12-26: compliance across CS-2 to CS-21, the default, and what could surpass it

### 34.1 Sources, and one that could not be confirmed

The assessment uses CIRG's November 30, 2026 recommendations (Section 16), NIST IR 8547 (classical public-key algorithms deprecated after 2030 and disallowed after 2035, earlier for high-risk federal systems), FIPS 203/204/205, and NSA's December 2026 advisory. Secondary reports describe a **NIST statement of December 3, 2026** that reaffirms ML-KEM and ML-DSA after reviewing the lattice findings, and promises "a revised and more aggressive deprecation timeline". **That statement could not be found on nist.gov when this section was written, so it is treated as unconfirmed.** If it is accurate it changes nothing below: it supports the two primitives every profile from CS-11 onward uses, and a shorter timeline affects only the classical components (P-256, X448, ECDSA-P384), which the hybrids carry as a fallback alone.

### 34.2 Seven criteria

1. ML-KEM at the highest category (FIPS 203; CIRG "highest level each application can support")
2. ML-DSA-87 mutual authentication (FIPS 204)
3. Forward secrecy against long-term key theft
4. A classical hybrid component (transition hedge; SP 800-227 / SP 800-56C-shaped combiner)
5. KEM diversity across mathematical foundations (CIRG)
6. Authentication diversity across mathematical foundations (CIRG)
7. Every primitive NIST-approved and on a provider that can be validated

| Profile | Key establishment | Authentication | 1 | 2 | 3 | 4 | 5 | 6 | 7 | Score |
| --- | --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| CS-2 | caller-supplied secret | none | – | – | – | – | – | – | ✓ | n/a, records only |
| CS-3, CS-4 | ML-KEM-768 + P-256, static server key | none | ½ | – | – | ✓ | – | – | ✓ | 2.5 |
| CS-5 | same | ML-DSA-65, server only | ½ | ½ | – | ✓ | – | – | ✓ | 3 |
| CS-6 to CS-9 | same | ML-DSA-65, mutual | ½ | ½ | – | ✓ | – | – | ✓ | 3 |
| CS-10 | not defined in this repository | | | | | | | | | — |
| CS-11 to CS-13 | ML-KEM-1024 + P-256, static | ML-DSA-87 | ✓ | ✓ | – | ✓ | – | – | ✓ | 4 |
| CS-14 | ephemeral ML-KEM-1024 + P-256, plain HKDF | ML-DSA-87 | ✓ | ✓ | ✓ | ✓ | – | – | ✓ | **5** |
| CS-15, CS-16 | CS-14 + chain (CS-16: dual-PRF, commitment, limits) | ML-DSA-87 | ✓ | ✓ | ✓ | ✓ | – | – | ✓ | **5** |
| **CS-17** | ML-KEM-1024 + HQC-256 + X448, KMAC256 | ML-DSA-87 | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✗ | **5** |
| CS-18 | CS-16 with SHA3-512 / KMAC256 | ML-DSA-87 | ✓ | ✓ | ✓ | ✓ | – | – | ✓ | **5** |
| CS-19 | CS-18 | composite ML-DSA-87 + ECDSA-P384 | ✓ | ✓ | ✓ | ✓ | – | – | ½ | 4.5 |
| CS-20 | CS-17 | ML-DSA-87 + SLH-DSA-SHAKE-256f | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | **6** |
| CS-21 | CS-17 | composite + SLH-DSA-SHA2-256f | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | **6** |

How some cells were scored:

- CS-3 to CS-9 get half marks on criteria 1 and 2 because ML-KEM-768 and ML-DSA-65 are below the highest category.
- CS-19 gets a half mark on criterion 7 because composite ML-DSA is an IETF draft, not a NIST-approved scheme, and `CompositeMLDsa` is evaluation-only. Its ECDSA half also falls to Shor, so it does not satisfy criterion 6.
- CS-17, CS-20 and CS-21 fail criterion 7 on three counts:
  - HQC is not yet a published FIPS.
  - X448 is not an approved SP 800-56A key-agreement scheme. A hybrid may carry it beside an approved component, so this is not disqualifying on its own.
  - BouncyCastle is not a validated module.

**Most compliant: CS-20 and CS-21 (6/7).** They are the only profiles that meet both CIRG diversity recommendations. Judged only against NIST-approved primitives, CS-18 is the cleanest. CS-14 is the closest literal match to SP 800-56C.

### 34.3 Why CS-17 is still the default

CS-17 is neither the most compliant profile nor the strongest; CS-21 is ahead on both. It is the strongest profile that can run as a default, for three measured reasons:

1. **It hedges the only retroactive risk.** A KEM break decrypts traffic already recorded. A signature break cannot forge a session that has completed. CS-17 is the cheapest profile with two unrelated hard problems under confidentiality.
2. **It is the fastest profile in the family**, at 3.757 ms on the reference host. The BouncyCastle dependency is what makes it fast: X448 costs 0.550 ms per handshake against ~2.9 ms for CNG P-256, and that more than pays for HQC-256 ([benchmark results](AQS-Benchmark-Results.md), CS-18 P-256 profile).
3. **It runs on stock hosts.** CS-20 and CS-21 cost 50–55× more on Windows (CS-21: 208.6 ms, against the CS-17 medians of Section 35; 42× against the slower CS-17 run of Section 30), add 49,856 bytes, and fail closed wherever there is no platform SLH-DSA backend, which includes stock Windows.

CS-17's open criterion is 6: a lattice break would allow impersonation in *new* sessions, though not decryption of old ones.

### 34.4 Dependency-free is the expensive goal, and the chain is a free hedge

Two findings from this round change how CS-18 should be read:

- **Dropping BouncyCastle costs speed as well as diversity.** CS-18 cannot use X448, because .NET 10 ships no Montgomery or Edwards curve, and `nistP256` is the fastest BCL curve at or above 256-bit strength. Reusing the CNG wrapper objects recovers nothing (B/A = 1.00 across five runs). CS-18 therefore stays at about 1.6× CS-17's latency, and that gap cannot be closed.
- **The continuity chain and PSK already hedge a total ML-KEM break.** CS-18's extract input is `ss_kem ‖ ss_p256 ‖ psk ‖ chain`. `chain` is zero only at first contact and is derived from earlier handshakes' ephemeral secrets, and a peer that has a chain refuses chain-less offers ([AqsCs18.cs](../src/System.Aqs.Cipher/AqsCs18.cs)). With a PSK provisioned at enrollment, every handshake, the first included, needs more than an ML-KEM break. The cost is operational: the PSK must be distributed. **Where dependency-freedom is a hard requirement, the recommended setup is CS-18 with an enrollment PSK and continuity enabled.**

A managed FIPS 205 engine was also built to test a dependency-free profile with a hash-based signature. It is correct and verified against two independent implementations, but it signs in 132 ms on Windows, slower than BouncyCastle, so that profile was not built ([benchmark results](AQS-Benchmark-Results.md), managed FIPS 205 engine).

### 34.5 What could surpass CS-17, and a proposed CS-22

> **Superseded by Section 35.** This is the design as proposed on 2026-12-26, kept as the record of the reasoning. The profile that was built keeps ML-DSA-87 ("variant B"), because dropping it trades criterion 2 for criterion 6. Its measured costs are in Section 35.3.

On security, CS-21 already surpasses CS-17. A successor *default* therefore has to meet criterion 6 without SLH-DSA's cost. Criterion 7 cannot be met by any design that carries KEM diversity until HQC is a FIPS standard with a validated provider.

**Proposed AQS-CS-22: KEM-authenticated CS-17. Design only; not built and not measured.** It follows the published KEMTLS line (Schwabe, Stebila and Wiggers) and the KK pattern of PQNoise (Angel et al.). AQS peers already pin each other's keys before the handshake, which removes the extra round trip KEM authentication usually needs.

- **Confidentiality:** CS-17 unchanged. Ephemeral ML-KEM-1024, HQC-256 and X448, plus the PSK and the chain.
- **Authentication:** each peer has pinned static ML-KEM-1024 and HQC-256 keys. Each side encapsulates to the other's static keys. All static shared secrets enter the dual-PRF extract, and key confirmation must succeed before application data is accepted. An impostor cannot derive the session key without breaking both lattices and codes, which meets criterion 6 without a 49,856-byte signature.
- **ML-DSA-87 is removed** from the handshake. It would add a second lattice assumption, not a new foundation.
- **Resumption:** a reconnection authenticates through the chain and PSK, with fresh ephemeral KEMs and no static-key operations (the TLS 1.3 PSK-DHE model).

Projection from measured component costs, **not a measurement**:

| | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Handshake | 3.757 ms | ~4.6 ms or more | ~2.4 ms |
| Extra bytes over CS-17 | — | ~+23 KB | ~0 |

The full figure removes two ML-DSA-87 signs, two verifies and the SPKI imports (~1.3 ms). It adds two static HQC-256 encapsulate/decapsulate pairs (0.430 + 0.645 ms each, from the CS-17 specification) plus two ML-KEM pairs, which were not measured. The size figure is 2 × (1,568 + ~14,421) − 2 × 4,627 bytes. **Expect a full handshake slightly slower than CS-17 and a resumed one faster.** Recent projections in this program have been wrong in both directions, so none of these figures should be used until the profile is measured.

Costs accepted with CS-22:

- **No non-repudiation.** No signed transcript exists for a third party to check.
- **Long-lived HQC keys.** Each static HQC key is decapsulated many times. HQC has a published history of timing attacks on decoding, and BouncyCastle's constant-time behavior has not been assessed. Ephemeral-only use avoids this exposure; static use reintroduces it.
- **Key distribution.** Static HQC public keys (7,237 B) must be provisioned and pinned. `AqsKeyControl` is algorithm-agnostic: it versions and custodies key material of any kind but has no algorithm-specific support, for ML-DSA as much as for HQC, so the caller must persist and pin these keys.
- **No gate evidence.** A different authentication model needs its own independent analysis, so CS-22 starts with no gate-6 evidence.

### 34.6 Score

**Nothing in this round changes the score. AAMS stays 5/10**, and `DefaultNewSessionProfile` stays `AQS-CS-17`.

## 35. AQS-CS-22: KEM-authenticated CS-17, with resumption

Specification: [AQS-CS-22-Specification.md](AQS-CS-22-Specification.md). Code: [AqsCs22.cs](../src/System.Aqs.Cipher/AqsCs22.cs). Vectors: [aqs-cs22-v1.0.json](vectors/aqs-cs22-v1.0.json). Checks: [AqsCs22Checks.cs](../tests/System.Aqs.Cipher.Tests/AqsCs22Checks.cs).

### 35.1 What was built, and why it differs from Section 34.5

Section 34.5 proposed dropping ML-DSA-87. Scoring that design showed it **trades criterion 2 for criterion 6** and stays at 5/7, so the profile was built as "variant B", which keeps ML-DSA-87:

- **Full mode.** CS-17's ephemeral exchange is unchanged. Each peer also has a pinned static ML-KEM-1024 key and a static HQC-256 key, and each side encapsulates to the other's two static keys. Both ML-DSA-87 signatures stay. All four static secrets enter the extract, so the IKM grows from 184 to 312 bytes. To impersonate a peer, an attacker must forge ML-DSA-87 **and** break the static ML-KEM-1024 key **and** the static HQC-256 key, so authentication now rests on lattices **and** codes. Full mode scores **6/7**, like CS-20 and CS-21. It fails only criterion 7, because of HQC and BouncyCastle.
- **Resumed mode.** A peer pair with a continuity chain may skip every public-key authentication operation. The ephemeral ML-KEM-1024, HQC-256 and X448 exchange still runs, so confidentiality and forward secrecy are unchanged. Authentication is by the chain binder and key confirmation, plus the PSK if one is configured. A server refuses resumption after `maximumResumptions` in a row (default 32).
- **Gated static decapsulation.** Neither side decapsulates under a static key until the peer's ML-DSA-87 signature has verified. This keeps the chosen-ciphertext oracle used by published HQC timing attacks away from long-lived keys, for any attacker who cannot forge ML-DSA-87. On the server this means static decapsulation and key derivation move from `Respond` to `Accept`.

### 35.2 Usage

```csharp
// Once per peer: static KEM keys beside the existing ML-DSA-87 key. Persist ExportKemPrivateKeys() encrypted.
using var serverId = AqsCs22PrivateIdentity.Generate(serverMldsa87);
using var clientId = AqsCs22PrivateIdentity.Generate(clientMldsa87);
// Each side pins the other's serverId.PublicIdentity / clientId.PublicIdentity (11,431 bytes).

// Full handshake (required on first contact, and after maximumResumptions resumed ones).
using var client = AqsCs22ClientHandshake.Start(serverPublicIdentity, clientId.PublicIdentity, ctx, clientChain);
using var server = AqsCs22ServerHandshake.Respond(serverId, clientPublicIdentity, client.Offer, ctx, serverChain);
using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientId);
using var accepted = server.Accept(proof, replayStore);
using var session = client.Complete(accepted.ServerConfirmation);

// Resumed handshake: same calls, mode Resumed, no client private identity.
using var again = AqsCs22ClientHandshake.Start(serverPublicIdentity, clientId.PublicIdentity, ctx2, clientChain,
    mode: AqsCs22HandshakeMode.Resumed);
// ...Respond(...) as above; then again.VerifyServerAndCreateClientProof(response, null)
```

If the server refuses a resumed offer (because the limit was reached or the chain is out of step), the client starts again in full mode. Profiles are never negotiated, so a CS-22 server refuses a CS-17 offer.

### 35.3 Measured cost

The same build ran three times on each platform, n = 60 per run, with CS-17 and both CS-22 modes interleaved ([benchmark results](AQS-Benchmark-Results.md)):

| | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Bytes on the wire | 29,601 | 61,589 | 24,984 |
| Windows median (ms) | 4.12–4.18 | 6.24–6.85 | 2.70–2.83 |
| Windows ratio to CS-17 | 1 | 1.51–1.64 | 0.66–0.68 |
| Linux, OpenSSL 3.5.3 (ms) | 3.85–4.18 | 6.49–6.62 | 2.18–2.38 |
| Linux ratio to CS-17 | 1 | 1.58–1.68 | 0.56–0.58 |

The projection was about 5.9 ms for full mode and 2.4 ms for resumed mode, with +31,978 B. The measured overhead is +31,988 B. At one full handshake per 32 resumed ones, the average is about 0.65× CS-17's time.

### 35.4 A record-layer finding in CS-17 to CS-21

Building CS-22's record vector exposed a defect in the existing profiles. **CS-17, CS-18, CS-19, CS-20 and CS-21 sessions construct their record layer with profile marker 16** (`new AqsCipher(16)`), so their records use CS-16's HMAC-SHA-2 extract, expansion and commitment. The CS-17 specification (Section 5, "Record layer") makes the KMAC256 construction normative. That construction, selected by `_useKmac` in [AqsAlgorithms.cs](../src/System.Aqs.Cipher/AqsAlgorithms.cs), is reached only when the record marker is 17 or above, and no CS-17 to CS-21 session ever passes one. A CS-17 frame confirms it: its inner record marker byte is 16, and a test now records that.

- **Impact:** CS-16's record layer is itself sound, so confidentiality and integrity are not broken. The defect is spec non-conformance. CS-17 to CS-21 do not meet "no SHA-2 above the AEAD" (CS-17 P24) at the record layer, and Sections 26 to 34 overstated this for those profiles.
- **Why it was missed:** no profile from CS-17 onward had a record vector, and C#-to-C# round trips agree with themselves whatever construction both sides use.
- **Status:** not changed. Fixing it changes CS-17's record wire behavior, which would break the default profile's compatibility, so that needs a decision. The options are (a) a CS-17 v1.1 with marker 17 and a record vector, or (b) correcting the CS-17 to CS-21 specifications to say "CS-16 record layer". **CS-22 uses marker 22**, so its records really are KMAC256. That is pinned by a frame the Python reference seals and a C# session opens.

### 35.5 Can CS-22 be the default?

**Not yet.** The case for it is one more compliance criterion than CS-17 in full mode, and a resumed mode that is faster than CS-17. The case against it:

1. It is a new authentication composition with no external analysis. That is the same gate-6 gap every profile has, but it is wider here, because the authentication model changed.
2. Resumed mode weakens authentication to chain secrecy: stolen chain state is enough to impersonate a peer until the next full handshake. In CS-17, stolen chain state alone is not enough.
3. Full mode costs 1.5–1.7× CS-17's time and twice the bytes.
4. It provisions and pins 11,431-byte identities with new long-lived HQC keys, whose decapsulation has not been assessed for constant-time behavior.

**Recommendation:** keep `DefaultNewSessionProfile = "AQS-CS-17"`. Offer CS-22 as the opt-in profile for deployments that want authentication diversity, with resumption enabled only where chain state is encrypted at rest. Revisit the default after an external review of CS-22's Sections 4 to 6.

### 35.6 Score

**AAMS stays 5/10.** CS-22 adds evidence at the levels the repository can reach: an independent reference, record-layer vectors, and mutation-checked negative tests. Level 6 needs independent analysis, which this round does not supply.

## 36. Production-readiness assessment of AQS-CS-22, 2026-12-28

**Verdict: not production-ready.** CS-22 is a research profile with good repository evidence and no external evidence. Nothing in this section should be read as a recommendation to deploy it, or to describe it as a new algorithm. CS-22 is a handshake protocol composed of NIST-standardized primitives plus HQC. It makes no claim of resistance to a superintelligent adversary, or to any adversary beyond the hardness assumptions in Section 36.1.

### 36.1 Security

**What it rests on.**
- Confidentiality needs an attacker to break ML-KEM-1024 (module lattices), HQC-256 (quasi-cyclic codes) **and** X448 (the elliptic-curve discrete log), or to steal the endpoint state.
- In full mode, impersonation needs an ML-DSA-87 forgery **and** a break of both static KEM keys.
- In resumed mode, impersonation needs the continuity chain value (and the PSK, if one is configured).

**Evidence for it, all produced inside this repository:**
- The encodings, schedule and record layer agree with a Python reference written independently of the C#.
- The test suite checks downgrade, mode-flip, tampering, replay and resumption-limit refusals.
- The P26 impersonation test has a control run.
- Mutation tests show the suite fails when the schedule or the chain guard is removed.
- About 61,000 fuzzed inputs (five seeds) produced no accepted mutation and no unexpected exception type.

**Open, and only partly reducible by this project:**

1. **No proof and no external review** of the composition: static-KEM authentication beside signatures, gated decapsulation, chain-authenticated resumption, and the dual-PRF combiner. This is the decisive blocker.
2. **Resumed mode reduces authentication to chain secrecy**, which is weaker than CS-17 (spec §2.2 item 2).
3. **HQC-256 is the round-4 submission**, run through a non-validated library. HQC decapsulation has not been assessed for constant-time behavior, and CS-22 now keeps HQC keys for the long term.
4. **There is no validated module path.** BouncyCastle 2.7.0 is not FIPS 140-3 validated. The .NET ML-DSA SPKI import and export used here are evaluation-only (SYSLIB5006, six uses in [AqsCs22.cs](../src/System.Aqs.Cipher/AqsCs22.cs)).
5. **Pre-authentication work.** An unauthenticated client's 24,910-byte full offer makes the server do two static encapsulations plus CS-17's work, and the reply is 36,679 bytes (1.47× the offer). Over a datagram transport this is mild amplification; rate-limit before `Respond`.

### 36.2 Performance

Measured; full figures are in the [benchmark results](AQS-Benchmark-Results.md).

| | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Handshake, ratio to CS-17 (Windows / Linux, six runs each) | 1 | 1.51–1.70 / 1.58–1.72 | 0.66–0.69 / 0.56–0.59 |
| Handshake bytes | 29,601 | 61,589 | 24,984 |
| Record seal+open, 64 B | 11.3–11.7 µs | 13.5–14.5 µs (1.19–1.25×) | same as full |
| Record seal+open, 16 KB | 57.7–59.2 µs | 101.6–104.5 µs (1.75–1.77×) | same as full |

The record cost is new information. CS-22's KMAC256 commitment hashes the whole ciphertext with SHA-3, which has no hardware support on these hosts, while the HMAC-SHA-256 layer that CS-17 actually runs uses SHA-NI. Bulk throughput at 16 KB is therefore about 158 MB/s for CS-22 against about 280 MB/s for CS-17.

**This bears directly on the CS-17 record-layer decision (Section 35.4).** Bringing CS-17 into conformance with its specification would slow its bulk records by the same ratio. The likely fix for both is a commitment that does not grow with the message, such as a CTX-style tag over the key, nonce, AAD and AEAD tag (Chan and Rogaway, 2022). That is a new profile and needs its own analysis; it is recorded as a candidate, not implemented.

### 36.3 Reliability

Found and fixed in CS-22 this round:

| Finding | How found | Effect before the fix | Fix |
| --- | --- | --- | --- |
| **Chain divergence under overlapping handshakes.** Two concurrent handshakes for one peer pair that finished in different orders on the two sides left different chain values. | A new overlap test | The pair was **permanently locked out**: later full and resumed handshakes were all refused, and only re-enrollment recovered. This was fail-closed (an availability failure, not a security one), but a reconnect race would trigger it. | Optimistic concurrency. Each side records the chain version when it reads the chain and commits only if it is unchanged, so the server confirms at most one overlapping handshake. Mutation-checked. |
| `AqsCs22PrivateIdentity.Import` threw `OverflowException` for a length field ≥ 2³¹. | Fuzzer | A corrupted key file crashed callers that catch `CryptographicException` | Lengths are compared as `uint` before narrowing |
| `Decrypt` threw `InvalidOperationException` when the unauthenticated frame-type byte said "control". | Fuzzer | An on-path attacker could raise an exception type that callers do not expect | Now `CryptographicException` |

**Ported to earlier profiles (2026-12-28, no wire change):**
- The chain-commit guard, in CS-15 to CS-21, the default CS-17 included. Overlap tests for CS-17 and CS-18 are in [AqsChainConcurrencyChecks.cs](../tests/System.Aqs.Cipher.Tests/AqsChainConcurrencyChecks.cs), and CS-17's fails when the guard is removed.
- The `Decrypt` exception type, in CS-13 to CS-21. A control-type frame passed to `Decrypt` is now refused with `CryptographicException`. This is a behavior change for callers that caught `InvalidOperationException`.

The project now has a [security policy](../SECURITY.md) and a [threat model](AQS-Threat-Model.md).

**Concurrency confirmed:** 16 parallel clients against one shared server identity (ML-DSA, ML-KEM and HQC keys), each running a full handshake and then two resumed ones. All sessions agree and every challenge is consumed once.

**Missing for production:**
- A durable, distributed replay store. Only the `IAqsCs7ReplayStore` interface and an in-memory test implementation exist.
- Durable, encrypted chain storage with crash-consistent commits.
- Static-key rotation, revocation and trust bootstrap beyond pinning.
- Long-run soak tests, resource limits and an operational runbook.
- A second, independent implementation for interoperability. The Python reference covers only the deterministic parts.

### 36.4 Path to production, in order

1. **Publish for review.** (Standalone repository prepared 2026-12-28: this one.) Put the library in its own public repository: the code, specifications, vectors and reference, without the unrelated projects and personal files of the private repository it came from. Put a threat model and specific review questions at the front (Section 36.5).
2. **Decide the CS-17 record layer**, with the cost data above, and port the chain guard and the `Decrypt` fix to CS-15 to CS-21.
3. **Obtain an external review** of the CS-22 authentication argument, ideally with a symbolic model (Tamarin or ProVerif) of full and resumed modes, including the resumption limit.
4. **Wait for the HQC FIPS standard**, then re-issue the profile with the standard's encodings and new vectors.
5. **Move to validated modules**: a FIPS 140-3 provider for ML-KEM and ML-DSA, and a validated HQC when one exists.
6. **Build the operational pieces** listed in Section 36.3.

Until steps 1 to 3 are done, CS-22's appropriate uses are research, interoperability experiments and review.

### 36.5 Questions for reviewers

1. Does full mode give mutual authentication if **either** ML-DSA-87 or **both** static KEMs hold, and under which model (implicit authentication with key confirmation)?
2. Is resumed mode's authentication (chain binder plus key confirmation, with a bounded resumption count) sound, and what is the right bound?
3. Does gating static decapsulation behind signature verification remove the chosen-ciphertext exposure of long-lived HQC keys against unauthenticated attackers, as intended?
4. Is the 312-byte dual-PRF extract a sound combiner when four of its inputs are zero in resumed mode, given that the mode is bound in the transcript?
5. Is a whole-body KMAC256 commitment necessary, or does a CTX-style constant-size commitment over AES-256-GCM-SIV give the same committing property?

### 36.6 Score

**AAMS stays 5/10.** This round strengthened the evidence at levels the repository can reach: fuzzing, concurrency, reliability fixes and record-cost data. Level 6 needs the external review in step 3.
