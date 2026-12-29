# AQS: Advanced Quantum-Safe Cryptography, research plan

**Status:** Local research concept, draft 0.40; AQS-CS-17 two-foundation hybrid implemented (default for new sessions), with AQS-CS-18 and AQS-CS-19 as the dependency-free line, AQS-CS-20 and AQS-CS-21 closing post-quantum authentication diversity with SLH-DSA, and AQS-CS-22 (KEM-authenticated, with resumption) implemented as the opt-in low-cost route to the same; not production-ready, proven, compliant, or standards-track  
**Date:** 2026-12-28  
**Scope:** the AQS protocol family. AQS began as the cryptography research track of a larger, private project. That project's code is not in this repository, and this public edition omits observations about it. Sections 3–6 and parts of later sections still describe integration targets in general terms (a storage engine and a network protocol).  
**Handling:** This document is stored locally. Public sources were consulted at the user's request; no project content was shared externally.

## 1. Purpose and claims boundary

**Current implementation pointer:** AQS-CS-15 is the latest research suite and the default for new sessions (Section 38). It keeps CS-14's ephemeral ML-KEM-1024 and P-256 handshake and adds a continuity chain: 32 bytes of per-peer state mixed into the HKDF-SHA-512 combiner, so secrecy accumulates across handshakes. The optional pre-shared key, the exporter, CS-13's healing key updates and the HMAC-SHA-256 commitment are retained. It is a protocol revision, not new cipher mathematics.

Historical CS-5/CS-6 pointers are superseded by CS-7 protocol assurance and this CS-8 implementation update at the end of this document.

This note develops AQS-256 (Advanced Quantum-Safe 256) as an advanced post-quantum and post-superintelligence-oriented cryptographic profile, aimed at hardening systems against AI-assisted attacks. It combines standard cryptographic components with key-custody, misuse-resistance, and assurance requirements. It is a profile and research program, not a newly designed cipher primitive. “256” identifies the symmetric key-size target; it does not claim 256-bit post-quantum security. The concept takes inspiration from the supplied account of DJB-era engineering themes: simple interfaces, careful implementation, independent review, hybrid protection, and skepticism toward claims of perfection. The supplied account is inspiration, not a verified technical or historical source.

**Terminology:** “Advanced Quantum-Safe Cryptography” (AQS) is the name of this project and its protocol family. The name is not a claim of proven post-quantum security. AQS-256 is the umbrella proposed profile and standards work item. `AQS-MOSAIC-v1` is a post-quantum hybrid session/key-schedule research candidate within that work; it is not a second cipher. `AQS-CS-x` is the Crypto Strength profile series name; its suffix is a format/profile version, not a measured security strength. `AQS-CS-2` is the historical record-layer candidate reused by later profiles; CS-9 is the current optimized implementation profile. `System.Aqs.Cipher` is the single-library implementation target. Neither the profile nor library is finalized or deployable. The earlier `SIV-256` and one-time-pad/information-theoretic sketches are historical research proposals, not components of the current AQS-256 design.

No cipher, protocol, product, or AI model can be credibly described as impossible to hack. “Post-superintelligence cryptography” has no accepted security definition or measurable assurance level, so AQS-256 treats that phrase as a research aspiration rather than a guarantee. The useful goal is to state precise attacker capabilities, make the design fail closed under stated policies, reduce implementation and operational attack surface, and gather independent evidence before deployment.

AI does not by itself change the mathematical security of AES, ChaCha, or a KEM. It can make existing attacks cheaper and faster by finding coding mistakes, generating exploit variants, searching configurations, phishing operators, and automating access to exposed systems. A sound response therefore combines standard cryptography with implementation hardening, key isolation, protocol checks, patching, monitoring, and recovery.

This is a proposal, not a production specification. It does not introduce a new block cipher, stream cipher, hash function, signature, or KEM. Any later implementation should use established primitives and a reviewed composition. No novelty, patentability, PQ certification, immunity to AI-assisted attacks, or security proof is claimed here.

## 2. Origin

AQS started from a review of the cryptography in an existing product: storage encryption, key wrapping and a network handshake. That review is not part of this public edition. The lessons it produced are stated as general requirements in the rest of this plan:

- a deployment that requires post-quantum protection must fail closed, never fall back silently to a classical-only handshake, and must expose the suite actually selected;
- distinct algorithm versions (for example round-three Kyber768 and FIPS 203 ML-KEM-768) need distinct identifiers;
- development keys must never be a production fallback;
- nonce budgets, metadata binding and rollback behavior must be specified for stored data.

## 3. Threat model for AI-assisted attackers

The design should assume an attacker may:

1. Record, replay, reorder, truncate, and modify network traffic, and attempt downgrade or cross-session confusion.
2. Submit malformed frames, keys, ciphertexts, metadata, and high-volume requests to trigger parser bugs, resource exhaustion, or error oracles.
3. Use AI tools to search source and binaries for memory-safety issues, nonce reuse, weak configuration, secret leakage, and exploitable control-flow paths.
4. Steal credentials or configuration through phishing, dependency compromise, build-system access, logs, backups, or operator mistakes.
5. Obtain a quantum computer capable of attacking classical public-key key agreement or signatures, while still facing the stated symmetric-key and KEM assumptions.
6. Compromise an endpoint or obtain plaintext after decryption. Encryption cannot protect data from a fully compromised authorized endpoint.

The design does not assume that an AI can magically recover a uniformly random high-entropy key from ciphertext. It does assume AI can help find the ordinary defects that make such a key irrelevant: weak bootstrap secrets, fallback, key reuse, unbounded parsing, side channels, outdated dependencies, or plaintext exposure.

## 4. Research concept: AQS-MOSAIC-v1 hybrid session profile

`AQS-MOSAIC-v1` is a research-only **hybrid session and key-schedule candidate** within the broader AQS-256 profile. It is not a proposed cipher or a finalized protocol. The research goal is to bind authenticated negotiation and transcript-derived keys to the AQS suite policy. Storage formats, storage epochs, and migration rules remain separately specified AQS-256 components. The library must implement only the final, reviewed construction.

### 4.1 Hybrid key establishment with an explicit policy

For an AQS-256 session profile that requires post-quantum confidentiality, combine an ephemeral classical key agreement with a standardized PQ KEM. The final self-contained `System.Aqs.Cipher` library must implement the selected KEM internally; existing product code is a baseline for review, not a runtime dependency of the AQS library. The exact suite must identify the classical group, KEM variant, KDF, AEAD, tag size, signature/authentication method, and wire encoding.

The endpoint policy must distinguish at least:

- `classical-allowed`: a classical-only suite may be used where the operator explicitly permits it.
- `hybrid-required`: the handshake aborts unless both peers complete the configured classical-plus-PQ suite.
- `suite-pinned`: only an explicitly configured suite identifier is accepted.

The client offer, server selection, protocol version, KEM ID, key shares, nonces, peer identities, and relevant capability bits must be in one canonical handshake transcript. The selected suite and transcript must be authenticated, and each peer must confirm possession of the resulting traffic keys before application data is accepted. A failed PQ exchange must never be silently reinterpreted as a classical-only success when `hybrid-required` is active.

Hybrid key establishment addresses confidentiality against the failure of one key-establishment component only when the combiner and protocol composition meet their security assumptions. It does not provide peer identity by itself. ML-KEM is a KEM, not a signature scheme; peer authentication still needs a correctly managed PSK, certificate/signature scheme, or another explicitly specified trust mechanism. A PQ deployment also needs to review its authentication and update-signing path, not just its KEM.

### 4.2 Candidate transcript-bound key schedule

The research candidate is to feed independent component secrets to a standard KDF using unambiguous encodings and purpose-specific labels. It is not a new KDF. One sketch for review is:

```text
transcript_hash = Hash(canonical_full_handshake)
ikm = EncodeLengthPrefixed(
    "AQS-MOSAIC-v1",
    classical_suite_id, classical_shared_secret,
    pq_kem_id, pq_shared_secret)
prk = HKDF-Extract(salt = transcript_hash, IKM = ikm)

client_to_server_key = HKDF-Expand(prk, Label("traffic c2s", suite, transcript_hash, epoch), key_len)
server_to_client_key = HKDF-Expand(prk, Label("traffic s2c", suite, transcript_hash, epoch), key_len)
client_nonce_material = HKDF-Expand(prk, Label("nonce c2s", suite, transcript_hash, epoch), nonce_len)
server_nonce_material = HKDF-Expand(prk, Label("nonce s2c", suite, transcript_hash, epoch), nonce_len)
```

This is a notation sketch only. It must not be copied into production as a specification. A formal review must choose exact hash/KDF functions, encodings, labels, transcript rules, key confirmation, failure handling, and key erasure. The security argument must cover a maliciously selected or malformed component, the case where one component is broken, and downgrade resistance. Reuse a published combiner construction if it matches the requirements.

### 4.3 Short-lived traffic epochs and recovery

Derive independent traffic keys by direction and epoch. Bound the number of records and bytes under each AEAD key. Re-key before a configured limit, when a session resumes, or after an authenticated security event. Epoch changes must be authenticated and ordered; receivers must reject stale or repeated epochs. Key updates must not reuse sequence numbers or nonce material after process restart, failover, snapshot restore, or replica promotion.

For each AEAD key, nonce behavior and the allowed usage budget must follow the selected construction's theorem. Existing implementations and the final AQS-256 profile must account for concurrent senders, process crashes, cloned snapshots, and restored backups. Random nonces are not a substitute for an enforced usage budget.

### 4.4 Authenticated storage envelope and anti-rollback state

For persistent records, bind every interpretation-relevant field into AAD using a canonical encoding: format version, algorithm ID, key version, database and file identity, page ID, page generation, and record type. The ciphertext and tag then authenticate both contents and the metadata that selects how the record is opened. Old versions remain readable only through an explicit migration policy, never through ambiguous fallback.

AEAD detects alteration, but a valid old record can still be replayed. If rollback resistance is required, store an authenticated database epoch or checkpoint in a separately protected monotonic or append-only authority. Define how that state behaves during backup restore, replication, disaster recovery, and operator-approved rollback. Encryption alone cannot prove freshness.

The current page helper authenticates the page ID as AAD while the record algorithm and DEK version are outside that AAD. This deserves a focused design review and adversarial test campaign. The intended invariant should be explicit: changing any field that changes key selection or record interpretation either fails authentication or is rejected before decryption. The review should also quantify the nonce-collision budget for random 96-bit page nonces under the actual write volume and rotation policy.

## 5. AI-resilient implementation and operations

Cryptography can fail at its boundaries. AQS-256 and any `AQS-MOSAIC-v1` session that is later adopted should therefore require:

- Production startup fails if a development key, placeholder KEM, test implementation, or unapproved fallback is selected.
- Key material comes from deployment-managed secret storage or a KMS/HSM boundary; logs, telemetry, exceptions, and model prompts never receive raw keys or plaintext by default.
- Parsers enforce size, nesting, and work limits before cryptographic operations. Malformed inputs return bounded errors without leaking secret-dependent detail.
- Cryptographic operations use reviewed, constant-time implementations; secret buffers are cleared on all reachable exit paths and their lifetime is bounded.
- Source, compiler, runtime, native acceleration paths, and build inputs are inventoried, pinned, reproducibly built, and checked for substitution. Self-tests and negotiated-suite telemetry report what actually ran without exposing key material.
- Suite changes, key rotation, and downgrade policy are operator-visible and auditable. An AI agent or configuration payload cannot grant itself a weaker suite.
- Recovery plans cover key loss, KMS outage, compromised signing keys, encrypted backup restore, and emergency revocation. Availability measures must not secretly disable cryptographic requirements.

These controls do not make an endpoint invulnerable. They reduce the ways an AI-assisted attacker can route around the cryptography.

## 6. Research questions and risks

1. **Combiner proof:** Does the selected hybrid combiner retain the intended confidentiality if either the classical exchange or PQ KEM is compromised, and are all suite identifiers bound to the transcript?
2. **Authentication horizon:** What authenticates peers and software updates after a quantum-capable attacker can forge classical signatures? Which PQ signature or hybrid-signature policy is appropriate for each trust boundary?
3. **Nonce scale:** How many records can each data-encryption key protect under a random 96-bit nonce scheme, and how is the limit enforced across replicas and restores?
4. **Header binding:** Should page algorithm ID, DEK version, file identity, and page generation all be included in AAD? What compatibility and migration format would be needed?
5. **Rollback:** What does a storage engine promise after an attacker restores an older, correctly authenticated data file and keyring?
6. **Implementation drift:** Can independent implementations consume a single versioned suite registry and shared interoperability vectors without introducing ambiguous Kyber/ML-KEM aliases?
7. **Internal implementation assurance:** Can the self-contained ML-KEM implementation meet constant-time, correctness, and performance requirements on every supported target, and how will the exact compiled implementation be identified?
8. **AI red team:** Can an isolated, authorized local campaign measure how AI-assisted code review and exploit generation change finding rates on seeded defects without exposing secrets or source outside the environment?

## 7. Validation gates before any production use

1. **Specification:** Freeze a versioned suite definition and threat model. Remove ambiguous “secure,” “AI-proof,” and “unbreakable” language from acceptance criteria.
2. **Formal protocol analysis:** Model negotiation, transcript binding, authentication, key confirmation, replay, downgrade, and key updates. Review the combiner against its stated assumptions.
3. **Independent cryptographic review:** Obtain reviewers who did not author the design. Analyze misuse resistance, side channels, error behavior, nonce limits, and rollback semantics.
4. **Implementation evidence:** Add known-answer and cross-implementation vectors, fuzzing for every exposed parser, mutation tests for all authenticated metadata, nonce-boundary tests, restart/failover tests, and negative tests proving required-PQ mode fails closed.
5. **Deployment evidence:** Verify startup configuration, production key sourcing, internal algorithm selection, entropy-source behavior, KMS/HSM integration, rotation, backups, revocation, and telemetry on every supported platform.
6. **Staged rollout:** Interoperate in a local test environment, then canary with a fix-forward plan that does not weaken policy or re-expose historical data. Document all residual risks.

Passing unit tests alone is not cryptographic validation. No AQS-256 build should be called post-quantum secure until its exact internal algorithms, negotiated suite, authentication assumptions, security bounds, and deployed binary have the required independent evidence.

## 8. Current disposition

The strongest defensible near-term direction is **standard primitives + explicit hybrid policy + transcript-bound composition + authenticated storage metadata + bounded nonce/key epochs + independent review**. The AQS-256 research contribution is the proposed profile, self-contained implementation plan, and operational invariants, not a new cipher claim.

The design remains unproven. It cannot promise resistance to every AI system, a future superintelligence, implementation compromise, endpoint takeover, coercion, or unknown mathematics. It can be made testable, reviewable, and harder to misuse. That evidence is the basis on which AQS-256 could earn trust.

## 9. What major-company adoption does and does not show

The supplied list names major technology companies and attributes AES-256-GCM and ChaCha20-Poly1305 use to their products. Those specific product claims and redirect links have not been checked against primary product documentation. Treat the list as a prompt about deployment scale, not as evidence that either cipher is vulnerable or as proof that every listed product uses a particular suite in the stated way.

Even if the deployment claims are accurate, adoption establishes neither weakness nor security of a specific implementation. AES-GCM and ChaCha20-Poly1305 are established authenticated-encryption constructions. AI assistance does not make their key-search problem disappear. The high-value review targets remain key generation and custody, nonce uniqueness and usage limits, correct authentication of metadata, constant-time and memory-safe implementation, protocol negotiation, parser exposure, side channels, rollback, and the trustworthiness of endpoints and build pipelines.

The list does support one practical design point: interoperability and implementation diversity matter. AQS should keep standard, versioned suites and plan safe algorithm migration instead of making a cipher choice based on novelty. Adoption concentration can create common-mode dependency risk, so algorithm agility and independent review still matter. That risk calls for measured migration paths and a clear suite policy; it does not justify inventing an unaudited replacement cipher.

Finally, these symmetric AEADs address data confidentiality and integrity under their assumptions. They do not, by themselves, make public-key handshakes post-quantum, authenticate peer identity, prevent a malicious endpoint from reading plaintext, or stop AI-assisted exploitation of surrounding software. AQS research should therefore evaluate key establishment, authentication, storage, and implementation boundaries as separate claims.

## 10. Recent mathematical claims and a proof-backed research direction

Two 2026 announcements were examined: an OpenAI Navier–Stokes announcement and an OpenAI BSD claim. They were checked against the public OpenAI repository, the OpenAI announcement, an MIT Lean-check report by Andrew Sutherland, and related preprints. This is a status check, not a peer review of the mathematics.

OpenAI's December 19, 2026 BSD README says its paper proves the rank equality for elliptic curves over ℚ and explicitly says the leading coefficient remains undetermined in general. Sutherland's report says the Lean artifact matched the weak-BSD challenge statement drawn from Formal Conjectures and that every check passed for all six challenges (48 of 48; eight checks per challenge). That is substantial evidence that the formalized theorem checks under the stated definitions and assumptions. It does not support describing the whole refined BSD formula as proved, and it does not substitute for community review of the natural-language argument.

For Navier–Stokes, OpenAI's September 8 announcement describes a proof and Lean formalization. A later Bastounis, Circelli, and Hansen preprint argues that the formalized proof does not correspond to the natural-language proof. The authors state that this mismatch does not itself show the mathematical result is false. Their work is also a preprint. Together, these sources show why “Lean accepted the proof” and “the Lean theorem is the theorem claimed in the paper” must be tested as two different claims.

### 10.1 Why BSD does not directly yield a new cipher

BSD concerns elliptic curves over the rationals and, in part, relates the rank of rational points to the behavior of the curve's L-function. Elliptic-curve cryptography also uses elliptic-curve groups, commonly over finite fields, but the security problem is the discrete logarithm problem in a selected finite group. A proof of BSD, by itself, does not give an efficient discrete-log algorithm, a break of X25519, or a new post-quantum primitive.

A future mathematical result would matter to AQS if it supplied an efficient attack against a deployed group, a new method for choosing or analyzing cryptographic groups, a reduction that materially changed a security bound, or a practical algorithm for another assumed-hard problem. That requires a concrete attack or theorem connecting the result to the exact computational problem. Shared use of elliptic-curve mathematics is not enough.

The same caution applies to other mathematical claims. A proof about fluid equations, zeroes of an L-function, or Diophantine equations does not automatically transfer to cryptographic hardness. AI-produced mathematics can inspire questions and help explore proofs; it is not evidence that a cipher is broken or secure without a verified cryptographic connection.

### 10.2 Working concept: proof-backed AQS-256 suite dossiers

The more applicable idea is to use machine-checked proof work to make each AQS-256 suite's assumptions and protocol invariants explicit. This is an assurance method around standard primitives, not a new cipher. Each versioned suite could ship with a local proof dossier containing:

1. A formal state-machine model of offer, selection, authentication, key confirmation, traffic-key derivation, re-keying, and refusal paths.
2. Machine-checked invariants such as “hybrid-required never accepts a classical-only handshake,” “the selected suite is bound to the authenticated transcript,” “directional keys are distinct,” and “a nonce is never reused under the same key within the modeled execution.”
3. A declared assumption ledger for the KEM, key agreement, KDF, AEAD, authentication keys, randomness, and endpoint boundary. The proof must state what it assumes rather than treating those assumptions as proved.
4. Cross-implementation test vectors and negative cases that connect the formal message encoding to each implementation.
5. A proof-to-code gap report listing which properties are modeled only, which implementation properties have executable checks, and which still need side-channel or independent review.

Lean can check a proof relative to its formal theorem, imported library, and axioms. It does not prove that the theorem models the intended protocol, that a runtime implementation matches the model, that native cryptographic code has no side channel, or that an assumed hardness problem is actually hard. Therefore a checked proof is strong evidence for a narrowly stated logical claim, not a blanket security certificate.

The first tractable research milestone is not to formalize all of elliptic-curve cryptography. It is to model the AQS-256 handshake and session-key separation, then mechanically prove downgrade and nonce-state invariants under explicit primitive assumptions. That would turn AI-assisted formal reasoning into reviewable evidence while keeping the cryptographic assumptions visible.

## 11. Reading list and relevance to AQS

### AI-assisted mathematics and formalization

- [OpenAI, “On the Navier–Stokes Millennium Prize Problem” (September 8, 2026)](https://openai.com/index/navier-stokes-solution/). Primary statement of the reported blow-up result and the accompanying Lean formalization. Useful as a case study in AI-assisted discovery and formalization, not as a cryptography construction.
- [Bastounis, Circelli, and Hansen, “Navier-Stokes lost in translation” (arXiv:2610.08144, October 6, 2026)](https://arxiv.org/abs/2610.08144). A preprint arguing that the Lean formalization does not correspond to the natural-language proof. It motivates an explicit semantic bridge from claim to formal theorem.
- [OpenAI, “On the Birch and Swinnerton-Dyer Conjecture for elliptic curves over ℚ” (December 19, 2026)](https://github.com/openai/math/blob/main/preprints/On-the-Birch-and-Swinnerton-Dyer-Conjecture-for-elliptic-curves-over-Q-December-19-2026/README.md). Primary scope note for the rank-equality claim and its limitation on the leading coefficient.
- [Andrew Sutherland, “Lean exports of OpenAI’s proofs of weak BSD and related results” (MIT, December 2026)](https://math.mit.edu/~drew/openai-bsd/). Detailed independent checking report. It explains what the Lean kernels checked, how the challenge statements were compared, and the limits of that verification.

### Formal cryptographic proofs and implementation verification

- [Dziembowski, Fabiański, Micciancio, and Stefański, “Game Hopping in Lean” (arXiv:2608.06261, August 2026)](https://arxiv.org/abs/2608.06261). Presents HOPSCOTCH, a Lean framework for computationally sound, game-based proofs, with concrete security reductions and examples including IND-CCA encrypt-then-MAC. This is a close fit for proving an AQS-256 composition under explicit assumptions.
- [Jeanteur, Veronese, Solitro, and Maffei, “LeanDY: Type-Based and Trace-Based Symbolic Protocol Verification in Lean” (arXiv:2607.03406, July 2026)](https://arxiv.org/abs/2607.03406). Supports stateful protocol traces and secrecy/authentication reasoning. Relevant to session negotiation, replay windows, and key-update state, with symbolic-model limits to document.
- [Ho et al., “Scaling Verification of Cryptographic Software with Aeneas, Rust, and Lean” (arXiv:2609.15648, September 2026)](https://arxiv.org/abs/2609.15648). Reports verification of production Rust cryptographic code, including ML-KEM. This is implementation-level precedent; Aeneas targets Rust, so it does not directly verify AQS's C# implementation.
- [NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (August 2024)](https://csrc.nist.gov/pubs/fips/203/final). Defines ML-KEM-512/768/1024 and states its security basis in Module Learning With Errors. This is the relevant baseline for AQS's standardized PQ KEM, not a proof that every provider or protocol integration is correct.
- [NIST FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final) and [NIST FIPS 205, Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final). These are the current NIST-standardized PQ signature families relevant to authenticated identity and signed releases.
- [NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms (September 2025)](https://csrc.nist.gov/pubs/sp/800/227/final). Current NIST guidance on KEM properties and use. Use it when specifying KEM composition and lifecycle; do not replace its reviewed guidance with an improvised combiner.
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards (October 2026)](https://nvlpubs.nist.gov/nistpubs/IR/2026/NIST.IR.8547.pdf). NIST recommends ML-KEM-768 as the default PQ key-establishment parameter set and says HQC is selected for a future standard; it is not yet a final FIPS standard in this report.
- [Bindel, Brendel, Fischlin, Goncalves, and Stebila, “Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange” (PQCrypto 2019)](https://www.douglas.stebila.ca/research/papers/PQCrypto-BBFGS19/). Provides security notions and provably sound hybrid KEM/AKE designs. It is an important theoretical starting point for any claim that a hybrid remains secure when one component fails.
- [RFC 9954, Hybrid Key Exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954.html) and [RFC 10024, PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html). These standards define a reviewed TLS hybrid framework and X25519/ML-KEM groups. Reuse them only where a deployment adopts the specified TLS protocol; an AQS-specific wire protocol needs its own conformance and security analysis.
- [RFC 8452, AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc8452.html). An established option to reduce the damage from accidental nonce repetition. It does not increase brute-force strength and still has security bounds and operational requirements.
- [RFC 9771, Properties of AEAD Algorithms](https://www.rfc-editor.org/rfc/rfc9771.html). Defines full commitment (CMT-4), key commitment (CMT-1), nonce-misuse resistance, Q1/Q2 quantum models, multi-user security, and release-of-unverified-plaintext integrity as distinct properties. It explicitly distinguishes a fully committing variant of a mode from the mode's familiar base name.
- [NIST SP 800-232, Ascon-Based Lightweight Cryptography Standards](https://csrc.nist.gov/pubs/sp/800/232/final). Standardizes Ascon-AEAD128 and related functions for constrained devices. RFC 9771 lists Ascon as full-committing; its 128-bit-key profile does not meet a separate requirement for 256-bit symmetric key-search strength.
- [NIST SP 800-38D, GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final). Defines GCM's IV and usage requirements; NIST has announced a revision. Use the actual bound and implementation profile rather than a universal “2^64 blocks” lifetime claim.
- [RFC 8439, ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html). Specifies the nonce/key construction and operational requirements for ChaCha20-Poly1305.
- [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106.html) and [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final). Argon2id is a memory-hard password derivation option; SP 800-132 specifies password-based storage derivation and is under revision. Select according to deployment/FIPS requirements and measured resource limits, not as a way to manufacture entropy absent from a password.
- [CycloneDX CBOM capability and model](https://cyclonedx.org/capabilities/cbom/). CycloneDX models cryptographic algorithms, protocols, certificates, and related crypto materials. Adopters should emit a service/build inventory and references to key classes, never secret key values or plaintext.
- [AWS KMS Nitro Enclave attestation condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-nitro-enclave.html) and [AWS KMS condition logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html). Recipient-attestation PCR conditions work only for supported operations carrying a signed attestation document; IAM condition keys in one block are ANDed.
- [Google Confidential Space attestation and access control](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/create-grant-access-confidential-resources) and [Cloud KMS additional authenticated data](https://docs.cloud.google.com/kms/docs/additional-authenticated-data). Confidential Space claims must be mapped through Workload Identity Federation; Cloud KMS AAD is caller-supplied and must match on decrypt.
- [Google Cloud KMS key-destruction controls](https://docs.cloud.google.com/kms/docs/control-key-destruction) and [protection levels](https://docs.cloud.google.com/kms/docs/protection-levels). Organization policy can set a minimum destruction delay and require disable-before-destroy; neither setting implements multi-party quorum.
- [Shannon, “Communication Theory of Secrecy Systems” (1949)](https://doi.org/10.1002/j.1538-7305.1949.tb00928.x). Defines perfect secrecy and the key-entropy requirement behind the one-time pad.
- [NIST SP 800-90B, Entropy Sources](https://csrc.nist.gov/pubs/sp/800/90/b/final) and [ETSI GS QKD 005, Security Proofs](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/005/01.01.01_60/gs_QKD005v010101p.pdf). Health tests detect specified entropy-source failures; QKD requires authentication of its classical channel, with an initial authentication-key requirement for information-theoretic authentication.
- [RFC 2119, Key words for use in RFCs](https://www.rfc-editor.org/rfc/rfc2119.html). Defines the normative terms used by the template below.
- [NCSC statement on recent PQC research (December 1, 2026)](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research) and [OpenAI/Anthropic joint statement on cryptography (December 5, 2026)](https://openai.com/index/joint-statement-recent-advances-cryptography/). The former says the published lattice attack is not a practical threat to ML-KEM/ML-DSA at current parameters; the latter says separately discovered weaknesses in other current cryptography do not affect NIST's PQ standards. Both support urgency and agility, not claims that all current algorithms have been broken.

## 12. Synthesis: what may help future high-capability-era cryptography

The surveyed mathematical breakthroughs do not currently provide a new cryptographic hardness assumption or a stronger cipher. Their transferable value is the **method of producing and checking complex arguments**, not the subject matter of BSD or Navier–Stokes. A high-capability adversary makes the quality and auditability of the security argument more important; it does not make a proof assistant automatically prove a system secure.

The most useful research idea is a **claim-to-code assurance chain** for each versioned suite:

```text
plain-language security claim
    -> exact formal statement and threat model
    -> symbolic protocol proof (state, replay, downgrade, authentication)
    -> computational proof using published primitive and combiner assumptions
    -> implementation refinement and executable vectors
    -> independent review of every translation boundary
```

This combines complementary methods rather than trying to make one proof tool cover everything. LeanDY is relevant to protocol state and trace properties; HOPSCOTCH is relevant to computational game-based arguments; Aeneas is evidence that implementation verification can scale for Rust code. The AQS implementation is C#, so an implementation proof would need a sound C#-to-model/refinement path or another verified implementation strategy. A Lean proof of a protocol model cannot silently be presented as proof of the C# runtime.

The Navier–Stokes dispute adds a concrete acceptance gate: a second reviewer must map each prose security claim to the exact formal proposition, definitions, and assumptions, and map that proposition to the implementation path. The BSD check illustrates the complementary positive case: independent theorem-statement comparison and multiple proof-kernel checks can establish exactly what a formal artifact proves. Preserve hashes, versions, toolchains, assumptions, and check logs so another party can reproduce the evidence.

For key establishment, the AQS-256 design should start from NIST's KEM and key-combiner guidance and existing hybrid KEM proof literature. The research target is to prove that the actual AQS transcript, authentication, suite policy, and KDF satisfy the desired composition, not to invent a new KDF because several secrets are concatenated. For storage and traffic protection, formalize nonce behavior, authenticated metadata, epoch ordering, and rollback policy. These are concrete invariants with direct failure modes.

“Post-superintelligence” still has no formal adversary model. Make the aspiration testable by specifying, separately, quantum-capable cryptanalysis, automated protocol exploration, AI-assisted implementation attacks, compromised credentials, compromised endpoints, and supply-chain compromise. State which properties cover each adversary and which assumptions remain. No mathematical result reviewed here justifies the claim that any design is unhackable.

## 13. Formal specification template: AQS-256

**Document ID:** AQS-SPEC-001  
**Profile:** AQS-256  
**Status:** Research draft in RFC/NIST style; NOT a deployable normative specification  
**Security target:** Post-quantum hybrid key establishment plus a misuse-resistant, key-committing AEAD profile, subject to the proof and implementation gates in §14  
**Normative language:** MUST, MUST NOT, SHALL, SHOULD, SHOULD NOT, and MAY have the meanings in RFC 2119.

This section is the current AQS-256 specification template and supersedes earlier component sketches. It describes a profile, not a new cipher. The earlier user-proposed SIV-256 equations below are retained only as a rejected historical sketch, not as part of the current design. AQS-256 MUST NOT be represented as ready for production until all unresolved construction fields and gates are closed.

### 13.1 Scope and attacker model

The profile has separate layers. A KEM establishes shared secret material; a signature or PSK authenticates identity; a KDF derives purpose-specific keys; an AEAD protects records. Security in one layer does not imply security in another.

The analysis MUST state whether the adversary has classical or quantum computation, classical or quantum oracle access (the Q1/Q2 distinction in RFC 9771), chosen plaintext and ciphertext access, control of nonces, access to many independent keys, and the ability to observe decryption errors or timing. It MUST include multi-user and multi-session query totals.

The profile targets:

- Confidentiality and ciphertext integrity under the selected AEAD's stated quantum model and usage limits.
- Nonce-misuse resistance for the storage profile where accidental repeated nonces are an operational risk.
- Full commitment (CMT-4) for applications that select or try multiple keys against the same envelope.
- A decryption API that does not expose unauthenticated plaintext to callers.
- Hybrid post-quantum key establishment with authenticated negotiation and no silent downgrade.
- A bounded, testable side-channel assurance claim for named platforms and toolchains.

The profile does not claim protection from an authorized endpoint that is compromised, a malicious authorized key holder, plaintext stolen after decryption, a compromised random-number generator, denial of service, or supply-chain compromise. Those require separate controls and assumptions.

### 13.2 Standards-based component selection

“Stronger” is property-specific. AES-256 is a symmetric block cipher with a 256-bit key; PBKDF2 is a password-based key derivation function; ML-KEM is a post-quantum key-encapsulation mechanism. They are not interchangeable security levels. AQS-256 may target nonce misuse, key ambiguity, and downgrade risks through its selected construction and policy. Password-guessing resistance remains a separate password-hashing/KDF concern. AQS-256 cannot honestly claim one scalar superiority across these categories.

| Function | AQS-256 candidate | Required interpretation |
| --- | --- | --- |
| Hybrid key establishment | For TLS 1.3, the RFC 10024 group SecP384r1MLKEM1024 is the highest-parameter hybrid candidate in that RFC. The interoperable group X25519MLKEM768 is also defined there and is marked Recommended. | ML-KEM-1024 is a parameter set of ML-KEM, not an algorithm “stronger than ML-Kyber.” RFC 10024 marks SecP384r1MLKEM1024 not Recommended in its registry. A custom handshake MUST NOT claim RFC 10024 conformance by copying only the group name or secret concatenation. |
| Identity authentication | ML-DSA-87 under FIPS 204 for a PQ signature profile. | Ed25519 plus ML-DSA is not a standardized hybrid signature merely because both algorithms are standardized separately. A dual-signature encoding, verification rule, certificate binding, and downgrade behavior need their own reviewed specification. |
| Key schedule | The exact TLS 1.3 key schedule when using TLS. For another protocol, use a combiner that follows NIST SP 800-227 and has a proof for the exact transcript and failure behavior. | Do not hash or concatenate component secrets ad hoc. Bind the protocol version, identities, suite, KEM and ECDHE shares, negotiation, and transcript. |
| AEAD | AES-256-GCM-SIV (RFC 8452) is a research candidate where nonce-misuse resistance is required. | RFC 8452 provides nonce-misuse resistance, but the base name does not establish full CMT-4 commitment. RFC 9771 describes fully committing variants separately. The exact full-commitment construction remains an unresolved profile selection. |
| Alternative AEAD evidence | Ascon-AEAD128 is standardized in NIST SP 800-232, and RFC 9771 lists Ascon as full-committing. | Its standardized 128-bit key does not meet a 256-bit symmetric key-search target. Do not assume its standard profile is nonce-misuse resistant; that property needs a specific proof and usage profile. |
| Password-derived KEK | Argon2id (RFC 9106) for a non-FIPS profile; PBKDF2 per NIST SP 800-132 where deployment policy requires that approved path. | Argon2id raises the cost of each offline guess by using memory as well as computation. Neither KDF creates entropy beyond the password. Prefer a random DEK and use the password-derived key only to wrap it. Calibrate parameters to supported hardware and denial-of-service limits. |
| Hash and domain separation | Use only the hash/KDF selected by the exact TLS or storage construction. | SHA3-512 or KMAC256 output length alone does not prove a hybrid combiner, key commitment, or a numeric security bound. |

AES-256 provides at most the idealized 256-bit classical key-search level; Grover search reduces generic quantum key search to roughly 2^128 oracle work, before multi-user effects and all other assumptions. “Category 5” for ML-KEM-1024 is a NIST benchmark category, not a claim of 256-bit quantum security. The acceptance target MUST be stated from an exact proof and threat model.

### 13.3 AEAD construction status and rejected equations

AQS-256's production profile still requires an exact construction that simultaneously has the claimed nonce-misuse, integrity, and CMT-4 properties. The Advanced Quantum-Safe Cryptography AQS-CS-2 outer HMAC tag is a research candidate only and does not close this requirement. The selected production primitive or published committing transform, key split, input encoding, maximum input length, tag length, nonce length, and security theorem remain OPEN items.

The proposed SIV-256 sketch is not acceptable as written:

1. It truncates a 256-bit synthetic tag to 128 bits for the AES-CTR initial counter. The encryption stream therefore has only a 128-bit IV namespace. Distinct synthetic tags can collide in those 128 bits; at large query counts, counter-stream reuse becomes a material birthday risk. A 256-bit output tag does not repair that truncation.
2. The proposed numeric expression contradicts its own target. At σ = 2^72, the term σ²/2^256 is 2^-112, already larger than the claimed total 2^-128 bound. At q = 2^64, q²/2^256 is already 2^-128 before adding any other advantage terms. No coefficient, multi-user loss, quantum reduction, or failed-verification term is derived.
3. A 256-bit tag does not by itself prove full key commitment. CMT-4 is a property of the complete construction: it must be hard to find different key/nonce/AD/plaintext tuples that produce the same ciphertext. The exact game and construction proof are required.
4. A 192-bit nonce is not automatically safer than a standard nonce length. Its generation, collision model, encoding, per-key limits, and relationship to the selected construction must be proved and operationally enforced.
5. “Zero RUP” is not a generic AEAD theorem. It is an API release rule: no caller-visible bytes before the relevant authentication succeeds. Streaming may instead authenticate and release complete independent chunks, with sequence numbers and an authenticated final manifest. Every partial-output and error path must be specified.
6. A Dudect t-statistic threshold is a screening test, not a proof that all secret-dependent timing, memory, branch, power, or microarchitectural leakage is absent.

The construction MUST NOT use a shortened synthetic IV, custom tag length, or numeric claim unless the exact security analysis supports that choice.

### 13.4 Security properties and quantitative-bound template

Conformance claims MUST use the RFC 9771 property names and give the exact formal game. “IND-CCA3” is not used as a catch-all label for nonce misuse, commitment, RUP, and quantum security; those are separate properties.

The selected AEAD must have a published or independently reviewed proof for the applicable nonce model:

- **Nonce-respecting AEAD security:** State confidentiality and integrity games, key distribution, query limits, and tag-forgery budget.
- **Nonce-misuse resistance (MRAE):** State permitted repeats and the precise leakage. For AES-GCM-SIV, RFC 8452 says repeated nonces do not cause catastrophic failure and can reveal equality; this is not a promise of zero integrity risk or unlimited use.
- **Full commitment (CMT-4):** State whether the adversary may vary key, nonce, AD, and plaintext, and the exact collision/commitment bound. Do not infer CMT-4 from an AEAD name, a long tag, or key commitment (CMT-1).
- **Multi-user security:** Give maximum users, independent keys, sessions, encryption/decryption queries, total processed blocks, maximum message and AD lengths, failed verification attempts, and nonce repeats per key.
- **Quantum security:** State Q1 or Q2 access and derive the quantum advantage bound. A classical proof alone does not prove security with quantum oracle access.
- **Decryption release contract:** No API may return, stream, parse, or act on unauthenticated plaintext. On failure, return one bounded authentication failure and clear internal candidate buffers where the runtime permits.

The bound in a completed proof dossier must have the form:

    Adv_total(A) <= Adv_KEM + Adv_authentication + Adv_combiner
                   + Adv_AEAD_confidentiality + Adv_AEAD_integrity
                   + Adv_CMT4 + Adv_hash/KDF + Adv_protocol + Adv_implementation

This is a bookkeeping template, not a proved inequality for the proposed construction. The final theorem MUST include the correct reductions, query-dependent coefficients, multi-user factors, nonce-collision terms, quantum model, and concrete parameter values. Acceptance requires the final numeric total to be at most the chosen target for all stated maxima.

The proposed target “u <= 2^64 users and σ <= 2^80 blocks with at least 128-bit post-quantum security” is not accepted without a proof. For birthday-style terms over a 128-bit domain, σ = 2^80 makes a σ²/2^128 term exceed one; longer tags do not remove a construction’s block-domain or nonce-collision limits. AQS-256 MUST set operational caps from the selected construction's published bound, then enforce those caps with key epochs and fail-closed rotation.

### 13.5 Wire and API requirements

The final format MUST have an unambiguous version and profile identifier and MUST authenticate every interpretation-relevant field. The normative layout remains OPEN until the AEAD is selected. The completed specification must define:

- Canonical byte encoding and length prefixes for all variable fields.
- Record version, profile and AEAD identifiers, key/DEK version, nonce, tag, ciphertext, database/file identity, page or record ID, generation/epoch, and record type.
- Which fields are transmitted and which are included in associated data; no parser may select a weaker algorithm based on unauthenticated metadata.
- Exact length and overflow limits, including maximum plaintext, AD, ciphertext, and tag.
- Decrypt success/failure behavior, constant-time tag comparison where supported, buffer clearing, and safe streaming/chunk semantics.
- Key creation, storage, rotation, revocation, backup restore, and stale-epoch rejection.

A candidate record layout is:

    Version || Profile-ID || AEAD-ID || Key-ID || Nonce || Tag || Ciphertext

This is illustrative only. Nonce and tag lengths MUST come from the selected algorithm specification, not the 192/256-bit values in the rejected sketch.

### 13.6 Advanced Quantum-Safe Cryptography (AQS) protocol candidate (AQS-CS-2)

The code now contains a research-only `AQS-CS-2` envelope. `AqsCipher` writes a versioned envelope containing profile/version, key epoch, key ID, 96-bit nonce, and 64-byte transcript hash. `AdvancedQuantumCipherStandard` uses HKDF-SHA-512 to derive separate 256-bit AES-GCM-SIV and commitment keys from caller-supplied shared-secret material, with the transcript hash as salt and distinct profile/purpose/epoch labels. It first creates an AES-256-GCM-SIV body (RFC 8452), then appends a 256-bit truncated HMAC-SHA-512 tag over a domain label, nonce, length-delimited authenticated context, and complete AEAD body. Decryption verifies this outer commitment before invoking AEAD decryption. This is a layered protocol/record construction around existing primitives, not a new AES round function or a demonstrated overall strength ranking.

`AdvancedQuantumCipherStandard` does not implement ML-KEM, authenticate peers, define a complete handshake, or establish that the supplied secret came from an authenticated KEM exchange. The caller must not treat arbitrary input as a KEM secret. The outer tag targets key-and-context/full commitment (CMT-4), but this exact construction has no commitment proof or concrete bound yet. It has no FIPS/CMVP or flight qualification. It MUST remain clearly marked Advanced Quantum-Safe Cryptography and MUST NOT protect production data until the exact KEM, authentication, transcript rules, combiner and commitment proofs, output format, side-channel review, and independent cryptanalysis are complete.

Current code evidence includes the RFC 8452 AES-256-GCM-SIV known-answer vector, authenticated round-trips, tamper rejection/output clearing, parameter rejection, candidate transcript/epoch/AAD binding, wrong-secret and commitment-tag rejection, versioned-envelope key-ID/epoch checks, batched-CTR boundaries, and fake repository/custody tests. These are implementation checks; they do not prove CMT-4 or establish superiority over AES-256, ML-KEM, or any other algorithm.

The proposed AQS-specific property name is **AQS Context-Key Envelope Commitment (AQS-CKEC)**: an identical serialized record should not validate under two distinct tuples of shared secret, transcript, epoch, nonce, associated data, and plaintext. This maps to the established full-commitment concept CMT-4 in RFC 9771; it is not a new primitive or hardness assumption. The 256-bit truncated HMAC tag does not imply 256-bit commitment security. The game must include chosen-key/adaptive access and multi-user collision terms; a birthday-style collision term may cap generic collision resistance near 128 bits, depending on the exact proof model.

The test-vector package MUST eventually cover valid encryption/decryption, empty and maximum-length inputs, AD changes, each header-field mutation, wrong-key and multi-key cases, nonce repetition, tag/ciphertext corruption, malformed encodings, epoch rollback, and streaming failure. The JSON container may identify profile/version/vector IDs, but no KAT values exist until the construction and exact encoding are frozen.

### 13.7 Composition proof target for AQS-CS-2

The appropriate mathematical argument is a **game-based composition proof** for the exact protocol, not a new number-theoretic hardness theorem. The proof target below is deliberately narrower than an AQS-256 production claim: it describes what could be established if a specified, authenticated KEM handshake supplied the secret and if the implementation exactly matched the modeled encoding and operations.

#### Security game

Model an adversary that sees public envelope headers, chooses application AAD and plaintexts, requests encryptions and permitted decryptions, and may alter, replay, or reorder envelopes. Give the adversary public parameters and the transcript, but not the accepted KEM shared secret or derived record key. The security game MUST define whether decryption queries under the challenge key are forbidden, how key-compromise queries work, how many users/epochs/records are allowed, and what nonce-reuse behavior is permitted. Those choices determine whether a confidentiality, integrity, multi-user, or misuse-resistance theorem is being claimed; “IND-CCA3” alone is not a sufficient specification.

The modeled AQS-CS-2 record input is:

```text
PRK = HKDF-Extract(salt = transcript_hash, IKM = shared_secret)
K_aead = HKDF-Expand(PRK, "AQS-CS-2 record key AES-256-GCM-SIV" || uint64_be(epoch), 32)
K_commit = HKDF-Expand(PRK, "AQS-CS-2 envelope commitment HMAC-SHA-512" || uint64_be(epoch), 32)

record_context = envelope_header || uint64_be(application_aad_length) || application_aad
AAD = "AQS-CS-2" || transcript_hash || uint64_be(epoch)
      || uint64_be(|record_context|) || record_context
body = AES-256-GCM-SIV.Encrypt(K_aead, nonce, plaintext, AAD)
commit = Truncate_256(HMAC-SHA-512(K_commit,
         "AQS-CS-2 envelope commitment v1" || nonce || uint64_be(|AAD|) || AAD
         || uint64_be(|body|) || body))
output = body || commit
```

The two separately labeled Expand calls correspond to the current `AdvancedQuantumCipherStandard` code. The envelope code also checks the expected key ID, epoch, and transcript hash before verifying the commitment and invoking authenticated decryption. The proof model must include these exact checks, length encodings, error paths, and the fact that the KEM operation itself is outside the current implementation.

#### Game-hop proof obligation

For a chosen formal game and resource limits, the intended reduction has this shape:

```text
Adv_AQS <= Adv_KEM + Adv_HKDF + Adv_GCM-SIV + Adv_commit + Adv_auth/protocol
           + Adv_nonce/state + Adv_encoding/model-gap
```

This is a **proof outline, not an established numerical bound**. Each term must be defined in the same security model and quantified with the exact query counts, user count, record sizes, nonce policy, and failure events. Reduction loss and constants must be included. A sum written this way does not prove that any term is small.

1. **KEM hop:** Replace the real encapsulated shared secret with the distribution allowed by the selected KEM security game. This step cannot be instantiated today: the candidate accepts caller-supplied bytes and does not implement or authenticate ML-KEM. A real suite must choose a FIPS 203 implementation, specify encapsulation/decapsulation and peer authentication, and use an appropriate KEM or authenticated key-exchange theorem.
2. **KDF hop:** Show that transcript-salted HKDF-SHA-512 yields a pseudorandom 256-bit record key under the exact KEM-secret distribution and HMAC-SHA-512 assumptions. Prove domain separation across profile, purpose, and epoch. Current code binds the profile and epoch in the `info` label, and also binds profile, transcript hash, epoch, and length-prefixed application AAD in AEAD associated data. Multi-user and related-transcript cases remain obligations.
3. **AEAD hop:** Apply the published AES-256-GCM-SIV result only in a matching nonce-misuse-resistant AEAD game and within its message/record limits. This supports a scoped comparison with ordinary AES-GCM when nonce reuse is a threat; it does not increase AES key-search resistance. Use the precise RFC 8452 bound and its assumptions in a completed proof.
4. **Envelope commitment hop:** Prove the outer HMAC layer's key-and-context/full-commitment target under HKDF/HMAC assumptions, including 256-bit truncation, chosen-key and adaptive-query access, multi-user collisions, exact serialization, and composition with GCM-SIV. RFC 9771 names CMT-1 key commitment and CMT-4 full commitment as separate properties. A 256-bit tag size alone does not establish a 256-bit concrete bound or CMT-4.
5. **Protocol/authentication hop:** Prove authenticated transcript agreement, selected-suite binding, key confirmation, replay behavior, and fail-closed hybrid-required policy. These properties are not present in this record-layer class and need a handshake/state-machine model. A transcript hash supplied by an untrusted caller is not proof of an authenticated transcript.
6. **State and encoding hop:** Prove that key ID and epoch resolution cannot select attacker-controlled key material, stale epochs are rejected by trusted state, and canonical parsing has no alternate encodings. Establish nonce and per-key data budgets across concurrency, restart, restore, and multi-instance use. The current random 96-bit nonce generation is in `AqsCipher`; repeated nonces are within GCM-SIV's misuse-resistance goal but still incur its published bound and equality leakage.
7. **Implementation correspondence:** Connect the model to the exact compiled .NET 10 code and runtime provider. Existing unit tests establish selected examples, not refinement, constant-time execution, fault resistance, or absence of memory leaks. Those need separate analysis and evidence.

The outer tag is designed to bind the complete record tuple to its derived commitment key, targeting full commitment (CMT-4), but this is not yet a claim: the exact KDF-plus-HMAC-plus-AEAD construction needs a reduction and concrete bound. RFC 9771 lists fully committing variants of GCM and GCM-SIV as relevant published comparators; the base RFC 8452 misuse-resistance statement alone does not establish CMT-4.

#### Proof and measurement deliverables

The first proof artifact should be a small formal model of envelope parsing, AAD formation, key/epoch selection, and accept/reject behavior. The next artifact should prove the modeled record confidentiality and ciphertext integrity claims by composition, using exact primitive assumptions and a bound table. A separate symbolic protocol model should cover handshake authentication, negotiation, replay, and key updates. Finally, a refinement report must map every model operation and field to the C# source and compiled target.

Performance is a separate empirical claim. Benchmark the current candidate against .NET AES-256-GCM and ChaCha20-Poly1305 on the same .NET 10 runtime and hardware, with identical payload/AAD sizes and warm/cold key setup. Report throughput, latency percentiles, allocations, CPU use, and hardware acceleration path for short records and large buffers. GCM-SIV computes authentication before encryption, the current POLYVAL loop is bit-serial, and EXP-2 adds a full HMAC pass, so no speed advantage should be presumed. The measurable candidate properties are reduced nonce-reuse damage and wrong-secret/context envelope rejection, not general superiority.

**Current proof status:** no game-based proof, numeric security bound, peer-authenticated handshake, compiled-code refinement, or comparative benchmark is complete. CS-3 contains a runnable ML-KEM-768/P-256 exchange, bilateral key confirmation, directional session keys, and profile-3 record flow; its custom combiner and protocol state machine remain unproved. CS-4 adds tested ordered record framing. The AES-CTR stage now batches up to 32 counter blocks per .NET AES provider call, with added boundary round-trip coverage; throughput improvement has not yet been measured. The formula and obligations above are a specification target for research, not proof evidence.

### 13.8 AQS-CS-3 hybrid handshake implementation status

This section records the current implementation state and supersedes earlier statements in Sections 13.7 and 13.9 that described ML-KEM integration as absent or CS-3 as a future design target; those sections remain applicable as proof and hardening requirements.

The implementation now includes a research-only hybrid exchange using .NET ML-KEM-768 and ephemeral P-256 ECDH. The client sends a canonical `AQH3` offer containing the suite identifier, P-256 ephemeral SPKI, and ML-KEM ciphertext. Both peers hash a domain-separated transcript containing caller-provided protocol context, server key encodings, and the offer. HKDF-SHA-512 combines length-prefixed ML-KEM and ECDH secrets; distinct labels derive directional traffic roots and role-specific confirmation keys. Bilateral 32-byte confirmation tags are checked before the server returns a session and before the client completes. `AqsCs3Session` selects client-to-server/server-to-client roots according to role and emits profile-3 envelopes.

This is implementation evidence, not a security proof. The .NET ML-KEM SPKI APIs used here are marked evaluation-purpose (`SYSLIB5006`) and may change; provider support varies by runtime/platform. The API does not authenticate peer identity, verify key trust, enforce anti-replay or downgrade policy, or persist one-use challenges. Callers must put authenticated identities, roles, negotiated protocol/profile, trusted key identifiers, and a fresh one-use challenge in `protocolContext`, validate server keys externally, and maintain replay/downgrade state. Key confirmation proves shared-key possession, not peer identity. The HKDF concatenation combiner has no proof in this repository that secrecy survives failure of either component; do not claim hybrid robustness, post-quantum security of the complete protocol, CMT-4, FIPS/NIST conformance, or superiority over AES-256 or ML-KEM.

The current test suite exercises successful ML-KEM/P-256 setup, both traffic directions, confirmation rejection on changed context, and profile-3 envelope behavior when the local provider reports ML-KEM support. A passing test does not establish interoperability, provider conformity, constant-time behavior, or a formal security bound. Keep this profile restricted to controlled research data.

### 13.9 AQS-CS-1 through AQS-CS-6 profile lineage and CS-6 discovery

The profile labels below identify successive research formats/capabilities. They are not a monotonic cryptographic-strength score. CS-1 is documented as the baseline design but has no distinct wire/API implementation in the current source tree.

| Profile | Research construction | Measurable intended property | Evidence/status |
| --- | --- | --- | --- |
| AQS-CS-1 | HKDF-SHA-512 record-key derivation with AES-256-GCM-SIV records. | Authenticated records and reduced damage from accidental nonce reuse relative to ordinary AES-GCM, within RFC 8452 limits. | Historical baseline definition only; not a distinct implementation or proof. |
| AQS-CS-2 | CS-1 plus versioned envelopes and an outer HMAC-SHA-512 commitment target. | Bind envelope/key/context and reject wrong-key/context attempts before plaintext release. | Code/tests exist; the claimed CMT-4/full-commitment property has no proof. |
| AQS-CS-3 | CS-2 record layer plus .NET ML-KEM-768 and ephemeral P-256 ECDH, transcript-derived directional keys, bilateral confirmation. | Hybrid key establishment and explicit evidence that peers derived the same session material. | Local provider test passes; custom combiner is unproved, ML-KEM API is evaluation-purpose, and confirmation does not authenticate identity. |
| AQS-CS-4 | CS-3 session plus `AQF4 || uint64_be(sequence) || CS-3-envelope` framing; frame header/sequence and length-prefixed application AAD are fed into the inner authenticated record. | Reject duplicate and out-of-order records within a live session, and authenticate the sequence to prevent header rewriting. | Implemented and covered by tests. Sequence state is process-local; restart requires a new session. Not a new cipher or a stronger AES/ML-KEM primitive. |
| AQS-CS-5 | CS-4 plus ML-DSA-65 signature over a domain-separated hash of the full CS-3 handshake transcript; client verifies against an independently trusted server ML-DSA SPKI before sending key confirmation. | Authenticate server control of the pinned post-quantum signing key and bind authentication to this KEM offer/context. | Implemented and covered by valid/tampered-signature tests when runtime providers exist. Trust provisioning and formal composition proof remain external/open. This authenticates the server to the client only. |
| AQS-CS-6 | CS-5 plus client ML-DSA-65 signature over a role-specific domain, transcript hash, and SHA-512 digest of client verification-key SPKI; server verifies before accepting the existing client key confirmation. | Mutual transcript authentication, bound to both caller-trusted authentication keys and the exact hybrid exchange. | Implemented and covered by valid/tampered-client-signature tests when runtime providers exist. Trust and authorization are still caller supplied; no formal proof/certification. |
| AQS-CS-7 | CS-6 plus canonical `AQS7` context with peer identities, fixed profile/suite, epoch, validity window, and 32-byte challenge; server requires atomic one-use challenge consumption. | Bind the authenticated exchange to identities and current policy context; reject expired or already-consumed challenges when the replay-store contract is correctly implemented. | Implemented research candidate; 15 local validation groups pass. Only a process-local replay-store test double exists; no formal proof, durable distributed store, or certification. |
| AQS-CS-8 | CS-7 handshake and wire format retained; replace the byte-oriented GHASH/POLYVAL multiplier with an equivalent two-`ulong` scalar kernel. | Preserve exact RFC 8452 behavior while lowering the per-block implementation cost. | Implemented; 1,024 deterministic differential cases and RFC 8452 KAT pass. One local microbenchmark measured 22.19 ms versus 62.92 ms for 50,000 kernel blocks; not a full-record or portable performance claim. |
| AQS-CS-9 | CS-7/CS-8 wire and field math retained; parameterize CTR batch processing, use a measured 128-block default, and let the replay store own the final freshness clock. | Reduce provider-call overhead without changing the RFC counter sequence; remove caller time from the atomic replay-consume API. | Implemented; batch-size differential tests cover partial/full boundaries through 1 MiB, one local CTR microbenchmark recorded, and a concurrent replay-store fake allows exactly one of 64 consumers. No production durable store or primitive-strength increase. |

**Three review passes:** (1) primitive review found no defensible path to exceed AES-256 or ML-KEM by relabeling or layering; CS-2's extra commitment tag increases proof and processing cost and remains unproved. (2) key-establishment review found authenticated peer identity and a robust, proved combiner are more valuable than a novel round function; CS-3 supplies exchange/key confirmation, CS-5 authenticates the server, and CS-6 authenticates both peers. (3) protocol review found replay/reordering and downgrade/state handling to be the next gap; CS-4 addresses ordering within a live session, while durable distributed replay state and profile policy remain open. These are scoped system-level improvements, not evidence that AQS is stronger than any established cipher or KEM.

**Top two growth opportunities:** (1) complete mutual identity authorization and define certificate/rotation/revocation policy around CS-6's two signatures. (2) establish restart-safe, distributed replay/rollback and key-epoch policy, including bounded state, crash recovery, and multi-instance behavior. CS-4 implements only session-local sequence state; it does not claim durable exactly-once delivery or global replay prevention. Both target real attack paths and preserve standard primitives.

**Acceleration review:** a local GPU is present, but WSL access from this session returned `Wsl/E_ACCESSDENIED`, and Python CUDA/test packages are not installed in this Windows environment. No AQS GPU fuzzing, local-model review, or performance experiment was run. The NPU inventory returned no visible device in this query. These are tooling/access limitations, not negative hardware capability tests. Accelerator output cannot replace cryptographic proof or independent review.

CS-6 remains a research candidate. “Future production-ready” is a goal, not its current state. Production promotion requires exact wire/key schedule specs, formal security arguments, independent cryptanalysis, interoperable vectors, mutual identity authorization and downgrade behavior, restart/distributed-state handling, side-channel and fault evidence, stable approved primitive APIs, and applicable validation. No present evidence establishes post-superintelligence/AGI immunity or superiority to AES-256, ChaCha20-Poly1305, ML-KEM, or another design.

### 13.10 AQS assurance maturity score (AAMS)

**Score scope:** the AQS-CS-11 to CS-15 library component, repository specification, tests, benchmark record, and migration handoff on the recorded Windows x64/.NET 10 reference host. This is not a score for a customer enterprise, cloud, PKI, firmware, hardware-root, supplier, or data estate. Deployment readiness must be assessed separately with the adopter checklist in [AQS-Crypto-Inventory-and-Migration.md](AQS-Crypto-Inventory-and-Migration.md).

AAMS measures evidence maturity for that scope, not security strength, estimated bits, probability of compromise, production readiness, or algorithm ranking. Award the highest consecutive evidence gate met; do not average partial items. A standardized primitive does not standardize or validate a custom composition.

CIRG recommends continued PQC transition, the highest security level each application can support, hybrids across different mathematical foundations, agility, broader standardized diversity, and collaborative cryptanalysis. NSA's December 2026 guidance calls for inventory and risk triage, prioritizing firmware signatures/hardware roots, validated-product acquisition, fielded-system plans, capacity for agility, and tracking quantum-vulnerable systems. NIST IR 8547 establishes risk-prioritized federal milestones and recommends ML-KEM-768 as a default balance while allowing other parameters for higher security or practical constraints. Federal timelines are not universal private-sector deadlines. References: [CIRG](https://cirg.org/statements/1/), [NSA December 2026 guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), and [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf).

| Level | Evidence gate | AQS-CS-11 to CS-15 component assessment |
| ---: | --- | --- |
| 1 | Intended use, attacker scope, assets, and claims are documented. | Complete in the profile spec. |
| 2 | Runnable code passes selected known-answer, negative, and end-to-end behavior tests. | Complete: 28 local .NET 10 groups pass, including CS-11 to CS-15 handshakes, the continuity chain (bootstrap, advance, desynchronization recovery, fail-closed stripping, binder replay), PSK binding, the exporter, records, replay, downgrade, key-binding attacks, the ratchet boundary, three in-session key updates, and context export/parse. |
| 3 | A versioned normative profile specifies exact algorithms, fields, limits, transitions, and failures for the scoped implementation. | Complete: [CS-11 v1.1](AQS-CS-11-Specification.md), [CS-12 v1.0](AQS-CS-12-Specification.md), [CS-13 v1.0](AQS-CS-13-Specification.md), [CS-14 v1.0](AQS-CS-14-Specification.md), and [CS-15 v1.0](AQS-CS-15-Specification.md). The earlier claim against CS-11 v1.0 was premature, because v1.0 omitted the record-key derivation, acceptance window, state machine, and usage limits. Exactness is now evidenced: a separate, standard-library Python implementation written only from the specifications and RFC 8452 produces vectors that the .NET code reproduces byte for byte, including complete frames opened by real sessions. Neither specification is an RFC or a standards approval. |
| 4 | Component standards/parameter rationale, local provider result, resource evidence, and downgrade rules are recorded. | Complete for the reference host: FIPS 203/204 and RFC 8452 references; a parameter rationale tied to CIRG's highest-supportable-level recommendation and NIST IR 8547; strict per-profile selection; local provider execution; and median-of-rounds handshake/record measurements for CS-11 and CS-12. General platform qualification and adopter sizing remain open. |
| 5 | A component cryptographic inventory and adopter migration handoff cover dependencies, assumptions, legacy readers, operational boundaries, and external evidence responsibilities. | Complete for library scope, CS-11 to CS-15, in [AQS-Crypto-Inventory-and-Migration.md](AQS-Crypto-Inventory-and-Migration.md). This does not prove any customer has completed enterprise inventory or migration. |
| 6 | Independent game-based analysis and concrete bounds cover primitive use, combiner, multi-user setting, and exact composition. | Open: no proof or concrete end-to-end bound. |
| 7 | Independent protocol analysis covers authentication, binding, downgrade, replay, epochs, failures, and recovery. | Open: behavioral tests exist; mechanized proof and durable distributed replay evidence do not. |
| 8 | Binary correctness, constant-time behavior, side channels, memory/fault handling, and platform/provider evidence are independently assessed. | Open: no binary-level or broad cross-platform evidence. |
| 9 | Independent cryptanalysis publishes targets, parameters, tools/model versions, effort/resources, positive and negative findings, and disclosure. | Open: no independent CS-11 to CS-15 campaign or public effort ledger. |
| 10 | Sustained external scrutiny, interoperability, production operation, and applicable certification pass for a frozen declared deployment scope. | Long-term target; no FIPS, CNSA 2.0, PCI DSS, or production approval is claimed. |

The component score is **AAMS 5/10** for CS-11 to CS-15, based on repository artifacts and reference-host runs. Deployment readiness is not scored. Level 6 cannot be reached by repository work alone: it requires an independent game-based analysis with concrete bounds. CS-11 and CS-12 select ML-KEM-1024/ML-DSA-87 in line with CIRG's recommendation to use the highest level an application can support, and NIST IR 8547 permits that choice; adopters still confirm their size and latency budget. Matching CNSA algorithm names does not establish CNSA compliance.
### 13.11 Two-pass growth review and recommended next profile

Two independent review passes identify the highest-value next work:

1. **Pass 1 — record primitive and envelope.** AQS-CS-2 adds an outer HMAC-SHA-512 commitment target, but this is a custom composition with another full pass over every record. RFC 9771 identifies full-committing variants of GCM and GCM-SIV. Compare AQS-CKEC to those published constructions and their exact CMT-4 games before deciding whether the custom outer tag is worth its added code, bytes, latency, and proof burden. The additional 256-bit tag is not a 256-bit security claim.
2. **Pass 2 — establishment and protocol.** AQS-CS-2 receives shared-secret bytes from its caller; it does not run ML-KEM, authenticate peers, bind a canonical handshake, or perform bilateral key confirmation. This is the largest system-level security gap. The recommended next design target is an authenticated PQ/traditional hybrid key-establishment profile with a reviewed robust combiner, transcript-bound purpose-specific keys, explicit key confirmation, and fail-closed downgrade policy. Under the exact proof, the hybrid goal is that the session secret remains protected if at least one component remains secure. It does not make AES-256 itself stronger or allow a scalar ranking against ML-KEM.

An `AQS-CS-3` design target SHOULD freeze: exact classical and PQ algorithms/parameters; an approved or independently reviewed combiner; transcript coverage of identities, roles, protocol version, suite, and KEM messages; separate traffic, commitment, and key-confirmation keys; bilateral key confirmation; an AEAD whose required misuse/commitment properties have applicable proofs; and symbolic plus computational proofs for downgrade, replay, key update, and recovery state. The label is a profile/version identifier, not a strength score. For TLS, assess the TLS-specific constructions in [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) and [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html); their security analysis does not automatically transfer to a custom protocol. For a non-TLS protocol, follow [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) and prove the exact combiner and protocol. NIST SP 800-227 recommends key confirmation as part of secure KEM use.

**Optimization priorities:** retain the existing 32-block AES-CTR batching as a correctness-tested implementation change, then benchmark the full AQS-CS-2 path because its HMAC commitment adds work. Profile POLYVAL before attempting a PCLMULQDQ/PMULL path; an accelerated implementation must match independent vectors and pass constant-time and cross-platform review. Evaluate deriving the epoch's separate traffic and commitment keys once in a short-lived, zeroizing session context instead of repeating HKDF for every record, with concurrency and key-lifetime rules proved. Key confirmation is a per-handshake cost and should be measured separately from record throughput. No optimization or profile label establishes stronger primitive security.

The final repository can use this container shape; all TBD values are placeholders, not test vectors:

    {
      "profile": "AQS-256",
      "version": "TBD",
      "construction_id": "TBD",
      "vectors": [
        {
          "id": "TBD",
          "key_hex": "TBD",
          "nonce_hex": "TBD",
          "ad_hex": "TBD",
          "plaintext_hex": "TBD",
          "ciphertext_hex": "TBD",
          "tag_hex": "TBD",
          "expected_result": "VALID"
        }
      ]
    }

### 13.6 Claims AQS-256 may make after the gates

After all gates pass, an AQS-256 release may claim that the named version uses specified standardized components, follows a named hybrid profile, and meets the measured/proved properties under a published bound and implementation model. Each claim must have a closed entry in the evidence ledger defined in §22. It may claim Argon2id raises per-guess cost relative to a fast hash when configured as measured. It may claim nonce-misuse resistance or full commitment only for the exact AEAD construction proven to have those properties.

AQS-256 MUST NOT be claimed to be unhackable, immune to any future AI, stronger than AES-256 in every sense, “256-bit post-quantum secure” based only on a category label, or safe for unlimited users, blocks, or nonce repeats.

## 14. Formal adoption and standardization plan

The plan converts the template into a reviewable spec and makes release decisions machine-checkable. It does not authorize a new cipher to enter production before its construction and proof are selected.

### Phase 0 — Freeze meanings and claims

- Define “stronger” as a property matrix: classical and quantum confidentiality, authentication, nonce misuse, key commitment, password-guess cost, RUP/API behavior, and side-channel evidence.
- Separate AES-256 data-key strength, password-derived KEK strength, ML-KEM parameter selection, and signature identity strength.
- Set target data lifetime, deployment scale, maximum records/bytes per key, maximum failed verification attempts, platform set, and recovery requirements.

**Gate:** Every security claim has a formal game, threat model, bound owner, and falsification method.

### Phase 1 — Select standards and profiles

- For TLS 1.3, compare RFC 10024 SecP384r1MLKEM1024 with the Recommended X25519MLKEM768 group. Record interoperability, compliance, performance, and current registry status.
- Specify ML-DSA-87 authentication and certificate/key binding; do not label Ed25519 plus ML-DSA a hybrid standard without a separate specification.
- Select a concrete AEAD construction with published nonce-misuse and CMT-4 evidence. If no acceptable full-commitment construction is available, mark CMT-4 unsupported and do not claim AQS-256 conformance for multi-key envelope use.
- Select password-based key derivation separately: Argon2id where allowed, or the deployment-approved PBKDF2 profile. Store calibrated parameters with the encrypted key envelope and support parameter migration.
- For a protocol outside TLS, write a separate protocol mapping and proof plan. Do not reuse a TLS group as though its transcript and key schedule automatically transfer.

**Gate:** Every algorithm has an exact standard/version, identifier, implementation module, parameter set, allowed use, and retirement policy.

### Phase 2 — Normative specification and vectors

- Freeze serialization, KDF transcript, authentication, AAD, nonce rules, key epochs, message limits, error behavior, and migration rules.
- Generate independent known-answer vectors and negative vectors from a reference implementation; publish no guessed vectors.
- Define per-user and aggregate usage caps from the selected proof and standards guidance.

**Gate:** Two independent implementations agree on all vectors, reject all invalid cases, and produce identical authenticated transcript and record encodings.

### Phase 3 — Formal and symbolic verification

- Prove the hybrid key-combiner and protocol claims against the exact transcript, identities, suite negotiation, and failure handling.
- Prove or cite applicable AEAD security, misuse-resistance, full-commitment, multi-user, and quantum bounds. Do not substitute symbolic protocol verification for a computational AEAD proof.
- Use Tamarin/ProVerif or an equivalent tool for replay, downgrade, authentication, key-compromise impersonation, and epoch-state properties.
- Use EasyCrypt, CryptoVerif, Lean/HOPSCOTCH, or another suitable framework only where the model and theorem match the claim. A Lean-checked theorem is not a proof of code equivalence by itself.

**Gate:** Proof sources, assumptions, libraries, tool versions, theorem statements, and reproducible check logs are pinned in the release evidence.

### Phase 4 — Implementation evidence

- Implement the frozen standardized constructions as a self-contained, separately reviewed low-level library. The AQS runtime MUST NOT call operating-system or third-party cryptographic libraries for cipher, hash, KDF, KEM, signature, or MAC operations. Keep all unreviewed constructions behind a research-only identifier.
- Check constant-time behavior against a defined compiler/runtime/hardware model using suitable static or relational verification, assembly review, and statistical testing. Dudect can detect leakage; a passing run is not a proof of zero leakage.
- Verify the decrypt API never exposes plaintext before required authentication. Streaming uses independently authenticated chunks and a final authenticated manifest.
- Test nonce repeats, counter limits, parallel writers, process restart, cloned/restored snapshots, key rotation, wrong-key envelopes, malformed inputs, entropy-source failure, and hardware-acceleration fallback.

**Gate:** No parser, fallback, entropy-source, acceleration, or streaming path violates the spec; all claimed implementation evidence is tied to the exact binary and target platform.

### Phase 5 — Public cryptanalysis and independent review

- Require at least 24 months of open cryptanalysis after publication of the frozen construction/specification as a project policy floor. The period alone is not evidence of safety or a substitute for review.
- Obtain independent review of the AEAD construction, CMT-4 game, KDF/combiner, authentication format, protocol, storage metadata, and implementation.
- Track every attack, correction, parameter change, and residual risk in a public research ledger if and when release is authorized.

**Gate:** No unresolved blocking finding; a second team reproduces vectors and proof artifacts from source.

### Phase 6 — Machine-enforced inventory and policy

- Generate a CycloneDX CBOM (or a compatible machine-readable cryptographic inventory) per service/build and data class. It records profile/algorithm IDs, versions, parameter sets, provider, use, lifecycle, and policy floor. It MUST NOT include secret key values, passwords, or plaintext.
- Enforce a monotonic minimum profile in configuration and runtime checks. Under a PQ-required policy, legacy ciphers MUST NOT be selected for new encryption or negotiated by fallback.
- Permit old ciphertext to be read only through an explicit, audited migration path. A break-glass exception must be narrowly scoped, time-limited, and logged; “irreversible” policy must not make recovery or data migration impossible.
- Verify downgrade refusal in CI and startup self-tests, including entropy-source, internal-algorithm, and KMS/HSM-adapter failure cases.

**Gate:** Automated policy tests fail the release if a downgrade path, unregistered suite, unapproved KMS/HSM adapter, invalid entropy source, missing CBOM record, or usage-limit bypass is detected.

### Phase 7 — Interoperability and deployment

- Obtain at least two independent implementations and cross-implementation interoperability results before standards submission.
- Measure handshake and record overhead, CPU, memory, storage, latency, operational failure behavior, and KDF resource cost on all supported platforms.
- Keep publication and external standardization behind the user's explicit authorization; current research stays local.
- Pilot only after operations verify the internal algorithm selection, entropy source, key rotation, recovery, backup restore, epoch handling, and the PQ-required policy.

**Final conformance claim:** AQS-256 may be called conformant only after the exact construction, proof bound, implementation model, test vectors, CBOM schema, and gates in §§22–23 are frozen and independently reviewable. Until then it remains a research specification template, not a stronger replacement cipher.

## 15. Multi-cloud KMS and confidential-compute enforcement

This section adds a key-custody control profile around AQS-256. KMS policies do not strengthen an AEAD construction or make a key mathematically irreversible. They can restrict who may unwrap a data-encryption key and under which measured workload identity and context.

The KMS layer should wrap AQS data keys, not encrypt arbitrary database records directly. The exact data-key length and split are OPEN until the AEAD construction is fixed; do not standardize a 512-bit DEK merely to match the rejected SIV-256 K1/K2 sketch.

### 15.1 Common invariants

- Use a canonical, versioned, non-secret context containing at least aqs_profile, profile_version, purpose, tenant/database scope, and key identifier. Use profile_version with exact allowed values. A string field named min_profile_version does not perform a numeric minimum-version comparison.
- Bind the context in the KMS wrapping operation and in the AQS record's AEAD associated data where applicable. These are separate authentication layers.
- Context strings, labels, tags, and image digests are not secrets. Never place passwords, key material, or plaintext in them.
- Grant runtime decrypt capability only to the measured workload identity. Separate key-use, key-administration, approval, and audit roles. Remove inherited and alternate grants that could bypass the intended restriction.
- Define provider-specific behavior for rotation and rewrapping. A migration path must not silently create or accept older profile records.
- Treat all example identities, account numbers, project IDs, digests, and policy values as placeholders. Validate the complete effective policy in a non-production account/project with each provider's policy analyzer before deployment.

### 15.2 AWS KMS with Nitro Enclaves

AWS KMS supports kms:RecipientAttestation:PCR0 through PCR conditions for Decrypt and selected data-key operations only when the request includes the signed Nitro Enclave attestation document in Recipient. PCR0 measures the Enclave Image File. With a valid Recipient, KMS returns the decrypted data key encrypted to the enclave's attested public key, so the parent instance does not receive plaintext.

The pasted policy has a fail-open condition-logic defect. AWS ANDs multiple condition keys in one condition block. In a Deny block with several StringNotEquals entries, the Deny applies only when every listed comparison is not equal. A request where the profile matches but the PCR does not can therefore fail to trigger that Deny. Write a separate Deny statement for each required value, or rely on a complete allowlist only after verifying no other IAM policy or grant authorizes use.

Policy pattern (schematic; duplicate the single-key Deny for each required context value and the PCR):

    {
      "Sid": "DenyDecryptWrongProfile",
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "kms:EncryptionContext:aqs_profile": "AQS-256"
        }
      }
    }

The corresponding Allow statement for the named workload role MUST use StringEquals for each required context pair and PCR0. If the context must contain only an exact set of keys, also constrain the multivalued kms:EncryptionContextKeys set with ForAllValues:StringEquals and require each intended pair with its single-valued kms:EncryptionContext:... condition. Do not use a set operator on kms:EncryptionContext:aqs_profile itself. If operators wish to deny unexpected context keys even when another Allow exists, add a separate explicit Deny using the multivalued key condition and validate it with IAM Access Analyzer.

Operational corrections:

- Remove kms:ReEncrypt* from the enclave-attested Allow. RecipientAttestation conditions do not cover ReEncrypt. Do not grant ReEncrypt to the runtime role; if rewrapping is required, use a separate migration role and explicitly bind both source and destination contexts.
- Limit the workload Allow to the required operations, typically Decrypt and a supported GenerateDataKey operation with Recipient. Do not include GenerateRandom unless the design explicitly needs it and its authorization scope has been reviewed.
- The PCR0 condition is only effective when the request supplies Recipient attestation. Merely running the AWS SDK on the host, or sending a caller-provided PCR string as ordinary metadata, is not attestation.
- Encryption-context pair conditions require their values but do not by themselves reject extra context keys. Add a context-key-set rule if the profile requires an exact set.
- An IAM principal tag such as aqs_quorum_approved=true is not a two-person quorum unless tag creation and role assumption are themselves controlled by an independent approval system. A key administrator who can change the key policy can remove its guard statements. Use organization-level guardrails and a separate approval workflow for PutKeyPolicy, CreateGrant, DisableKey, ScheduleKeyDeletion, and other lifecycle/permission changes. No key policy is irrevocable against an authorized policy administrator.

### 15.3 Google Cloud KMS and Confidential Space

Google Workload Identity Federation evaluates attestation claims in the provider's attribute condition and maps selected claims to stable attributes. The documented pattern maps assertion.submods.container.image_digest to attribute.image_digest, checks assertion.swname for CONFIDENTIAL_SPACE, and can check the STABLE support attribute. The KMS IAM binding then names the exact principalSet URI for that workload identity pool and image_digest value. The URI must include the actual project number, pool ID, and mapped digest attribute; principalSet://https://googleapis.com* is not a valid binding.

Do not place raw attestation expressions such as assertion.hwmodel into the KMS IAM condition unless the exact claim is documented for the selected attestation service and mapped through its provider. A container digest attests to the container image identity represented in the token; it does not independently prove trusted source, build provenance, or absence of vulnerable code. Pin and verify build provenance and the production Confidential Space image policy as separate release controls.

Cloud KMS encryption uses additionalAuthenticatedData, which must match on decryption. It is caller-supplied and cryptographically authenticated by KMS, but the KMS IAM binding does not inspect and enforce its value as an authorization condition. The integration adapter must always build the canonical AQS profile context and pass the exact same bytes on decrypt. The `aqs_profile` context field is an integration identifier whose value names the AQS profile. Cloud KMS labels are inventory metadata, not a substitute for AAD or IAM authorization.

Use roles/cloudkms.cryptoKeyDecrypter for decrypt-only workloads and a separate encryption role when needed. The combined encrypterDecrypter role is broader than the requirement. HSM protection_level places key operations in Google Cloud HSM hardware; it does not attest the calling VM or container. Attestation and HSM protection solve different problems.

For key destruction, use the supported organization constraints constraints/cloudkms.minimumDestroyScheduledDuration and constraints/cloudkms.disableBeforeDestroy. A 30-day scheduled-destruction period is a recovery window, not non-bypassable quorum: an authorized principal can restore a scheduled version during the window, and organization-policy administrators control the policy. The unrelated preventServiceAccountKeyCreation constraint in the pasted example does not control KMS deletion or IAM policy changes.

### 15.4 Quorum, split-key, and audit rules

Multi-party approval MUST be enforced by an identity/change-control system, not inferred from a tag or log alert. For sensitive administration, require two independently authenticated approvers over the exact proposed action and policy digest, then issue a short-lived execution identity. Keep the policy-administration account/project, approver identities, and audit destination separate from the workload account/project. Retain an emergency recovery path with explicit, logged approval and post-incident review.

A two-cloud split can ensure that a data key requires shares from both KMS domains only if the split and reconstruction scheme are specified and implemented correctly. If one attested process retrieves both shares, compromising that one process may expose both. Two cloud providers alone do not prove that an attacker must compromise two TEEs, nor do two wrapped components constitute a human quorum. The profile must name where reconstruction occurs, which workload can see each share, how shares are erased, and what happens when one provider is unavailable. Do not claim an increase in AES key-search strength from splitting a key.

Send CloudTrail and Cloud Audit Logs to an independently administered, retention-locked destination. Alert on KMS policy, grant, IAM, key-disable, rotation, and destruction changes. A log stream is not automatically immutable, and a policy-change alert should start a containment and review procedure rather than blindly rotating keys. Automated rotation can create new availability failures or strand ciphertext; define the authorized rotation and rewrapping sequence first.

### 15.5 Enforceable policy gates

Before a release can use the cloud profile, CI and deployment checks MUST verify:

1. The exact profile/version context is set for every KMS wrap/unwrap; missing, altered, or legacy values fail closed.
2. The attestation digest is pinned to the release artifact, including provider-specific measurement semantics; mutable image tags are not accepted.
3. No unapproved human, CI, inherited IAM, grant, or service identity can directly decrypt data keys.
4. All key-policy, IAM, grant, disable, deletion, and recovery paths are enumerated and protected by independent approval.
5. The KMS provider, key ID/version, attestation measurement, profile version, and operation are recorded in the CBOM/audit trail without logging secrets.
6. Policy mutation, missing attestation, missing context, unexpected context keys, provider outage, and stale-version cases are tested with provider-specific analyzers and runtime negative tests.

These controls reduce key-access paths. They cannot make the profile permanently irreversible or protect plaintext from a compromised workload after decryption.

## 16. Information-theoretic profile and the limits of irreversibility

AQS-256 is a computational profile. A separate one-time-pad profile can offer information-theoretic confidentiality, but only by accepting one-time secret material at least as large as the protected message. This is a different product profile, not a faster or stronger drop-in AEAD.

### 16.1 Correct secrecy statement

For an n-bit plaintext M and an independent, secret, uniformly random n-bit pad K used exactly once, the one-time pad C = M XOR K has perfect secrecy:

- For every fixed-length message m and ciphertext c, P(C=c | M=m) = 2^-n.
- Therefore the ciphertext distributions for any two equal-length messages are identical: total variation distance Δ = 0.
- Equivalently, I(M;C) = 0, so observing C gives no information about M beyond the adversary's prior knowledge.

If a real pad is only ε-close to a uniform secret pad under the specified statistical/trace-distance metric, an appropriate composable proof can bound secrecy by ε plus the errors from key generation, extraction, protocol, authentication, and implementation. The exact metric and composition theorem must be named. Pairwise conditional ciphertext distance and mutual information are related but are not interchangeable numeric claims in every model. A bound of 2^-256 is meaningful only when it is derived for the actual finite system and all its composed failure events.

Perfect secrecy hides plaintext content for the modeled fixed-length message. It does not hide message length, timing, endpoints, traffic volume, access patterns, or metadata unless those are separately padded and protected. It does not prevent an adversary from reading the pad, plaintext, or output at a compromised endpoint.

### 16.2 Separate AQS-OTP requirements and authentication

A hypothetical AQS one-time-pad (AQS-OTP) mode, separate from the AQS-256 computational AEAD profile, MUST:

- Use a pad that is uniform (or has a proven ε-closeness bound), independent of the plaintext, shared secretly with the intended receiver, and at least as long as the encoded plaintext.
- Use every pad bit once only. A repeated pad exposes XOR relations between messages and destroys perfect secrecy.
- Track pad ranges atomically across replicas, retries, crash recovery, backup restore, and multi-cloud failover. If uniqueness or entropy accounting is uncertain, stop in ITS-required mode; do not silently reuse pad bytes.
- Define length, framing, padding, replay, and metadata leakage. OTP does not authenticate the ciphertext and is malleable.
- Add a separately proven information-theoretic authenticator, such as a correctly parameterized Wegman-Carter construction with the required fresh secret authentication material. KMAC is computational, so it cannot be used as evidence that the authentication layer is information-theoretic.
- Include key generation, delivery, authentication, storage, deletion, and failure probabilities in the end-to-end claim.

The key-to-payload ratio is at least 1:1 in bits for a basic OTP. A 1:1 quantity alone does not establish secrecy: uniformity, independence, secrecy, one-time use, and endpoint handling are equally necessary.

### 16.3 QRNG, QKD, and computational fallbacks

A QRNG can supply entropy, but a configured health-test threshold such as “0.999 bits per bit” is not a proof that each output bit is independent or uniformly secret. NIST SP 800-90B requires an entropy-source model, min-entropy assessment, conditioning design where applicable, and health tests to detect specified failures. Health tests do not prove that the hardware can never fail or that an output stream is an ideal pad. For a finite AQS-OTP pad, the source/extractor proof must account for adversarial side information and the exact number of bits released.

XORing a fresh uniform secret OTP with KMAC output does not strengthen perfect secrecy; the pad already supplies it. If the QRNG/pad source is defective, KMAC can provide only computational protection under its own key and assumptions. The mode must then be labeled computational, not ITS. A failing entropy source MUST cause a clear error in ITS-required mode rather than an automatic KMAC-only fallback.

QKD may distribute secret key material under a composable security proof and hardware/network assumptions. It uses a quantum channel plus a classical channel that must be authenticated. Information-theoretic authentication for that channel requires an initial shared secret; authenticating only with a computational post-quantum signature makes the authentication claim computational, even if the resulting QKD key has an information-theoretic secrecy proof after acceptance. QKD does not eliminate device, endpoint, relay, key-manager, or side-channel risks and cannot make an ordinary cloud network into an information-theoretic channel by itself.

### 16.4 Rejected AI-specific thresholds

The following proposed targets are not security criteria and MUST NOT appear as conformance requirements:

- “Zero algebraic structure,” “zero learnable structure,” or a fixed algebraic degree such as 2^128. Cryptographic permutations are structured mathematical objects; their round count or algebraic degree does not prove secrecy.
- A differential/linear bias threshold or strict avalanche criterion as a substitute for a reduction. Avalanche tests describe output-bit changes; they do not prove resistance to distinguishing, key recovery, forgery, quantum, or side-channel attacks.
- A flat machine-learning loss landscape or a claim that neural, reinforcement-learning, or symbolic attacks collapse to random guessing. No accepted cryptographic definition derives such guarantees from that condition.
- A passing Dudect threshold as proof of zero leakage. Statistical timing tests are useful evidence for the tested build and machine, not a proof over all processors, runtimes, power/EM channels, fault attacks, or future implementations.
- A sub-millisecond state lifetime as a security proof. Key-state minimization and zeroization are useful controls, but software and enclave zeroization are best-effort properties unless established by the hardware and implementation model.

A one-way key ratchet K(t+1) = KMAC(K(t)) with erasure may help prevent recovery of erased past states from a later state under computational assumptions. It does not provide information-theoretic security or post-compromise security: an attacker who learns the current state can derive future states until fresh independent secret entropy is injected. State-retention limits must be justified by the implementation and threat model, not an arbitrary time threshold.

### 16.5 AQS-256 boundary: OTP/QKD is a separate profile

An AQS-OTP/QKD profile may be specified separately for data classes that can provision and consume one-time pad and authentication material. It is not part of AQS-256 and cannot be advertised as a mode of the AQS-256 computational cipher. Its confidentiality claim is conditional on the OTP/QKD/QRNG assumptions above. Its identity and control-plane claim must separately say whether authentication is information-theoretic (pre-shared secret plus an appropriate universal-hash MAC) or computational (for example, PQ signatures). It MUST NOT inherit the label “information-theoretically secure” for the whole system when any required identity, key-delivery, cloud, or implementation layer relies on computational assumptions.

The separate OTP/QKD profile cannot preserve a 1:1 key-to-payload ratio while also claiming a fast, key-stretched replacement for AES-256-GCM. KMAC, HKDF, AES, ChaCha, and ML-KEM can support efficient computational profiles, but none turns a shorter secret into an information-theoretic one-time pad. The deployment choice is therefore explicit: use AQS-256 with standards-based computational security and bounded usage, or specify a separate OTP/QKD profile with strict entropy inventory, one-time key accounting, information-theoretic authentication, and substantially higher key-distribution cost.

## 17. One-way migration path for existing cipher estates

This migration template is for organizations, platforms, and services currently using AES-256-based profiles or ChaCha20-Poly1305. Treat AES-256 as the block cipher/key size and AES-256-GCM as one specific AEAD mode; identify other AES-256 modes separately. AQS-256 is not yet deployable. Migration begins only after its exact AEAD, wire/storage format, proof dossier, self-contained implementation, entropy source, KMS/HSM adapters, and release gates are frozen. Until then, this section is a rollout design, not an instruction to write production AQS-256 ciphertext.

“One-way” means the policy floor and write path only move to an equal or stronger approved profile. It does not mean deleting all legacy keys before old records and backups have been migrated and verified. It also does not imply that AES as a primitive disappears: if the final AQS-256 construction uses an approved AES-256-based AEAD, AES-256 may remain inside the destination profile. The ratchet blocks return to the old AES-256-GCM or ChaCha20-Poly1305 profiles.

### 17.1 Monotonic profile states

| State | New writes and sessions | Reads | Exit condition |
| --- | --- | --- | --- |
| Inventory | Existing profile only | Existing profile readers | CBOM identifies every algorithm, key, provider, data class, peer, backup, and restore path. |
| Compatibility-ready | Existing profile only until target is approved | Legacy and AQS-aware readers deployed; AQS code remains disabled | Every writer, reader, replica, client, and recovery tool understands the frozen AQS-256 format. |
| AQS cutover | AQS-256 only | AQS-256 plus a restricted legacy-import path | Signed policy floor is committed and all production nodes report AQS-256 capability. |
| AQS-only | AQS-256 or a later approved profile | AQS-256 or later; legacy decryption disabled | Migration evidence, backup conversion, and key-retirement checks pass. |

Allowed transitions are Inventory → Compatibility-ready → AQS cutover → AQS-only. There is no transition back to legacy writes or legacy negotiation. If AQS-256 has a defect, pause or disable affected operations and move forward to a corrected AQS-256 revision or successor profile. A software rollback is allowed only to a build that still enforces the current profile floor and can read the current AQS format.

### 17.2 Company and platform rollout

1. **Inventory and classify.** Generate a CBOM for binaries, services, SDKs, databases, file formats, message queues, backups, replicas, and third-party integrations. Record exact algorithm/mode IDs, key versions, nonce/tag formats, AAD, data volumes, data lifetime, KMS/HSM location, platform support, and protocol peers. Do not infer AES-GCM from a generic “AES-256” setting.
2. **Freeze the destination contract.** Complete the AQS-256 specification and proof gates before enabling the writer. Freeze record headers, suite IDs, maximum sizes, AAD fields, internal implementation and entropy-source requirements, key context, error behavior, and interoperability vectors. Publish a migration manifest version and signed target-policy epoch.
3. **Deploy readers first.** Roll out AQS-capable binaries to every platform while old writers remain active. New binaries must read and authenticate existing AES-GCM and ChaCha20-Poly1305 records, and must write those old formats only while the signed policy still says Inventory or Compatibility-ready. Check mixed-version interoperability and rollback/restore procedures before cutover. Use representative non-production data and a bounded canary cohort to measure compatibility, latency, throughput, and operational failures. A canary may write AQS records only after the construction and release gates pass; a failed canary pauses expansion and is corrected forward without lowering a committed cohort's profile floor.
4. **Preflight dependencies.** Verify all clients, services, jobs, mobile/desktop releases, agents, cloud regions, HSM/KMS providers, replicas, and disaster-recovery tooling can meet the target profile. Identify offline clients and archival data explicitly. A system that cannot meet the target is blocked from the cutover cohort; it does not silently negotiate a weaker suite.
5. **Commit the one-way floor by cohort.** A quorum-approved, signed policy change advances one tenant or data-class cohort at a time to AQS-256. Store the highest policy epoch in an independently protected, anti-rollback control plane. Require every node in a cohort to load and acknowledge the same epoch before it serves writes. Once committed, that cohort's floor cannot be reduced; pause later cohorts if issues arise. If the policy service is unavailable, fail closed for new writes and handshakes that require AQS; do not assume an older cached policy is current.
6. **Switch to AQS-only writes.** Writers emit only AQS-256 records and protocols negotiate only AQS-256 or a later allowed profile. Enforce this in the application, KMS access policy, service mesh, deployment admission, and CI. Legacy formats become read-only inputs to the migration service; they are never valid output after the cutover epoch.
7. **Re-encrypt online.** Run a throttled background migration and, where appropriate, re-encrypt cold legacy records on authenticated reads. Migrate each record with copy-on-write or an equivalent atomic transaction: read the legacy record, verify its tag and source metadata, construct canonical destination AAD, encrypt using a fresh AQS-256 key/nonce as required by the frozen construction, persist the new envelope, verify it by an independent read, then atomically mark the record migrated. Use compare-and-swap/version checks so concurrent updates cannot be overwritten. Record progress by stable object ID and source/destination version. Pause or resume migration work without changing the profile floor; retries must be idempotent and must never emit a legacy-format record.
8. **Verify the whole estate.** Reconcile record counts and byte counts, authenticate sampled and complete migrated outputs as required by the data class, scan for legacy algorithm IDs, validate replicas and restore points, and produce a signed completion report. A successful application start is not proof that all old records or backups were converted.
9. **Retire legacy access.** After migration and retention requirements pass, remove the legacy-importer role, disable old decrypt operations, revoke old grants, and schedule retirement/destruction of old wrapping keys through the approved quorum. Preserve a recovery window only when required; the window permits controlled recovery/migration, never legacy writes or production legacy negotiation. Final key destruction is a separate, explicitly approved crypto-shredding event.

### 17.3 Record and key conversion rules

- Store an authenticated format/profile identifier and key version with every envelope. The legacy parser may use the old identifier to select a bounded legacy decrypt routine, but it must verify the legacy tag before releasing plaintext to the migration process. Do not trust unauthenticated headers to authorize a downgrade.
- Re-encrypting records and rewrapping keys are different operations. Rewrapping an AES-GCM data key under a new KMS KEK does not convert the data ciphertext to AQS-256. If the goal is an AQS data-protection profile, migrate the data record as well as the key envelope unless the final AQS specification explicitly defines a compatible key-only transition.
- Keep legacy decrypt capability inside a narrowly scoped importer identity and measured workload. Bind source algorithm, tenant/object identity, destination profile, and migration epoch into the migration audit record. The importer must not expose a general-purpose legacy decrypt API to ordinary application code.
- Preserve source ciphertext and migration state until the new ciphertext has been committed and verified. Use encrypted, access-controlled staging; never write plaintext to logs, temporary files, crash dumps, or telemetry.
- Rotate or rewrap KEKs using the provider-specific workflow. Verify that required backups can be restored and migrated before destroying old KEKs. Do not delete legacy keys just to enforce the one-way profile floor while any required ciphertext still depends on them.

### 17.4 Network and service negotiation

During Compatibility-ready, services may advertise AQS-256 support while policy still permits the old profile. At cutover, each tenant or service class receives a signed AQS-256-required policy. Clients authenticate the policy and negotiated profile in the transcript. If a peer lacks support, reject the connection with an actionable upgrade error; do not fall back to AES-256-GCM or ChaCha20-Poly1305. A separate, explicitly scoped migration endpoint may accept legacy ciphertext for conversion, but it must not serve as a general session downgrade path.

For service meshes, RPC systems, and brokers, apply the floor at both ends: clients require the target profile and servers refuse legacy selections. Test proxy termination, retries, session resumption, failover, and old cached configuration, since any of these can reintroduce a weaker suite if the policy is only enforced in one component.

### 17.5 Backup, restore, and disaster recovery

Backups and replicas are part of the migration, not exceptions. Inventory and convert backup generations, snapshots, WAL/archive logs, replicas, exports, and offline media. A restore workflow must obtain the current signed profile floor before the restored system accepts traffic. If a backup contains legacy records, restore it into an isolated migration environment, authenticate and convert the records, verify the result, and only then promote it. Never restore an older configuration snapshot that lowers the profile floor.

Maintain an AQS-compatible recovery build and test it before the one-way cutover. After cutover, recovery may move forward to a newer profile but may not restore legacy write or negotiation behavior. If AQS-256 becomes unsafe, emergency response advances the floor to a repaired or successor profile and re-encrypts affected data; it does not reopen the retired AES-GCM or ChaCha20-Poly1305 profile.

### 17.6 Migration acceptance gates

- AQS-256 has passed the construction, CMT-4, nonce-misuse, self-contained implementation, entropy-source, independent-review, performance, and applicable compliance gates in §§13–14 and 18–23.
- All source formats and all active/offline consumers are inventoried; every unsupported dependency has an owner and a cutover decision.
- The AQS reader is deployed and interoperable everywhere before the write floor changes.
- The one-way policy epoch is signed, quorum-approved, anti-rollback protected, and enforced in every writer, peer, KMS path, and restore process.
- CI rejects new legacy encryption calls, old profile IDs, stale policy epochs, missing CBOM entries, and downgrade test cases.
- Migration is idempotent, atomic, auditable, restartable, and tested against concurrent writes, crashes, partial backups, and provider outages.
- Completion evidence proves no production writes or negotiated sessions use the legacy profiles. Legacy keys are retired only after migration, recovery, and retention checks pass.

This path aims for no downtime where platforms support rolling deployment and atomic conversion. It cannot promise zero interruption for unsupported peers, offline archives, unavailable KMS providers, or unrecoverable legacy corruption. The one-way guarantee is about profile policy and write behavior: once cutover is committed, the system never resumes AES-256-GCM or ChaCha20-Poly1305 writes or negotiation.

## 18. Standalone low-level library target: `System.Aqs.Cipher`

> **Status of this section.** Sections 18.1 to 18.15 describe a *target* architecture. The code in `src/System.Aqs.Cipher/` does not match it: it has about 20 source files, no NativeAOT build, no C ABI exports and no `AqsKeyHandle`, and `AqsKeyControl.cs` holds only key-management interfaces and a small service. The three-file limit, the C ABI and the host-process split are planned, not implemented, and are not part of what is submitted for review. The implemented protocols are specified in `docs/AQS-CS-*-Specification.md`.

This is the target architecture for one self-contained AQS library package, targeting `.NET 10` (`net10.0`), with a stable native C ABI for non-.NET consumers. It is a design plan, not an existing implementation or a production-ready cipher. The package owns AQS encryption and decryption and the internal cryptographic building blocks selected by the final profile. It MUST NOT claim a novel cipher, post-superintelligence guarantee, or security level that the selected construction and evidence do not support.

### 18.1 Library and dependency boundary

- The managed assembly identity remains `System.Aqs.Cipher`; its public namespaces are `System.Aqs.Control`, `System.Aqs.Cipher.Algorithms`, and `System.Aqs.Provider`. The single package exposes profile-bound APIs for authenticated encryption/decryption, post-quantum key establishment, key derivation, key lifecycle operations, and versioned envelope encoding. Namespace names do not create separate assembly or process security boundaries.
- The Advanced Quantum-Safe Cryptography profile uses the .NET 10 `System.Security.Cryptography` AES block primitive and HMAC-SHA-512 implementation; this is an explicit platform dependency within the .NET 10 shared framework and adds no NuGet package. No OpenSSL, Bouncy Castle, Tink, or other separate cryptography package is referenced directly by this project. The POLYVAL/GCM-SIV composition and candidate key schedule are implemented in the AQS source. Provider/runtime behavior and module-validation status remain platform-specific and must be recorded; this exception does not imply FIPS validation.
- The library MUST NOT invent a PRNG or seed one from clocks, process IDs, or ordinary application data. It accepts an explicit entropy-source interface and may include a narrow operating-system CSPRNG adapter; entropy acquisition is the only system cryptographic service boundary. If the approved entropy source is unavailable or fails a health check, key generation and encryption fail closed.
- Cloud integration uses a narrow key-protection interface and host-supplied authenticated transport. Provider SDKs are not required by the core package and MUST NOT supply AQS data-encryption algorithms. Provider adapters may request wrap/unwrap or data-key operations for KEKs, subject to each provider's supported API and policy.
- KMS/HSM protects keys and enforces access policy; it does not establish the security of the AQS AEAD. No provider's algorithm, attestation, or compliance status transfers automatically to the `System.Aqs.Cipher` module.

### 18.2 Internal modules and API safety

| Internal module | Responsibility | Required boundary |
| --- | --- | --- |
| AEAD | The exact finalized AQS record encryption and decryption construction | Use a published construction with a matching proof for every claimed property. No custom AES-CTR/KMAC or other unproved composition. |
| PQ key establishment | ML-KEM from FIPS 203, if the final protocol profile includes a KEM | Implement the exact selected parameter set, encoding, implicit-rejection behavior, and current errata. A KEM is not itself an AEAD. |
| Key derivation and domain separation | Derive purpose-separated record, wrap, and session keys from authenticated inputs | Freeze the KDF, labels, transcript inputs, lengths, and failure behavior in the profile. |
| Signature support | ML-DSA from FIPS 204 or another profile-required standardized signature | Signatures authenticate policy/artifacts; they do not encrypt data. A hybrid signature requires a separate exact specification. |
| Entropy and key lifecycle | Key generation, key handles, usage accounting, rotation metadata, and zeroization routines | Never expose secret arrays through public APIs; fail closed on entropy, counter, or lifecycle-state errors. |
| Encoding and parser | Versioned, canonical envelope and context encoding | Bound all lengths before allocation; reject unknown profile IDs and ambiguous encodings. |
| Key-protection adapters | Homegrown key-management hooks and AWS, Azure, Google Cloud, and Oracle KMS/HSM wrap/unwrap integration | Treat remote KEKs as provider-managed. Bind tenant, object, profile, purpose, and key version into authenticated context. |

The public API MUST have a safe authenticated-encryption shape such as `Seal` and `TryOpen`; exact method names and signatures remain open until the construction is frozen. Decryption MUST not make plaintext visible to its caller before authentication succeeds. Large-object APIs must either stage plaintext privately until the complete object and manifest verify, or define independently authenticated chunk semantics that make the release boundary explicit. A failed authentication clears the destination buffer where the platform permits and returns a uniform failure result.

### 18.3 Homegrown key management and multi-cloud use

The library can support an in-house key-management service and enterprise deployments across AWS KMS, Azure Key Vault/Managed HSM, Google Cloud KMS, and Oracle Cloud Infrastructure Vault/HSM through the key-protection interface. The AQS library encrypts the application data locally; a provider normally protects the data-encryption key under a KEK. Cloud APIs and supported wrapping mechanisms vary, so each adapter MUST pin the exact provider, key version, operation, context, region, and authorization policy. AWS describes data keys used outside KMS; Google documents local DEK encryption followed by KMS wrapping; Azure Managed HSM exposes wrap/unwrap operations for supported key types; OCI separates key management and cryptographic endpoints. These are key-custody integrations, not evidence that the services run AQS-256 ([AWS KMS data keys](https://docs.aws.amazon.com/kms/latest/developerguide/data-keys.html), [Google Cloud KMS envelope encryption](https://docs.cloud.google.com/kms/docs/envelope-encryption), [Azure Managed HSM key operations](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details), [OCI Vault key operations](https://docs.oracle.com/en-us/iaas/Content/KeyManagement/Tasks/managingkeys_topic-To_enable_a_key.htm)).

The integration MUST state what multi-cloud mode means. Independently wrapping the same DEK in AWS and GCP, for example, provides alternate recovery paths if either wrapped copy is accepted; it does not create a two-provider quorum. A quorum design requires a specified, reviewed threshold scheme or independent mandatory approvals, plus a clear reconstruction location and share-erasure policy. Never infer that two cloud brands or two HSMs alone double the security strength.

### 18.4 Performance and memory design

- Optimize only implementations of the frozen mathematical specification. For ML-KEM, use fixed-work polynomial arithmetic, the specified number-theoretic transform and bounded modular reductions; for symmetric operations, use data-independent vector or hardware-instruction paths where the exact construction permits them. Every optimized path must match the reference vectors and pass constant-time analysis for each supported target.
- Keep hot paths allocation-bounded with caller-provided spans or equivalent fixed-size buffers. Bound temporary memory before processing untrusted lengths. Clear secret-bearing stack, pooled, pinned, native, and managed buffers on all reachable exits; document that managed-runtime copies and garbage collection may prevent a literal guarantee that every historical copy is erased.
- Performance claims MUST report throughput, tail latency, CPU cost, peak and per-operation memory, allocations, and power where available on named hardware/runtime/compiler builds. Set platform-specific acceptance budgets before release. Do not trade tag length, key size, usage limits, authentication, constant-time behavior, or downgrade checks for speed.
- Optimization is accepted only when the release evidence ties the binary and its CPU dispatch path to reproducible builds, known-answer tests, differential tests, and side-channel review. A faster benchmark is not evidence of stronger cryptography.

### 18.5 Meaning of irreversibility

Encryption that permits authorized decryption has an inverse operation for a holder of the key. AQS therefore uses “irreversible” only for the one-way profile-policy ratchet and for the computational difficulty of recovering plaintext without key material under a stated security model. A true one-time pad can provide information-theoretic confidentiality only with secret uniformly random key material at least as long as the message, used once and securely distributed; it is not a practical key-stretched cipher. No finite benchmark, entropy score, avalanche test, or AI evaluation proves resistance to every future adversary.

### 18.6 Three-file core source layout

The production cryptographic core is limited to exactly three hand-authored C# source files in the `System.Aqs.Cipher` assembly. Test vectors, formal models, proof scripts, fuzz harnesses, project/build metadata, compliance records, and documentation are separate assurance artifacts and are not counted as runtime cryptographic implementation files. Generated source or hidden cryptographic implementations are not permitted.

Information-theoretic quantities belong in the entropy model, security theorem, and usage bounds; they do not turn AQS-256's computational AEAD into perfect secrecy. A one-time-pad implementation would be a separate profile, not a fourth core file or an undocumented AQS-256 mode.

| Core file | Responsibility | Required contents and limits |
| --- | --- | --- |
| `AqsKeyControl.cs` | `System.Aqs.Control` key-control and software security module surface: key hierarchy/lifecycle, policy and version state, opaque handles, entropy contract, provider-neutral custody and repository interfaces, `AqsService` orchestration implementation, and fixed-width C ABI key-management exports | Keep KEKs non-exportable where the provider supports it. Expose only short-lived, bounded DEK use to an authorized AQS workload. Do not export raw secret material through the ABI. Concrete database/provider adapters remain in separately reviewed host integration projects. |
| `AqsAlgorithms.cs` | AQS encryption entry point plus the selected standardized AEAD, ML-KEM/KDF components when required by the profile, exact arithmetic kernels, and encryption C ABI exports | Implement published algorithms and their specified math only. Place any NTT/modular arithmetic and data-independent CPU acceleration here. Keep the construction, labels, encodings, and limits pinned to the proof dossier. Do not add an unproved AI-resistant round or custom primitive. |
| `AqsDecryption.cs` | Separate public decryption entry point, envelope validation, key request, authentication flow, staged plaintext release, error handling, zeroization, and decryption C ABI exports | Must not publish plaintext until the complete authentication boundary for the selected record/object succeeds. Use narrow internal primitive calls from `AqsAlgorithms.cs`; no alternate decrypt fallback or direct legacy parser in this core path. |

This three-file limit is a source-organization constraint, not a cryptographic proof or security boundary. Shared code inside a file must still have narrow internal interfaces, independently reviewable functions, exact tests, and formal correspondence to the specification. The file count cannot replace separate process identities, KMS policy, memory isolation, or independent review.

### 18.7 Separate vaulted decryption deployment

The library may be deployed as an encryption workload and a separately authorized decryption workload while retaining the same three-file core. The encryption workload receives encrypt/wrap permissions; the decryption workload runs under a distinct service identity in a hardened process or attested confidential-compute environment and receives only the decrypt/unwrap permissions it needs. The key policy binds profile ID/version, tenant/object scope, purpose, key version, and measured workload identity where supported. The decryption workload stages plaintext privately and emits it only after AQS authentication passes; logs, traces, crash dumps, and telemetry exclude plaintext and key bytes.

Cloud KMS/HSM normally protects or unwraps a key; it does not run arbitrary `System.Aqs.Cipher` code. Unless a specific provider offers and validates execution of this exact algorithm inside its HSM, the AQS AEAD runs in the authorized application or confidential-compute workload, and the provider KEK unwraps the DEK for that workload. State this boundary in each deployment profile. A key that leaves the HSM for use in an enclave is not an HSM-confined key, even if attestation restricts its release.

Custom key management can coordinate in-house vaults and AWS, Azure, Google Cloud, or Oracle KMS/HSM through the narrow adapter contract. Provider-specific wrap/unwrap, attestation, auditing, outage, rotation, and recovery behavior must be tested independently. Wrapping a DEK under multiple providers provides multiple recovery paths unless a reviewed threshold-key design or independent quorum makes several parties necessary; it does not establish a cryptographic quorum by itself. The KMS/HSM can protect the decrypt path only when IAM, key policy, workload attestation, host hardening, and the AQS process boundary are all enforced.

### 18.8 Namespace and compiled-artifact map

The three source files use PascalCase namespaces in the one library assembly:

| Source file | Namespace | Main type/API area |
| --- | --- | --- |
| `AqsKeyControl.cs` | `System.Aqs.Control` | Key hierarchy, lifecycle, policy/version state, entropy, custody/repository contracts, SSM operations, and `AqsService` implementation |
| `AqsAlgorithms.cs` | `System.Aqs.Cipher.Algorithms` | Encryption entry point and selected algorithm/math kernels |
| `AqsDecryption.cs` | `System.Aqs.Provider` | Authenticated decryption and staged release |

The three files compile together into the managed assembly `System.Aqs.Cipher.dll` targeting `net10.0`. `System.Aqs.Control` and `System.Aqs.Provider` are namespaces within this assembly, not separate assemblies or hardware boundaries. A second build of the same source produces a NativeAOT shared library for each supported OS/architecture ABI: `System.Aqs.Cipher.Native.dll` on Windows, `libSystem.Aqs.Cipher.Native.so` on Linux, and `libSystem.Aqs.Cipher.Native.dylib` on macOS. The managed assembly is for .NET callers; non-.NET clients call the NativeAOT library. Managed NuGet assets and platform-specific native assets may be distributed in separate packages or runtime-specific folders. PDB, `.dbg`, and `.dSYM` files are symbol/debug artifacts, not separate cipher implementations. Native build outputs are platform-specific and must be built and validated for every supported target.

The encryption service and vaulted decryption service are separate host processes, for example `AqsEncryptHost` and `AqsDecryptVaultHost`, each with its own executable/host DLL and service identity. .NET hosts reference `System.Aqs.Cipher.dll`; non-.NET hosts link the matching NativeAOT shared library. The encryption host must not expose the decryption API and receives no unwrap permission; only the vault host receives narrowly scoped decrypt/unwrap authorization. This separates deployment and key authority, not the physical contents of the shared library binary. If review requires the decryption code to be absent from the encryption binary, the package must instead be redesigned as multiple assemblies; that is a different architecture and is not implied by three source files.

### 18.9 At-a-glance source and deployment flow

| Source | High-level role | Compiled placement | Deployment use |
| --- | --- | --- | --- |
| `AqsKeyControl.cs` | `System.Aqs.Control`: owns key hierarchy/lifecycle, policy/version state, entropy and custody/repository contracts, the `AqsService` orchestration implementation, and key ABI exports | Managed assembly and NativeAOT shared library | Hosted by the separately deployed AqsService host; each caller receives only its authorized key operations |
| `AqsAlgorithms.cs` | Owns the encryption entry point, selected standard algorithms/math kernels, and encryption ABI exports | Managed assembly and NativeAOT shared library | Called by the encryption host and by the common profile engine |
| `AqsDecryption.cs` | Owns envelope checks, authenticated decryption, private staging, release-after-verification, and decryption ABI exports | Managed assembly and NativeAOT shared library | Decryption API is enabled only in `AqsDecryptVaultHost`; the encryption host has no unwrap permission |

For a .NET SDK-style build, the planned managed output is `bin/<Configuration>/net10.0/System.Aqs.Cipher.dll`; its NuGet asset is under `lib/net10.0/`. NativeAOT outputs are under runtime-specific directories such as `runtimes/win-x64/native/`, `runtimes/linux-x64/native/`, or `runtimes/osx-arm64/native/`, with the OS-native extension. Host outputs are separate, for example `AqsEncryptHost.dll` and `AqsDecryptVaultHost.dll`, each under its own host project's `bin/<Configuration>/net10.0/` directory. These are proposed names and paths, not binaries that currently exist. PDB, `.dbg`, or `.dSYM` files carry symbol/debug information; a `.deps.json` belongs to the host runtime deployment and is not another cipher implementation.

### 18.10 SOLID class design in the three physical C# file buckets

The three named `.cs` files are the physical source/class buckets. They compile together into one library DLL; they are not three binaries. Each file may contain a small set of cohesive classes and interfaces, but no file may become a single god class. Class boundaries follow SOLID as follows:

| Principle | Application to `System.Aqs.Cipher` |
| --- | --- |
| **Single Responsibility** | `AqsKeyLifecycle` changes only for key lifecycle policy; key-protection adapters change only for provider protocol mapping; `AqsEncryptor` changes only for the encryption workflow; `AqsDecryptor` changes only for envelope validation, authenticated decryption, and safe release. Mathematical primitive classes change only when their exact standard or approved implementation changes. |
| **Open/Closed** | Add a KMS/HSM or repository integration by implementing the custody/repository contracts defined in `AqsKeyControl.cs` in a separately reviewed host adapter, without modifying encryption or decryption orchestration. Add or revise a cryptographic suite only through a new explicitly specified profile/version and its proof dossier; arbitrary runtime algorithm plug-ins and fallback selection are prohibited. |
| **Liskov Substitution** | Every approved entropy or KMS/HSM adapter must preserve the contract for context binding, key versioning, failure signaling, authorization, and fail-closed behavior. An adapter cannot silently weaken authentication, return a different key, or reinterpret an error as permission to fall back. |
| **Interface Segregation** | Define narrow capabilities such as `IAqsEntropySource`, `IAqsKeyWrapper`, and `IAqsKeyUnwrapper`. Encryption hosts receive only wrap/encrypt capabilities; the decryption vault host receives only the unwrap/decrypt capabilities it needs. Do not give callers a broad provider object that exposes unrelated administrative operations. |
| **Dependency Inversion** | `AqsEncryptor` and `AqsDecryptor` depend on narrow internal abstractions for key access, envelope parsing, and primitive operations, not on AWS/Azure/GCP/Oracle SDK types. Provider adapters are composed at the host boundary. The approved AQS profile remains fixed and versioned even though key-protection implementations can vary. |

The intended class placement is:

- **`AqsKeyControl.cs`** in `System.Aqs.Control` contains `AqsKeyHandle`, key hierarchy/lifecycle and policy/version types, entropy and custody/repository interfaces, and the `AqsService` orchestration implementation. Concrete database (for example SQL Server or MySQL) and provider SDK adapters are composed by the host outside the three-file core. The host receives only the narrower interface appropriate to its role.
- **`AqsAlgorithms.cs`** contains the encryption facade (`AqsEncryptor`), fixed-profile suite descriptor, and internal AEAD/KEM/KDF/math kernels. Keep standardized math, encodings, and any constant-time acceleration together with the construction they implement. Do not make the primitive set dynamically replaceable at runtime.
- **`AqsDecryption.cs`** contains the decryption facade (`AqsDecryptor`), bounded envelope validation, authentication orchestration, private staging buffer handling, and release/zeroization rules. It calls narrow internal algorithm operations from `AqsAlgorithms.cs`; it does not duplicate primitive code or expose a general decryption oracle.

Decryption orchestration is in its own C# file, while symmetric primitive operations may be shared internally where encryption and decryption mathematically use the same operation. This preserves one reviewed implementation of each primitive and does not put a public decrypt API in the encryption host. The actual authority boundary remains the separate host identity and KMS/HSM policy, not the namespace or file name.

### 18.11 Three-level key hierarchy and PCI DSS key-separation review

The AQS deployment profile uses three distinct key roles. These are logical cryptographic roles; the standard does not require each role to reside on its own virtual machine or disk.

| Level | Name and role | At-rest and use rule | Proposed custody boundary |
| --- | --- | --- | --- |
| 1 | **Key-Master Key (KMK)** — root key-encrypting key that protects the Master Key | Prefer non-exportable storage and operations in an HSM/SCD. If represented as shares, use at least two full-length shares generated and handled by an applicable industry-accepted method. Do not store a clear reconstructed KMK on ordinary VM or disk storage. | A dedicated root-key HSM or independent key-custodian security domain. If shares are used, separate their custody and administrative paths; reconstruct or import only through a controlled SCD ceremony where supported. |
| 2 | **Master Key (MK)** — intermediate key-encrypting key protected by the KMK | Store only wrapped by the KMK or non-exportably in an SCD. The MK wraps/unwraps DEKs and is versioned, scoped, rotated, and audited. The wrapping key must be at least as strong as the DEKs it protects. | A separate key-management service/HSM boundary with distinct authorization from the data workload. Use provider-supported wrapping and bind profile, tenant, purpose, and key version. |
| 3 | **Data Encryption Key (DEK)** — key for an AQS record, object, or defined data epoch | Generate from an approved entropy source; use only with the frozen AEAD profile and its usage limits. Store at rest only as an MK-wrapped DEK. Keep cleartext in the authorized encryption/decryption process for the shortest practical operation and never persist it to ordinary disk, logs, dumps, or telemetry. | The data workload receives only narrowly scoped DEK use. A distinct vaulted decryption workload may unwrap/use DEKs under its separate identity and policy. |

The intended envelope is `KMK protects MK` → `MK protects DEK` → `DEK protects data`. It is a key-encryption hierarchy, not three copies or three fragments of one key. A DEK SHOULD be scoped to an object, tenant/data class, or bounded epoch according to the finalized usage theorem. Rotation of an upper-level key SHOULD rewrap child keys where the provider and recovery design allow it; it need not require bulk data re-encryption when the DEK and data remain valid.

**PCI DSS correction and design status.** PCI DSS v4.0.1 Requirement 3.6.1.2 allows secret/private keys protecting stored account data to be stored encrypted under a sufficiently strong KEK kept separately from the DEK, inside an SCD such as an HSM, or as at least two full-length key components/shares using an industry-accepted method. Requirements 3.6.1.3 and 3.6.1.4 address limiting custodians and storing keys in the fewest possible locations. Requirement 3.7 covers the key lifecycle. The standard does not say that the KMK, MK, and DEK each must occupy a separate VM and disk. Separate VMs/disks can be implementation controls, but only if the effective isolation is demonstrated; shared hypervisors, administrators, backup systems, snapshots, storage, or cloud control planes can defeat the intended separation. The relevant PCI text and current document library are linked here: [PCI DSS v4.0.1, Requirements 3.6.1.2–3.7](https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf) and [PCI SSC document library](https://www.pcisecuritystandards.org/document_library/).

**XOR-share rule.** If a 256-bit KMK is represented as two XOR shares, both stored shares must each be 256 bits: choose a uniformly random 256-bit share `S1` and calculate `S2 = KMK XOR S1`; recovery is `KMK = S1 XOR S2`. This is not a 128-bit/128-bit split. A bare XOR example alone does not establish PCI DSS compliance: the share-generation and handling procedure must meet the requirement's approved-RNG-within-an-SCD or ISO 19592/equivalent industry-standard condition, and the QSA must accept the implementation in the assessed environment. A single share must reveal no information about the KMK. No single operator or ordinary workload should be able to retrieve both shares. If shares are combined in software outside an SCD, the reconstructed KMK exists in that process's memory, so the architecture must explicitly assess that exposure rather than call the key non-exportable.

**Recommended AQS deployment profile.** Separate the KMK custody plane, MK/key-management plane, and data-processing plane through distinct identities, least-privilege policies, audit streams, and recovery controls. Use separate VMs/disks where they improve independently administered trust boundaries, but do not treat VM or disk count as the security property. Prefer HSM/SCD custody for root keys and wrapped-key storage for MKs/DEKs. Do not create extra cleartext copies merely to satisfy a “one key per disk” diagram; PCI DSS 3.6.1.4 calls for the fewest possible key-storage locations. A deployment claiming PCI DSS alignment must map these choices to the assessed environment and obtain its QSA/acquirer review as applicable.

**Gap review of the earlier draft.** Earlier sections already described KEK/DEK wrapping, separate encryption/decryption identities, KMS/HSM use, and the need for provider-specific policy tests. They did not define three named key levels, specify full-length-share handling, distinguish logical separation from a PCI-mandated physical layout, or define a safe KMK share-reconstruction boundary. Therefore, the prior design was not enough to support a PCI DSS compliance claim. The additions in this subsection close the documentation gap; they do not themselves prove compliance or validate the implementation.

### 18.12 .NET 10 runtime, native ABI, and language bindings

The core target framework is `.NET 10` (`net10.0`). As of 2026-12-22, .NET 10 is an active LTS release with servicing scheduled through 2028-11-14. Production builds MUST pin an approved SDK/toolchain and remain current on supported .NET 10 security patches; a frozen SDK version is not permission to run an unpatched runtime. NativeAOT is the cross-language delivery path: it compiles the three-file library into a self-contained native shared library that does not require a separately installed .NET runtime. Microsoft documents NativeAOT library exports through methods marked with `UnmanagedCallersOnly` and an explicit entry-point name. See [the .NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy), [NativeAOT libraries](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries), and [NativeAOT deployment](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/).

The exported interface is a versioned, language-neutral C ABI, not a C# object model. Export only fixed-width integers, byte pointers plus explicit lengths, opaque context/key handles, caller-owned output buffers, and stable numeric error codes. Do not pass managed strings, arrays, exceptions, delegates, or runtime object references across the boundary. No exception may cross the ABI. Each exported method validates lengths and arithmetic before access, rejects overlapping buffers unless the contract explicitly permits them, returns a uniform failure code, and leaves output buffers in a documented cleared/invalid state on failure. Key bytes are never returned by an ABI method. The header defines ABI version negotiation, profile/version identifiers, alignment, buffer ownership, thread-safety, and exact status codes.

| Consumer language | Supported call path | Binding rule |
| --- | --- | --- |
| C | Direct C ABI/header | The reference ABI and buffer/error contract. |
| Python | `ctypes` or `cffi` wrapper over the native shared library | Keep the wrapper thin; do not reimplement crypto or retain secret buffers. |
| Rust | `extern "C"` declarations or a generated safe wrapper | Use RAII for opaque handles and explicit zeroization for caller-owned secret buffers. |
| Go | `cgo` wrapper over the shared library | Batch calls to limit FFI overhead; define ownership and avoid keeping secret copies in Go heaps longer than necessary. |
| Java | Foreign Function & Memory API where supported, or a narrow JNI wrapper | Keep JNI/FFM code as marshaling only; never put a second cipher implementation in the Java binding. |
| C# | Direct reference to the `net10.0` managed assembly, or P/Invoke to the same native ABI when a single native engine is required | Both delivery paths must pass the same profile vectors and lifecycle rules. |
| Other languages | A binding generated from the published C header/ABI or a small audited FFI adapter | A new binding is supported only after ABI conformance and memory/error tests pass. |

The planned build matrix is Windows x64/Arm64, macOS x64/Arm64, and Linux x64/Arm64 for explicitly named Linux ABI targets. Linux glibc and musl builds are separate targets and are supported only when each has its own reproducible toolchain and validation. NativeAOT does not provide general cross-OS compilation; build/sign each OS artifact on a native OS runner or dedicated target environment. The exact OS minimum versions and runtime identifiers are release decisions and MUST be published rather than implied by the broad OS names. See [Microsoft cross-compilation guidance](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/cross-compile).

To preserve throughput and reliability, language wrappers SHOULD pass bounded batches and caller-provided buffers rather than make one FFI call per byte or tiny record. The native library MUST document whether each call copies input, owns output, or borrows memory, and for how long. Wrappers must map every native error, cancellation, and allocation failure without fallback to a different cipher or profile. Do not claim better performance until measured end-to-end from each language and OS, including marshalling, allocation, key-service latency, and tail latency.

### 18.13 Language-neutral security and the meaning of irreversibility

The selected construction's security argument is independent of whether its reviewed implementation is called from Python, C, C#, Rust, Go, Java, or assembly. The strongest consistency plan is for every non-.NET binding to call the same NativeAOT implementation, so the wrappers contain no cryptographic math. The proof still covers only the specified construction and assumptions; integration, key custody, memory handling, ABI correctness, and each compiled target require separate review and evidence. Any independent implementation in another language is a new implementation that must pass the full conformance, side-channel, and assurance process.

No library can guarantee that a decrypt-capable system is mathematically irreversible, hide its machine code from a privileged operator, or stop an administrator from replacing/patching the binary or bypassing the API. Native compilation and assembly do not create information-theoretic secrecy. AQS may claim only the proved confidentiality/integrity properties of its frozen cryptographic profile and a separately enforced one-way policy ratchet that refuses legacy profile writes/negotiation after cutover. The downgrade floor must be enforced outside caller-controlled wrappers as well, using signed policy state, key-service authorization, deployment controls, and audited anti-rollback checks. Treat reverse engineering of the binary as an expected condition; no secret algorithm or undisclosed machine-code behavior is part of the security argument.

Every supported target must have the same ABI conformance suite, official known-answer vectors, negative authentication/length/error cases, cross-language differential results, constant-time review for that binary/CPU path, and a signed build manifest tying hashes to source, toolchain, profile revision, and wrapper version. This establishes that the tested language interfaces invoke the intended implementation; it does not prove that arbitrary client code cannot bypass policy.

### 18.14 Optional Software Security Module (SSM)

The SSM is an optional, software-only key-management service for deployments that have no cloud KMS or dedicated HSM. It is not an HSM, does not become a PCI secure cryptographic device (SCD) by name, and cannot provide hardware tamper resistance or keep key material inaccessible to a privileged host administrator. It is a lower-assurance custody option that may be suitable only when its residual risks and applicable assessor requirements are accepted.

**Key hierarchy and persistence.** The SSM MUST NOT store a plaintext KMK in the database or encrypt the KMK under itself. The KMK requires an independent bootstrap trust source. For a software-only deployment, use a reviewed threshold/share method with custodians holding shares through separate access and recovery channels; unlock/reconstruct the KMK only for authorized SSM operations and keep it in process memory for the shortest practical period. Do not put all shares or the full KMK in the same database, host, backup, or administrator domain. Share construction MUST use an applicable accepted method; do not invent a bit-splitting or XOR-share procedure. The database may persist the MK only wrapped under the KMK, and each DEK only wrapped under the MK (or another explicitly specified parent), alongside the AQS ciphertext and authenticated metadata. Database at-rest encryption is an additional layer, not the root trust source.

**Custodian and workload access.** Define separate custodian, SSM operator, application-service, and audit roles. Require a documented quorum (for example, 2-of-3) for KMK initialization/recovery, cleartext manual key operations, policy changes, and destructive actions. Custodians authorize operations and retain their own shares; routine application identities receive only scoped wrap/unwrap or encrypt/decrypt operations for named key versions and authenticated context. The public service API MUST NOT return KMK or MK bytes. If a DEK must leave the SSM for local AQS processing, release it only to the separately authorized encryption/decryption workload, for a bounded operation, with explicit memory and host-compromise risks. MFA, individual accounts, separation of duties, short-lived credentials, request authentication, rate limits, and key-version allowlists are required controls. No single custodian may hold or have held enough shares to reconstruct an m-of-n KMK.

**Software host safeguards.** Run the SSM as a dedicated least-privileged service on a hardened host with signed and timely updates, secure boot where available, restricted administration, host firewalling, mutually authenticated service connections, and minimal installed software. Disable core dumps and swap/hibernation for secret-bearing processes where operationally possible; lock secret memory where supported; clear temporary buffers; and document managed-runtime copy/garbage-collection limits. Protect audit records in a separate append-only destination administered independently from the SSM. Encrypt and separate backups of wrapped key records and recovery material, and conduct controlled restore drills. These controls reduce exposure but do not protect an unlocked software KMK from a sufficiently privileged host compromise.

**Generation and cryptographic operations.** Generate KMK, MK, and DEK material with a suitable approved random bit generator and key-generation process; document source, security strength, generation boundary, and health/failure behavior. Use established key-wrapping and AEAD constructions with explicit context and version binding. Do not use the unproved AQS research construction to wrap production keys until it has an exact specification, proof, implementation review, and applicable validation. A separate source or provider for entropy does not make the SSM itself an HSM or validated cryptographic module.

**Lifecycle state.** Model keys as `created -> active -> decrypt-only -> retired -> destroyed`, with separately authorized transitions and versioned identifiers. New writes use only the active version; reads use only an explicitly referenced, still-authorized version. Rotate/re-wrap MKs and DEKs according to documented cryptoperiod and event triggers. Re-encrypt data when the DEK changes. On suspected compromise, disable affected versions, assess impacted descendants, replace/re-encrypt as required, and retain only the minimum decrypt-only material required by recovery and retention policy. The SSM MUST fail closed if quorum, key version, context, audit, or authorization checks fail.

### 18.15 Software-only quorum SSM modes

The SSM may offer two explicitly distinct modes. Both reduce selected single-person or single-process risks. Neither reproduces the physical isolation, tamper response, or validated security boundary of an HSM/SCD.

**Mode A - quorum-unlocked SSM (deployable baseline candidate).** Keep KMK shares offline or in separately controlled custodian systems. Require a documented threshold (for example, two different custodians out of three) to authorize a time-limited unlock ceremony. The SSM reconstructs the KMK only in its protected process memory, performs a bounded set of operations, then clears working state and returns to locked state. The SSM API accepts operation requests and returns wrapped keys or authorized data results; it never offers a raw KMK export operation. A software administrator with sufficient host privileges can still inspect process memory while the KMK is active, so this mode does not protect against host-root compromise.

**Mode B - distributed threshold operations (research candidate).** Place independent key-service nodes in separate administrative and failure domains. Each node holds only a share of a root key; an exact, independently reviewed threshold/MPC protocol performs the selected wrap/unwrap operation without reconstructing the complete root key on one node. Require a stated corruption threshold, authenticated and replay-protected peer channels, verifiable key generation/share refresh, malicious-node handling, recovery, and a quorum availability policy. Custodian approval is a separate short-lived signed capability bound to key ID/version, profile, tenant, purpose, operation, request nonce, and expiry. Approval tokens do not replace the threshold cryptographic protocol.

Threshold cryptography is an active standardization/research area. NIST's threshold project and NISTIR 8214C provide scope and proposals, not a blanket approval or finalized FIPS profile for every threshold AES/key-wrapping construction. AQS MUST NOT implement a custom threshold primitive for production. This mode remains research-only until its precise primitive/protocol is frozen, formally analyzed, implemented with independent review, interoperably tested, and accepted for the applicable compliance scope ([NIST Threshold Cryptography project](https://csrc.nist.gov/Projects/Threshold-Cryptography), [NISTIR 8214C](https://csrc.nist.gov/pubs/ir/8214/c/final)).

**Trust-domain rule.** Separate nodes only help if they do not share a host administrator, hypervisor, identity root, backup account, deployment secret, or control plane that can extract all shares. Multiple processes or VMs on one host do not create independent trust. If the number of independently compromised nodes reaches the protocol's threshold, the security claim fails. Software thresholding also does not prevent a malicious authorized caller from asking for permitted operations, so policy, rate limits, monitoring, and output controls remain necessary. A DEK or plaintext that must be used by an application can still be exposed in that application's memory; threshold custody does not remove endpoint risk.

**Recommended SSM product posture.** Label Mode A as software quorum custody with explicit host-admin risk. Label Mode B as experimental Advanced Quantum-Safe Cryptography threshold custody and disable it by default. Publish the threat model, threshold, node independence assumptions, recovery and share-refresh ceremony, supported operations, and failure behavior. Never label either mode HSM-equivalent, PCI-compliant, FIPS-validated, or quantum/superintelligence-proof without the corresponding independent evidence and scoped acceptance.

### 18.16 AqsService and abstract key repository

`AqsService` is the named .NET 10 key-management and policy service, replacing the tentative name `AqsKeyService`. Its orchestration implementation and key-related contracts live in `System.Aqs.Control`, the namespace assigned to `AqsKeyControl.cs`. It manages key lifecycle, authorization, policy/version state, audit, and abstract repository/provider plumbing. The library still has exactly three source files and three namespaces: `System.Aqs.Control`, `System.Aqs.Cipher.Algorithms`, and `System.Aqs.Provider`. `AqsService` is not a fourth cryptographic source file. A separately deployed host process runs the service implementation and composes it with concrete storage and custody adapters.

**Responsibilities.** AqsService authenticates calling workloads and custodians; authorizes by tenant, profile, purpose, object, and key version; manages key IDs and monotonic version state; orchestrates generation, wrap/unwrap, rewrap, rotation, retirement, recovery, and destruction; selects the configured custody backend; records audit events; and enforces active/decrypt-only/revoked states and the one-way policy floor. It MUST NOT provide a general raw-key retrieval API. It should expose only scoped cryptographic operations or short-lived opaque operation handles to separately authorized AQS workloads. Key material needed for a local AQS operation may still exist briefly in the authorized process; this is an explicit trust-boundary risk.

**Custody backend.** AqsService uses one configured backend per key role/policy: a cloud or in-house KMS/HSM, or the software-only SSM backend described in Sections 18.14-18.15. `System.Aqs.Control` contains the common key-management contracts and service orchestration; the optional software custody implementation is one backend behind those contracts, not a competing application-facing key API. It can run in-process for a low-assurance local deployment or as a separately authenticated service for additional process/identity separation. A separate process is not hardware isolation; independence depends on host, administrator, identity, backup, and deployment boundaries. Provider identifiers and operations are represented through narrow contracts; provider SDKs and service transports remain outside the three-file core.

**Abstract persistence.** AqsService depends on an `IAqsKeyRepository`-style contract defined in `System.Aqs.Control`, with separately reviewed adapters for databases such as SQL Server and MySQL. Those adapters live in the AqsService host/integration project, not inside the three-file core assembly. Each backend must preserve atomic key-version updates, idempotent lifecycle operations, strict tenant scoping, uniqueness/monotonicity rules, and exact opaque-byte storage. Database-specific SQL, migrations, connection management, retry behavior, and concurrency control are adapter responsibilities; caller-controlled SQL or database values MUST NOT select an unauthorized key.

The repository may persist key IDs/roles/versions/status, parent-key references, provider key references, wrapped MK/DEK blobs, key-use metadata, and AQS envelopes (profile/version, authenticated context, nonce, ciphertext, tag, and wrapped DEK). For a KMS/HSM-managed KMK, persist only its provider reference and version, never its key bytes. For SSM custody, keep KMK shares outside the database in their separately controlled custodian channels; if an encrypted KMK backup is stored in the database, its outer recovery protection MUST depend on material not stored in that same database. the database/SQL Server/MySQL MUST NOT be the sole bootstrap trust source for the KMK.

**Database security contract.** Use separate, least-privileged service credentials and authenticated TLS connections; restrict repository permissions to required tables/procedures; use parameterized statements; protect database logs, traces, backups, replicas, and snapshots; and exclude plaintext keys, passwords, and decrypted values from logs and telemetry. Database-at-rest encryption is defense in depth. Compromise of the database alone must not grant KMS/SSM unwrap authority. A database adapter is not accepted merely because CRUD calls work: it must pass access-control, serialization/canonicalization, tampering, concurrency, failure-recovery, migration, backup/restore, and key-version substitution tests.

KMS/HSM operations and database transactions do not share a distributed atomic commit by default. AqsService MUST use a durable, idempotent lifecycle state machine for operations such as rotate-and-rewrap: record intent, perform provider operation, validate result, commit the new version/reference, and safely resume or roll back incomplete metadata changes without enabling stale writes. The service MUST fail closed on inconsistent records, unrecognized versions, uncertain rotation state, provider/database disagreement, or failed audit persistence when audit is required by policy.

| Deployment piece | Role | Key-material boundary |
| --- | --- | --- |
| `AqsEncryptHost` / `AqsDecryptVaultHost` | Separate AQS data-plane workloads using the `System.Aqs.Cipher` library | Receive only operations or short-lived, narrowly scoped DEK use; the encryption host has no decrypt/unwrap permission. |
| `AqsService` | `System.Aqs.Control` service implementation: key-management API, policy/versioning, authorization, orchestration, and audit | Does not expose KMK/MK bytes; delegates custody to the configured backend. A separate host process supplies concrete adapters and runs the service. |
| `IAqsKeyRepository` adapter | Persists wrapped keys, key references, version state, and envelope metadata in a database such as SQL Server or MySQL | Stores wrapped key blobs and metadata only; database access alone cannot unwrap. |
| KMS/HSM or SSM backend | Protects/uses the KMK and/or wrapping keys according to the configured mode | Cloud/HSM is preferred; SSM is optional lower-assurance software custody with the limitations in Sections 18.14-18.15. |

### 18.17 Comparative security assessment: AQS-256, AES-256-GCM, and ChaCha20-Poly1305

This is a comparison of the current AQS research draft with two established AEAD constructions. AES-256 by itself is a block cipher; AES-256-GCM adds authenticated encryption. ChaCha20-Poly1305 is also a complete AEAD. AQS-256 is currently a proposed profile and service architecture, not a fully specified cipher suite. The comparison therefore does not establish that AQS is stronger.

| Property | AES-256-GCM | ChaCha20-Poly1305 | AQS-256 in this draft |
| --- | --- | --- | --- |
| **Construction and status** | AES-256 is specified by FIPS 197; GCM is specified by NIST SP 800-38D. AES uses a 256-bit key and GCM normally uses a 96-bit IV and 128-bit authentication tag. See [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) and [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final). | IETF-specified 256-bit ChaCha20 with Poly1305 authentication, a 96-bit nonce, and a 128-bit tag. See [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439). | Proposed profile and architecture. The exact final AEAD, parameters, combiner, wire format, and theorem remain open. It is not deployable or standards-track. |
| **Classical confidentiality and integrity** | Mature and widely deployed when implemented correctly and used within its invocation limits. No claim in this document identifies a practical break of AES-256 itself. GCM security also depends on nonce discipline and message/key usage bounds. | Mature and widely deployed when implemented correctly. The 256-bit key and Poly1305 tag provide strong protection under the construction's assumptions and nonce rules. | **Not assessable as a cryptographic construction yet.** There is no exact construction or proof from which to derive a comparative security bound. |
| **Nonce reuse** | Reuse of an IV with the same key can severely damage confidentiality and authentication. NIST makes IV uniqueness a central GCM requirement and defines usage constraints. | Reuse repeats both the ChaCha20 keystream and the one-time Poly1305 key; the XOR of the two plaintexts is exposed and authentication is endangered. RFC 8439 requires that the nonce not repeat for a key. | Misuse resistance is a design target only. No construction or theorem has yet established the repeated-nonce leakage bound. |
| **Quantum considerations** | AES-256 does not use a public-key problem vulnerable to Shor's algorithm. Generic Grover search gives an idealized quadratic speedup, so 256-bit symmetric keys remain a common quantum-era hedge; this is not a claim of immunity to all quantum attacks. See [NIST's PQC security criteria](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-%28Evaluation-Criteria%29). | Its 256-bit symmetric key has the same broad generic-search consideration. The AEAD does not itself provide post-quantum key establishment. | The proposed ML-KEM component could provide post-quantum key establishment if the exact protocol, authenticated combiner, parameters, and downgrade behavior are specified and validated. ML-KEM is standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final); it is a KEM, not bulk-data AEAD or peer authentication. See also [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final). |
| **Key commitment and plaintext release** | Do not assume the base GCM construction provides a CMT-4 key-commitment guarantee. An implementation should release plaintext only after successful tag verification. | Do not assume the base ChaCha20-Poly1305 construction provides a CMT-4 key-commitment guarantee. An implementation should release plaintext only after successful tag verification. | The draft requires key commitment and staged plaintext release, but those are unverified requirements until the construction, APIs, proof, and implementation establish them. |
| **Key management and policy** | The AEAD does not prescribe a KMK/MK/DEK service or multi-cloud policy. These controls are supplied by the surrounding system. | Likewise, the AEAD does not prescribe key hierarchy, KMS integration, rotation policy, or anti-rollback controls. | The proposed `AqsService`, key hierarchy, abstract repository, custody adapters, audit, and policy floor could improve operational assurance if implemented and reviewed. They do not by themselves strengthen the cryptographic primitive. |
| **Performance and maturity** | Often benefits from AES hardware acceleration and has extensive implementation and deployment experience. Performance still depends on platform, API, message size, and key-management overhead. | Often performs well in software without AES acceleration and is designed for constant-time-friendly arithmetic. Performance also depends on platform and implementation. | Performance and memory use are unmeasured. ML-KEM handshakes, service/database calls, staging, and policy checks may add costs; benchmark the full path on each supported target before making performance claims. |

**Assessment.** Today, AES-256-GCM and ChaCha20-Poly1305 are established choices with known standards and operational requirements. AQS-256 cannot presently be ranked above them for confidentiality or integrity because its exact construction and independent evidence do not exist. Its potential differentiator is system-level assurance: a carefully composed PQ key-establishment profile, an explicitly selected and proved AEAD, key/version policy, scoped KMS/SSM custody, and enforced migration rules. "Post-superintelligence" is not an accepted security definition and must remain an aspiration, not a guarantee.

If nonce-reuse risk is the immediate design concern, evaluate a published nonce-misuse-resistant construction instead of creating a custom one. AES-GCM-SIV is specified in [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452/); nonce repetition does not cause the same catastrophic failure as ordinary GCM, but it still leaks equality information and has distinct performance, usage, and compliance considerations. Its adoption would still require a profile-specific assessment.

## 19. Ten measurable security measures for AQS

These are acceptance controls, not marketing claims. Each control must be backed by an artifact in the release dossier; a failed or unmeasured control blocks production use.

1. **Standardized mathematics only.** Freeze every primitive, parameter set, encoding, and use against a published specification. Reject custom cipher rounds, ad hoc KDF combiners, neural-generated transformations, and parameter changes without a new review.
2. **Exact security theorem and usage ceiling.** Publish the AEAD and multi-user security games, assumptions, quantum model, query/message limits, and concrete reduction. Enforce per-key data and query ceilings from that theorem. Do not insert a generic `2^-256` claim unsupported by the exact proof.
3. **Post-quantum key establishment.** Where key establishment is required, implement the exact approved ML-KEM parameter set and transcript-bound combiner, and record the selected suite. State its assessed security level from the standard and current analysis; do not equate FIPS security categories with 256-bit quantum strength.
4. **Nonce-misuse resistance with a proved degradation bound.** Select a published construction whose theorem covers nonce repetition and state what leakage remains. Test repeated, adversarial, concurrent, cloned-state, and restored-snapshot cases; tests supplement the proof and do not create the property.
5. **Key commitment and context binding.** Claim CMT-4 only if the selected construction has an applicable proof. Bind profile/version, tenant, object, purpose, and key version in canonical authenticated data. Test wrong-key, cross-tenant, and cross-profile substitution.
6. **No release of unauthenticated plaintext.** Decryption writes into private staging and publishes bytes only after the required tag and object manifest validate. Verify this invariant on every API, including streaming, cancellation, exceptions, and malformed input.
7. **Entropy, key separation, and lifecycle.** Use the approved OS CSPRNG or an explicitly approved entropy source; fail closed on failure. Derive separate keys by purpose and context, bound key lifetimes and usage, rotate/revoke keys, and clear secret buffers with documented managed-runtime limits.
8. **Constant-time binary evidence.** Use fixed-work operations with no secret-dependent branches, addresses, or table indices. Attach source-level and compiled-binary analysis for each supported target; statistical tools such as dudect are supplementary leakage detectors, not proof of zero leakage.
9. **HSM/KMS/SSM custody, separated decryption, and audit.** Prefer HSM/KMS custody for KEKs. Permit the lower-assurance software SSM profile only where its residual host-admin exposure and PCI/security assessment are explicitly accepted; use distinct encrypt and decrypt identities, bind exact AQS context, require quorum for destructive/admin operations, and retain independently protected audit evidence. Test effective policy and negative cases.
10. **Anti-rollback, ABI, supply-chain, and performance gates.** Sign and anti-rollback-protect the profile epoch; reject legacy writes after cutover; publish reproducible per-OS/architecture builds, stable ABI conformance results for every binding, software/cryptography inventory, independent review, official vectors, fuzz results, and named-hardware CPU/memory benchmarks. Fix defects forward to a reviewed AQS revision or successor.

## 20. NIST, PCI DSS, and standards-body compliance path

### 20.1 Compliance status

`System.Aqs.Cipher` is not currently NIST-validated, FIPS 140-3 validated, PCI DSS compliant, or certified by another standards body. Implementing a NIST algorithm or passing its test vectors is not the same as having a validated cryptographic module. NIST states that CAVP algorithm validation is a prerequisite to CMVP module validation, and that algorithm validation alone does not satisfy FIPS 140 module validation ([NIST CAVP](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program), [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final)).

### 20.2 NIST/FIPS path

- Implement only exact standards and approved parameter sets in the compliance mode. Track errata and revisions; the FIPS 203 publication page currently carries a planning note about an issue to be corrected in a future update, so the release checklist must check the live errata before freezing ML-KEM behavior ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).
- Submit the in-house cryptographic module and its approved algorithm implementations to the applicable accredited testing process. A self-contained module can pursue validation; until its exact module, operational environment, configuration, and approved mode appear on the relevant NIST validation records, it MUST NOT be labeled FIPS validated.
- Keep research-only or non-approved constructions out of the validated mode. A feature flag or policy label cannot turn an unvalidated algorithm into an approved security function.

### 20.3 PCI DSS v4.0.1 path

- PCI DSS v4.0.1 is the current PCI DSS revision shown in the PCI SSC document library. Its encryption and key-management requirements apply to the assessed cardholder-data environment and are evaluated in context. PCI SSC defines strong cryptography in terms of industry-tested and accepted algorithms, effective key strength, and proper key management; it recommends at least 128 bits of effective strength for new implementations ([PCI SSC glossary](https://www.pcisecuritystandards.org/glossary/), [PCI DSS document library](https://www.pcisecuritystandards.org/document_library/)).
- A new proprietary AQS primitive cannot be represented as PCI DSS strong cryptography merely because it is called “256,” uses a long key, or claims AI resistance. The library's implementation of standardized algorithms must still be accepted for the use case, and the assessor must review key generation, distribution, storage, rotation, access, retirement, and destruction under the applicable PCI requirements. PCI SSC says encryption alone is not sufficient to remove cardholder data from PCI DSS scope ([PCI FAQ on encrypted cardholder data](https://www.pcisecuritystandards.org/faqs/1086/)).
- For stored account data, map the three-level hierarchy to PCI DSS Requirements 3.6.1.2–3.6.1.4 and 3.7. In particular, document that a DEK is protected by a sufficiently strong, separately stored KEK or an SCD; keep any clear key components accessible to the fewest necessary custodians; and retain keys in the fewest possible locations. PCI DSS does not require one VM/disk per key tier. Where key shares are used, they must be full-length and generated using an approved RNG within an SCD or according to ISO 19592/equivalent industry standard; merely dividing a key into two shorter halves is insufficient. Validate the specific share method, HSM/KMS design, administrative separation, backups, and recovery process with the QSA for the environment ([PCI DSS v4.0.1 text](https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf), [PCI SSC document library](https://www.pcisecuritystandards.org/document_library/)).
- The proposed KMK → MK → DEK chain is a design choice that can support these controls; it is not automatically compliant. Evidence must cover the effective boundaries between key custody, key wrapping, and data processing, including operators, cloud control planes, HSM/SCD behavior, snapshots, backups, disaster recovery, and key reconstruction. A separate VM or disk is not sufficient evidence by itself.
- Before protecting PAN, payment secrets, or banking records in production, obtain written acceptance from the organization's QSA/acquirer as applicable, demonstrate the complete PCI control environment, and verify all provider and key-management requirements. Consider the PCI Key Management and Operations standard where applicable to the managed key service ([PCI KMO](https://www.pcisecuritystandards.org/standards/key-management-and-operations-kmo/)).

### 20.4 Other standards and profiles

FIPS 140-3 validation, PCI DSS assessment, IETF protocol standardization, ISO/IEC security certification, and cloud-provider compliance attestations are distinct programs. AQS must identify which specific standard, version, scope, implementation, and operating mode each claim covers. No single “NIST/PCI compliant” label certifies the whole product or deployment. A standalone implementation can be designed for later evaluation by these bodies, but external acceptance, module validation, and organization-level compliance remain separate release gates.

### 20.5 Use-case boundary: passwords, payment data, and secrets

- **Password storage:** AQS authenticated encryption is not a password hashing scheme and must not replace PBKDF2, bcrypt, or Argon2id for stored password verifiers. Here, `bcrypt` means the password hashing scheme; Windows `BCrypt` APIs are a separate cryptographic API surface. These schemes address offline guessing under different resource models; choose and configure a current password hashing function for the application's policy. Do not encrypt a password verifier with a reversible cipher as a substitute.
- **Passwords used to unlock encrypted data:** A password-derived KDF can derive a wrapping key under a documented cost policy, while a random data key encrypts the data. The password remains the weak input; the KDF does not raise its entropy to the cipher's key length.
- **Secrets and application records:** AQS may be evaluated as a future AEAD data-protection profile only after the construction, implementation, and compliance gates above pass. Use authenticated context and a managed key hierarchy.
- **Credit cards and banking records:** Treat as out of scope for AQS production use until the exact algorithm profile is accepted for the environment, required module validation is achieved, and PCI/security assessors approve the complete deployment. No current claim that AQS is stronger than AES-256 or safe for this data is supported.

### 20.6 SSM compliance and validation gates

A software SSM can be designed to support key-management controls, but there is no single "NIST compliant" label for it. PCI DSS assesses the organization's scoped environment and evidence. A software module can pursue FIPS 140-3 validation, but its exact module version, approved mode, and tested operational environment must be listed on the CMVP certificate before a FIPS validation claim is made. A module that implements approved algorithms or passes algorithm tests alone is not thereby FIPS 140-3 validated. See [NIST CMVP validation guidance](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/Validated-Modules) and [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final).

| Area | SSM design evidence required | Claim boundary |
| --- | --- | --- |
| PCI DSS 3.6.1.2 | Inventory each secret/private key's storage form; show a sufficiently strong KEK is separate from the DEK, or show accepted SCD custody, or show full-length shares generated/handled by the prescribed accepted method | An SSM is not itself an SCD. The encrypted-under-separate-KEK or accepted-share path must be evidenced for every in-scope key; QSA review is required. |
| PCI DSS 3.6.1.3-3.6.1.4 | Custodian and access lists; key-location inventory covering databases, hosts, backups, snapshots, recovery media, logs, and replicas | Access is limited to the fewest necessary custodians and keys remain in the fewest possible locations. |
| PCI DSS 3.7.1-3.7.5, 3.7.7 | Documented generation, secure distribution/storage, per-key cryptoperiod, rotation, retirement/replacement/destruction, compromise response, and prevention of unauthorized key substitution; evidence from operation and restore drills | Every key type has an owner, purpose, version, status, authorized use, recovery path, and retirement/destruction procedure. Keys weakened or suspected/known compromised are removed from active use and handled under the incident process. |
| PCI DSS 3.7.6 | Where personnel perform manual cleartext key-management operations, documented split-knowledge and dual-control procedures plus observation/evidence of ceremonies | This requirement is scoped to manual cleartext key-management operations. Share parts are not made compliant by simply dividing a byte string; generation must follow an accepted method. |
| NIST key generation and lifecycle | Key-generation and lifecycle rationale mapped to [NIST SP 800-133](https://csrc.nist.gov/pubs/sp/800/133/r2/final) and [SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final); entropy/DRBG design mapped to the applicable [SP 800-90 series](https://csrc.nist.gov/Projects/Random-Bit-Generation/); documented key inventory, states, usage periods, recovery, revocation, and destruction | NIST publications provide recommendations and control guidance; a mapping does not validate the SSM or prove its security. |
| NIST FIPS 140-3, if required | CMVP test report/certificate for exact module version, approved mode, build, and operational environment; associated algorithm validation and implementation evidence | Claim only the scope and environments on the active certificate. OS, architecture, .NET, NativeAOT, compiler, or code changes may require evaluation and can fall outside the certificate. |
| Other applicable regimes | Requirement-to-control matrix for ISO/IEC 19790 and ISO/IEC 24759 if module certification is pursued; ISO 19592/equivalent evidence if using secret shares; PCI KMO obligations if providing a managed key service | Standards applicability, certification scope, and assessor acceptance are assessed individually; no blanket cross-standard certification is implied. |

For PCI-scope deployment, map the exact SSM, host, database records, service identities, custodians, and recovery process into the entity's assessment and obtain QSA/acquirer review as applicable. Keep separate production/test keys. Do not market the software SSM as "PCI compliant," "FIPS validated," or equivalent until the exact applicable assessment or certificate supports that wording.

## 21. Executive narrative: why prepare for an AQS migration

Banking institutions, data centers, and technology platforms hold records whose confidentiality and integrity must outlast today's systems, vendors, and threat models. Their exposure comes not only from cryptanalysis, but also from nonce mistakes, uneven key custody, protocol downgrades, inconsistent crypto implementations, and data that remains encrypted for years. Preparing a controlled post-quantum transition now gives these organizations time to inventory dependencies, establish cryptographic agility, and test recovery across applications and cloud regions before an urgent transition is forced on them.

AES-256 remains a strong standardized symmetric primitive; this document does not claim that AES-256 is currently broken. AQS-256's proposed value is a rigorously specified profile and one low-level library that could pair an accepted AEAD with post-quantum key establishment, misuse-resistant operation, key/context binding, and a permanent policy floor. Those properties must be proved and validated in the final construction. A migration from legacy AES-256-GCM or other existing profiles may still retain AES-256 internally if the approved AQS construction uses it; the transition retires the old profile and its downgrade path.

The practical case is to build the migration path before production cutover: deploy compatible readers, test a canary, bind keys through in-house or cloud KMS/HSM policy, re-encrypt data and backups, enforce a signed anti-rollback floor, and retire legacy access after verification. This can be low-disruption where rolling deployment and atomic conversion are supported, but is not guaranteed to be invisible or zero-downtime in every environment. Until the construction, security evidence, NIST/FIPS validation where required, and PCI/security assessment gates pass, AQS-256 is a readiness plan rather than a production replacement for AES-256-GCM.

## 22. Differentiator proof and validation dossier

This section defines what evidence would justify each AQS-256 differentiator. It does not claim that any item has passed. Every row remains **OPEN** until the construction is frozen, artifacts are generated from the exact source and binary, and independent reviewers reproduce the result. A proof is conditional on its formal assumptions; testing and certification answer different questions and cannot replace that proof.

| Proposed differentiator | Required proof or validation artifact | Release acceptance condition | Status |
| --- | --- | --- | --- |
| Post-quantum confidentiality | Exact FIPS 203 ML-KEM parameter set, current errata review, and a reduction for the actual transcript-bound combiner under a named quantum model | The protocol proof covers malformed/failed KEM, peer authentication, suite negotiation, and every downgrade/error path; implementation vectors and applicable algorithm validation pass | OPEN |
| AEAD confidentiality and integrity | Frozen construction plus formal games, theorem, assumptions, concrete multi-user/quantum bounds, and enforceable per-key query/data limits | Bounds are derived for the exact construction and parameter sizes; all limits are in the normative spec and enforced before use | OPEN |
| Nonce-misuse resistance | Applicable published/mechanized theorem that states the repeated-nonce model and exact residual leakage | The API and state manager enforce the theorem's conditions; tests cover repeats, parallelism, restart, clone, and restore cases | OPEN |
| Full key commitment (CMT-4) | A formal CMT-4 game and proof for the complete selected AEAD, including key, nonce, AAD, and plaintext encoding | Claim CMT-4 only if the proof covers the exact construction and wire format; otherwise mark the property unsupported | OPEN |
| No release of unverified plaintext | Refinement or code-level argument for every decryption API, with private staging and complete authentication before publication | Negative tests cover partial reads, streaming, cancellation, exceptions, malformed envelopes, and failed final tags; no caller-visible plaintext escapes | OPEN |
| Self-contained cryptographic implementation | Source/build dependency graph, SBOM/CBOM, binary import audit, reproducible build, and independent code review | No cipher/hash/KDF/MAC/KEM/signature operation delegates to another crypto library; explicitly allowed entropy and host transport boundaries are documented | OPEN |
| Three-file SOLID core and vaulted decryption | Exact three-file source/build manifest, class responsibility/dependency graph, narrow interface contracts, encryption/decryption call graph, separate workload identities, effective vault/KMS policies, attestation evidence where used, and cross-boundary negative tests | SRP/OCP/LSP/ISP/DIP review passes; only the three declared core files contain runtime cryptographic implementation; encryption identity cannot unwrap/decrypt; decryption identity is scoped and releases plaintext only after authentication; provider is not claimed to execute AQS unless it actually hosts the validated code | OPEN |
| .NET 10 and cross-language ABI consistency | Pinned .NET 10 SDK/runtime build record; NativeAOT export/header manifest; per-OS/architecture artifact hashes; C ABI conformance, cross-language known-answer and negative-case results; wrapper ownership/error tests; binary constant-time and supply-chain evidence for each target | Every supported binding calls the frozen profile without alternate crypto fallback; native artifacts and wrappers pass the same vectors and policy checks; unsupported OS/architecture combinations fail closed and are not advertised | OPEN |
| Constant-time and side-channel control | Source and binary analysis under named compiler/runtime/CPU models, with relational/noninterference evidence where available | No secret-dependent control flow or memory address in supported paths; timing tests supplement, rather than substitute for, the analysis | OPEN |
| Entropy and key lifecycle | Entropy-source model, approved source/conditioning/health-test evidence, key-separation proof, usage limits, and lifecycle state model | Entropy failure, counter exhaustion, stale epochs, and uncertain restore state fail closed; zeroization claims state managed-runtime limitations | OPEN |
| Three-level key hierarchy and PCI key custody | KMK/MK/DEK data-flow and trust-boundary diagram; documented wrap hierarchy; full-length share-generation/ceremony evidence if shares are used; HSM/KMS, custodian, backup, recovery, and location inventory; mapping to PCI DSS 3.6.1.2–3.6.1.4 and 3.7 | Each key is stored in an allowed protected form; KEKs are strong enough and separately protected from the keys they wrap; shares meet an accepted method; effective isolation and lifecycle controls are assessed; QSA acceptance is recorded for PCI-scope use. No assumption that separate VMs/disks are mandated or sufficient | OPEN |
| Multi-cloud custody | Effective AWS/Azure/GCP/OCI policy exports, provider-specific negative tests, attestation verification, KMS audit records, and reviewed quorum design if claimed | Each adapter binds profile context and key version; failover behavior is explicit; no claim of extra security from provider count alone | OPEN |
| Software Security Module (SSM) controls | SSM threat model and boundary; KMK bootstrap/share ceremony; custodian/role matrix; host hardening and patch baseline; access/API policy tests; database key-record inventory; independent audit and backup/restore evidence; PCI DSS mapping; exact CMVP certificate/environment if FIPS is claimed | KMK bootstrap is independent of the database; no plaintext KMK/MK persistence or export endpoint; workload operations are scoped and fail closed; PCI/QSA and FIPS/CMVP claims are limited to evidence actually achieved; host-admin memory exposure is explicitly accepted or mitigated | OPEN |
| Software quorum and threshold modes | Separate Mode A ceremony records from Mode B protocol specification; threshold/corruption and availability model; independent-domain evidence; share-generation, refresh, recovery and zeroization evidence; malicious-node and replay analysis; independent formal/implementation review | Mode A explicitly retains host-memory/root-admin risk; Mode B makes no single-node key-reconstruction claim only if its reviewed protocol proves it; no threshold or compliance claim is made from quorum policy alone | OPEN |
| AqsService and repository adapter boundary | `AqsService` implementation in `System.Aqs.Control`; service/API threat model; role and operation matrix; repository contract and database adapter reviews; key-version lifecycle state model; provider binding/context tests; database isolation, TLS, audit, failure/recovery, concurrency and backup evidence | AqsService exposes no raw KMK/MK retrieval API; database records contain only wrapped keys/references and authenticated envelopes; database compromise alone cannot authorize unwrap; incomplete provider/database rotation steps resume safely and cannot enable rollback | OPEN |
| One-way migration | Model-checked policy state machine and negative tests for rollback, stale configs, backup restore, service retries, and mixed-version cohorts | Signed policy epoch can advance only; fixes move to a reviewed AQS revision or successor and never reopen legacy writes/negotiation | OPEN |
| CPU/memory efficiency | Reproducible benchmarks on named target machines, compiler/runtime versions, input distributions, and security configurations | Report throughput, tail latency, CPU, peak memory, allocations, and power where available; performance targets cannot weaken cryptographic checks | OPEN |
| NIST/PCI alignment | Exact CAVP/CMVP certificate and approved operating mode where FIPS validation is required; PCI DSS evidence and assessor acceptance for the target environment | No validation or compliance label appears until the certificate/assessment covers this exact module, version, environment, configuration, and use | OPEN |
| “Post-superintelligence” resilience | A bounded threat model for quantum algorithms, automated protocol exploration, AI-assisted implementation attacks, and operational abuse; separate red-team evidence for each | Do not claim a proof of safety against arbitrary future intelligence. Publish only model-specific properties and residual assumptions | OPEN |

### 22.1 Ordered proof and release gates

1. Freeze the complete AQS-256 construction, API, wire format, assumptions, usage limits, and allowed external boundaries. Before this gate, there is no exact algorithm to prove.
2. Mechanize or independently verify the AEAD, hybrid combiner, key commitment, protocol-state, and one-way policy claims. Keep computational reductions, symbolic protocol proofs, implementation equivalence, and operational evidence as separate artifacts.
3. Produce test vectors from a reference implementation and compare a separately written implementation. Add negative tests, fuzzing, fault injection, side-channel checks, and target-hardware benchmarks.
4. Complete required NIST algorithm/module validation and PCI/other assessor review for each intended regulated deployment. Map each certificate and assessment to the exact build and configuration.
5. Sign a claim ledger that links every external claim to its theorem or test report, artifact hash, toolchain, scope, limitations, and independent reviewer. Any changed algorithm, compiler, hardware path, API, or policy requires impact review and rerunning affected gates.

Until all applicable gates pass, the ledger must show the proposed differentiators as **OPEN / NOT VALIDATED**. A high score in one test, a Lean-checked unrelated theorem, GPU search capacity, or successful cloud attestation cannot close a cryptographic proof obligation.

## 23. GPU and CPU roles

A GPU is used only for breadth: generating public test inputs, fuzz corpora, malformed-envelope cases and randomized differential-test batches, with test keys and synthetic data only. The CPU build is authoritative for correctness, known-answer and interoperability checks, profiling and timing. Accelerator output is never cryptanalysis, a proof or a side-channel result. Each run records the hardware, OS, runtime, worker count, corpus seed, source commit, binary hash and exact command ([AQS-Benchmark-Results.md](AQS-Benchmark-Results.md) lists the benchmark machines).

## 24. AQS-CS-5 implementation and three-pass review

**Pass 1 — primitive boundary.** The existing candidate has no basis for claiming a cipher primitive stronger than AES-256-GCM-SIV or ChaCha20-Poly1305. The meaningful gap is identity: ML-KEM/P-256 key confirmation proves shared-secret possession, not that the client is speaking to the intended server. The research opportunity is to add a standardized post-quantum signature over the exact hybrid transcript. NIST FIPS 204 standardizes ML-DSA signatures; it does not endorse this AQS composition. NIST SP 800-227 provides KEM usage guidance and does not by itself prove the custom combiner.

**Pass 2 — authentication design.** AQS-CS-5 implements ML-DSA-65 server authentication. The server signs `domain || transcriptHash`, where the CS-3 transcript hash covers length-prefixed caller context, ML-KEM-768 and P-256 server public-key encodings, and the complete client offer. The client imports the caller-supplied trusted ML-DSA-65 SPKI, verifies the signature, and only then creates the CS-3 client key confirmation. On success, the peers finish the prior bilateral key confirmation and obtain CS-4 ordered sessions. Server signatures bind auth to the KEM/EPH offer and context. This is authentication layered over prior algorithms, not a new cipher and not an increase in AES-256 key strength.

**Pass 3 — attack-path/implementation check.** The tests check successful CS-5 setup and record delivery and reject a mutated server signature. The signature key must already be trusted: there is no certificate path, client authentication, identity authorization, revocation or rotation, CS-5 negotiation, downgrade prevention, or persistent replay state. The transcript context needs authenticated identity/role/policy and a fresh one-use challenge; these semantics are caller responsibilities. The exact protocol and implementation composition still need proof and independent review. .NET 10 ML-DSA SPKI/signature APIs and ML-KEM APIs used here are evaluation-purpose (`SYSLIB5006`) and platform support varies. No NIST algorithm/module certification follows from API availability.

**Largest two follow-on opportunities:** (1) complete mutual identity authentication with an explicit certificate/trust, authorization, rotation/revocation, and fail-closed profile negotiation specification; (2) make CS-4 replay and epoch state durable and safe across restart, failover, and multiple servers, with a defined atomic storage interface and recovery policy. Both target system attack paths without pretending to improve underlying primitive strength.

**Hardware use:** no GPU/NPU cryptanalysis result is claimed. A local GPU is present. WSL is access-denied in this session, Python CUDA dependencies are absent, and no validated AQS GPU fuzzing or cryptanalysis harness exists. The NPU query exposed no device. The Windows/.NET suite was run on CPU and provides correctness examples only. A later local GPU test campaign can generate public malformed-input/fuzz corpora, but only after building a reproducible harness; it cannot establish a cryptographic theorem or CPU side-channel result.

The CS-5 signature and test are an implementation milestone, not “future production readiness.” Keep all CS-1 through CS-5 profiles research-only until the exact protocol is specified, authenticated peer policy is complete, combiner and signature composition are analyzed, formal and symbolic proofs are produced, independent vectors/reviews pass, APIs stabilize, side channels/faults/platforms are evaluated, and intended compliance validations are complete. No claim is made that CS-5 exceeds AES-256, ChaCha20-Poly1305, ML-KEM, or any known/new cipher, or is unbreakable by future AGI/superintelligence.

## 25. AQS-CS-6 mutual authentication implementation

AQS-CS-6 reuses the CS-3 ML-KEM-768/P-256 exchange, CS-5 server authentication, and CS-4 ordered record layer. The client first verifies the server's ML-DSA-65 transcript signature, then generates a client signature over a CS-6-specific role label, SHA-512 of the client verification-key SPKI, and the CS-3 transcript hash. It sends that signature with the existing client key-confirmation value. The server verifies the client's ML-DSA-65 signature against an independently trusted SPKI and only then calls the CS-3 key-confirmation acceptance path. The server confirmation completes the exchange; records continue to use CS-4 framing.

This adds the system property **mutual transcript authentication under trusted ML-DSA-65 keys**, not a new AEAD, KEM, or block cipher. ML-DSA is standardized by [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), but that standard does not validate this transcript composition. The KEM protocol still requires exact analysis under [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final). Both peers must authorize the caller-provided trust keys; a correct signature from an untrusted or unauthorized key is not authentication of the intended identity. CS-6 does not define certificate validation, identity/role authorization, client credential provisioning, revocation, rotation, downgrade policy, durable replay state, or key recovery.

The test suite checks a valid CS-6 exchange, a valid authenticated record, and rejection of a client signature whose bytes were changed. This is a behavior test only. It is not proof of signature unforgeability in the composed handshake, robust key-combiner security, constant-time behavior, FIPS module validation, or resistance to all quantum/AI/AGI attackers. The .NET ML-DSA and ML-KEM APIs are evaluation-purpose and may change. Keep CS-6 research-only.

Three review passes selected two highest-value follow-ons: (1) add certificate-backed identity authorization and key lifecycle policy to the new mutual-signature flow; (2) add durable, distributed anti-replay and monotonic key-epoch state across crash/restart and multiple servers. No GPU/NPU cryptanalysis was performed: a local GPU is visible, but WSL access was denied and CUDA Python dependencies are absent; no NPU was discoverable. The latest work used the CPU .NET provider for the 14-group correctness suite. These results guide implementation work but do not rank CS-6 above AES-256, ChaCha20-Poly1305, ML-KEM, or any other design.

## 26. Linux test environment

Earlier rounds recorded local WSL2 setup steps; they are not part of this public edition. Linux validation needs OpenSSL 3.5 or later for ML-KEM, ML-DSA and SLH-DSA: `tools/Setup-LinuxOpenSsl35.sh` installs the libraries user-locally, and `tools/Run-LinuxValidation.sh` runs the suite.

## 27. AQS-CS-7 candidate: canonical identity context and one-use challenge

This section is the current implementation and research-plan update and supersedes prior statements that CS-6 is the latest profile or that CUDA/WSL was unavailable. AQS-CS-7 is an experimental protocol profile layered over CS-6. It does not introduce a new cipher, replace the AES primitive, change ML-KEM, or claim that AQS outperforms AES-256, ChaCha20-Poly1305, ML-KEM, or earlier AQS versions.

### 27.1 Three selected opportunities

Three local GPU critique passes and a source review selected these protocol opportunities, ranked by concrete attack surface:

1. **Canonical identity and suite binding.** Replace caller-defined opaque context bytes in the CS-7 path with one canonical structure binding client identity, server identity, AQS7 profile/version, the fixed suite, epoch, issue/expiry times, and a challenge. Both existing ML-DSA-65 transcript signatures and the existing key-confirmation/KDF transcript then bind the same unambiguous bytes.
2. **Freshness with bounded validity.** Use a 32-byte `RandomNumberGenerator` challenge and issue/expiry seconds, with a lifetime of 1-300 seconds. Reject unknown context versions, malformed lengths, non-NFC or invalid UTF-8 identities, excessive lifetime, future-issued contexts beyond a 30-second skew, and expired contexts.
3. **Atomic single-use acceptance.** Require `IAqsCs7ReplayStore.TryIssue` before sending a challenge and `TryConsume` before returning a server session. The interface contract requires exact issued-context validation and an atomic, durable claim shared across replicas; the in-repository tests only use a process-local fake.

These measures can close context-confusion and repeated-handshake acceptance paths when the calling system implements key authorization, challenge issuance, trusted time, and the durable store correctly. They do not add cryptographic key-search strength or prove the primitive composition.

### 27.2 Normative candidate context encoding

The current code encodes:

`AQS7 || version(1) || epoch(uint64_be) || issuedAtUnixSeconds(int64_be) || expiresAtUnixSeconds(int64_be) || challenge(32) || clientIdLength(uint16_be) || serverIdLength(uint16_be) || clientId(UTF-8 NFC) || serverId(UTF-8 NFC)`

The `AQS7` marker and version 1 identify the fixed suite: ML-KEM-768 plus P-256 ECDH, HKDF-SHA-512, ML-DSA-65 mutual transcript authentication, and AES-256-GCM-SIV records. The whole canonical byte string is used as CS-6's protocol context, so it is included in the CS-3 transcript hash, both signature messages, confirmations, and derived session keys. Unknown versions are rejected; there is no negotiated fallback in this API.

The server acceptance order is: check expected context time window; fixed-time compare the received proof context to the server-issued context; verify the existing CS-6 signatures and client key confirmation; atomically consume the challenge; return the server session and confirmation only after successful consumption. Failed replay-store claims dispose the candidate session and return failure. This ordering prevents unauthenticated inputs from consuming valid challenges, but a replay still incurs signature/KEM work. Network services must rate-limit handshake work independently.

### 27.3 Implemented API and limitations

`AqsCs7HandshakeContext.Create/Parse/ToProtocolContext` handles challenge creation and canonical serialization. `AqsCs7ClientHandshake` layers the context onto CS-6. `AqsCs7ClientProof` carries the exact context and client proof. `AqsCs7ServerHandshake.Accept` requires an `IAqsCs7ReplayStore` whose `TryIssue` was called before challenge delivery. The implementation is in the existing `AqsAlgorithms.cs` physical file; test coverage is in `tests/System.Aqs.Cipher.Tests/Program.cs`.

The library does **not** provide a durable replay-store implementation, transactional challenge issuer, identity-to-trust-key directory, certificate chain or revocation processing, distributed trusted clock, cross-region replication policy, or automatic downgrade negotiator. A production replay store must durably record issued challenge state and perform validation plus single-use consumption as one atomic transaction. It must retain state through its expiry window and across restart, failover, backups, and concurrent replicas. An in-memory set is only test support. CS-7 does not create a formal replay theorem, an AEAD commitment proof, a hybrid KEM proof, FIPS/CMVP validation, PCI DSS compliance, or NIST approval.

### 27.4 Review and validation record

A local Phi-4 ONNX model (GPU, WSL2) ran three bounded design-review prompts. The runs generated 465, 799, and 602 tokens at 66.1, 72.0, and 71.9 tokens/second. Its suggestions were treated as brainstorming; technically generic or unsuitable proposals were rejected. The accelerator did not perform cryptanalysis, proof checking, or security-level measurement.

The .NET 10 validation executable passed all 15 groups, including CS-7 canonical context parse/round-trip, unknown-version and expired-challenge rejection, mismatched-identity rejection without replay consumption, successful mutual-authenticated session traffic, and repeated-challenge rejection with a test-only store. These are implementation behavior checks, not a formal proof. The AQS Assurance Maturity Score remains 2/10. Post-quantum/post-superintelligence/post-AGI wording remains an aspiration, not a guaranteed attacker-resistance property.

### 27.5 Next proof and implementation gates

1. Freeze a wire-level spec and independent cross-language vectors for the context and handshake messages.
2. Define and independently review the challenge issuer, identity/key authorization map, trusted time, durable atomic replay store, retention, backup, and failover rules.
3. Model replay, expiry, concurrent duplicate acceptance, crash/restart, clock rollback, downgrade, and cross-tenant identity substitution in a protocol verifier.
4. Prove or obtain expert review of the complete ML-KEM/P-256 combiner, signature/key-confirmation composition, and record protocol under explicitly named adversary models.
5. Test malformed contexts, boundary time values, concurrent claims, fault paths, and cross-platform implementations; conduct independent cryptanalysis and implementation review.
6. Keep CS-7 research-only until stable crypto APIs, interoperability, formal evidence, and applicable certification requirements are resolved.

## 28. AQS-CS-8: protocol assurance retained, symmetric kernel optimized

This update supersedes the CS-7-only current pointer in the preceding section. CS-8 retains the CS-7 handshake context and serialized record format, while the existing AES-256-GCM-SIV implementation now uses an equivalent scalar GHASH/POLYVAL field kernel. CS-8 introduces no new cipher primitive, no neural/AI-generated transform, and no claim of being stronger than AES-256, ChaCha20-Poly1305, ML-KEM, or any earlier AQS profile.

### 28.1 Best three growth opportunities

1. **Protocol assurance remains the primary growth area.** Preserve CS-7's canonical identity/profile/suite/epoch/time/challenge context and require durable, atomic challenge issuance and consumption. The code defines `IAqsCs7ReplayStore.TryIssue` and `TryConsume`, but no persistent SQL or multi-cloud adapter exists. Production assurance depends on those adapters, trust-key-to-identity policy, trusted time, and formal replay/failover analysis.
2. **Optimize the actual symmetric bottleneck without changing the construction.** The current POLYVAL/GHASH kernel was a byte-oriented bit-serial multiplier with an inner loop across 16 bytes for each of 128 bits. CS-8 uses two 64-bit words and the same fixed 128 multiply/reduce rounds. This is a mathematical representation/implementation optimization of the same GF(2^128) operation, not a new cipher.
3. **Keep an independent semantic check beside optimized code.** Retain the original byte-oriented multiplier as an internal test oracle; test the optimized routine against it over deterministic random inputs and preserve the RFC 8452 known-answer test. This helps catch representation/reduction bugs before accepting the optimization.

### 28.2 Kernel details and assurance limits

In the RFC 8452 POLYVAL-to-GHASH representation already used by the source, the optimized multiplier reads the state and block into two big-endian 64-bit limbs, forms the bit-serial input word in the same order as the reference, and performs the same right-shift/reduction recurrence with `0xe100000000000000` masked by the low bit. The loop count is fixed, selection uses masks, and there are no data-indexed tables. Source review does not prove the .NET JIT emits constant-time machine code. Preserve the same RFC output and failure behavior across all target runtimes.

The AQS validation executable passes 16 groups. A new group compares 1,024 deterministic cases against the byte-wise reference; the RFC 8452 AES-256 known-answer test also passes. A one-run local Release microbenchmark measured 50,000 kernel blocks at 22.19 ms (scalar) versus 62.92 ms (reference), approximately 2.84× less elapsed time for that kernel. It is a small local microbenchmark, not a stable benchmark result, full-record rate, end-to-end session rate, or cryptographic-strength measure. Repeat with warmups, multiple samples, target CPUs, representative payloads, memory/GC accounting, and exact build hashes before making a performance claim.

### 28.3 Why no new cipher family was mixed in

Current research reviewed NIST SP 800-232: it standardizes Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, and Ascon-CXOF128, principally as a standardized lightweight family. This may be a candidate for a constrained-device benchmark. It is not evidence that Ascon beats AES-256-GCM-SIV in security, and combining it with AES would not automatically add independent strength. The present target is not an identified constrained device, so adding a second primitive would increase code, vectors, policy, and assurance burden without a measured use-case benefit. If an IoT/low-power target appears, evaluate the standard Ascon suite as a separately versioned interoperable profile and compare its documented security and measured energy/latency; do not call it stronger by default. [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final)

RFC 9771 distinguishes nonce-misuse resistance, key commitment, and full commitment as separate properties. CS-8 inherits existing GCM-SIV behavior; it does not add a proved CMT-4 or full-commitment theorem to AQS's outer HMAC envelope. [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771.html)

### 28.4 CS-8 acceptance gates

- Keep the CS-7 context, replay-store issuance/consumption, key-authorization, and restart/failover gates open until production adapters and evidence exist.
- Differential-test the optimized field multiply across all supported runtimes/architectures; include adversarial boundary cases and broader independent RFC vectors.
- Inspect generated Release binaries for secret-dependent branch/memory behavior and analyze side-channel/fault assumptions. Source-level masks alone are insufficient.
- Run reproducible full AEAD and end-to-end benchmarks with per-platform baselines; do not use the kernel microbenchmark as a rollout speed claim.
- Complete formal AEAD, KEM-combiner, transcript/signature, replay, and key-commitment analysis, then obtain independent cryptanalysis and applicable certification evidence.
- Keep AQS-CS-8 research-only. It has no AQS strength score increase, no FIPS/PCI/NIST profile approval, and no proven resistance to arbitrary superintelligent or AGI attackers.

## 29. AQS-CS-9: replay-store-owned freshness and CTR batching

This section supersedes CS-8 as the current implementation pointer. CS-9 retains the CS-7 canonical context and CS-8 scalar GHASH/POLYVAL kernel. It makes two additional implementation changes: the replay-store owns final challenge freshness validation, and the CTR provider-call batch is tuned to 128 blocks by default. CS-9 does not introduce a new cipher primitive or mathematical security assumption.

### 29.1 Two research iterations and selected protocol opportunity

Two local CUDA Phi-4 review prompts and an independent source/standard review were performed. The local model produced 798 tokens at 54.4 tokens/second and 957 tokens at 67.2 tokens/second; these were advisory design critiques, not cryptanalysis or proof:

- **Iteration 1: replay freshness and race semantics.** The useful risk was that `TryConsume(context, nowUtc)` encouraged replay-store callers to supply time from their own clock, creating uncertainty under host clock rollback or drift. The model's suggested per-context monotonic replay counter was rejected: a one-use server-issued challenge already has the relevant uniqueness property, while a counter introduces state without solving the actual clock-authority boundary. CS-9 changes the contract to `TryConsume(context)`; a production store must use an authoritative backend clock, verify exact issuance and expiry, and perform the claim atomically across all replicas. The server retains an early local expiry check, but it is not the final authority.
- **Iteration 2: CTR batching.** A model suggested batch 64 but supplied unusable example code. I treated that only as a benchmark hypothesis. The actual C# path was parameterized and tested for batch sizes 1, 8, 32, 64, 128, and 256. The measured single-run local optimum was 128; 256 was slightly slower. CS-9 sets 128 as its default and retains a 1-256 internal bounds check.

The test-only in-memory replay store races 64 consumers for one issued challenge and accepts exactly one. This checks the local contract/test fake only. It does not test cross-process or distributed atomicity, backups, restart, or database time. Production must persist the exact issued context and atomically transition it from issued to consumed, use backend-authoritative time, and reject duplicate claims globally. The context must be registered by `TryIssue` before it is sent. A database/KMS-backed adapter is still not included.

### 29.2 Counter-kernel change and local measurement

RFC 8452 forms the AES-GCM-SIV counter block from the synthetic tag with the designated high bit set, increments a little-endian 32-bit counter, AES-encrypts the counter blocks, and XORs the resulting stream with the input. CS-9 keeps these bytes and order unchanged. It adds a bounded batch-size argument and allocates only enough stack space for the remaining batch (up to 256 counter blocks and 256 stream blocks). The .NET provider still performs AES encryption; no secret-indexed table, custom AES round, or new field algorithm was added. [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html)

The single local Release run processed 16 MiB of CTR input per batch setting: batch 1 took 352.82 ms; 8 took 43.76 ms; 32 took 17.64 ms; 64 took 15.97 ms; 128 took 12.43 ms; and 256 took 13.25 ms. This is a microbenchmark on one local target, not an end-to-end GCM-SIV/CS-9 performance claim. The standalone [AQS benchmark record](AQS-Benchmark-Results.md) gives host details, exact commands, both CS-8/CS-9 tables, and repeatability limits. Repeat it with warmed binaries, multiple randomized trials, representative message sizes, GC/allocation measurements, exact CPU/provider/build hashes, and other target architectures before publishing a performance claim.

The test group checks CTR output equality across those six batch sizes at lengths 0, 1, 15, 16, 17, 511, 512, 513, 4095, 4096, 4097, 65,537, and 1,048,579 bytes. The existing RFC 8452 KAT and the CS-8 scalar/reference differential tests also pass. The whole .NET validation executable passed 17 groups.

### 29.3 Standard and proof boundaries

NIST SP 800-227 is relevant to CS-7/CS-9's KEM use, ephemeral-key handling, and key-combination assurance; it does not certify this AQS handshake or the custom hybrid composition. [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)

The batch adjustment changes no cryptographic security game. It does not increase the AES key size, tag size, ML-KEM security category, misuse-resistance theorem, key-commitment property, or post-quantum strength. Source-level counter sequencing and fixed bounded loops do not establish compiled-code constant-time behavior. CS-9 still requires cross-platform RFC vectors, binary/side-channel analysis, a durable replay-store adapter, formal combiner/protocol proofs, independent cryptanalysis, and applicable certification work. Keep CS-9 research-only. No measurable post-superintelligence/AGI guarantee or superiority to AES-256, ChaCha20-Poly1305, ML-KEM, or another known construction is established.

## 30. Review of 2026 mathematical claims and AQS implications

**Review date: 2026-12-23.** This review separates mathematical results from claims about deployed cryptographic security. None of the results below supplies a new AQS cipher primitive, a concrete break of an AQS component, or a justified change to the CS-9 wire format or round function. The useful engineering response is to improve evidence and crypto-agility, not to add bespoke algebra.

| Claim/result | Evidence and scope | AQS consequence |
|---|---|---|
| OpenAI BSD rank result (19 Dec 2026) | OpenAI's preprint claims the rank-equality part of BSD for elliptic curves over Q. It distinguishes this from the refined leading-term formula; the release is research material and has not completed broad independent mathematical review. | BSD concerns rational-point rank and an L-function. It gives no algorithm for the finite-field ECDLP used by ECDSA/ECDH, so no direct P-256 attack or arithmetic optimization follows. `ES256` is the JOSE name for ECDSA with P-256 and SHA-256; P-256 is the curve. Base the PQ migration rationale on known quantum Shor risk, not this theorem. |
| ETH refutation | OpenAI and Anthropic published subexponential-time results for fixed-k SAT/#SAT. The result is asymptotic, not a general-purpose practical solver result. | It changes proofs that explicitly assume ETH/SETH or inherit SAT reductions. It is not itself a cryptanalytic attack on AES, GCM-SIV, ChaCha20, or ML-KEM. Revisit an AQS proof only if it explicitly uses an ETH-dependent reduction and a concrete parameter analysis shows a change. No such dependency is established for this implementation. |
| Anthropic module-lattice quantum algorithms | The November 2026 paper gives quasi-polynomial asymptotic algorithms in specified settings and says these are not practical for ML-KEM/ML-DSA parameter sets. UK NCSC and Singapore CSA state that the published work is not a practical threat to deployed ML-KEM/ML-DSA. | This is relevant ongoing ML-KEM cryptanalysis, but does not justify new AQS lattice parameters. Keep standardized ML-KEM as a separately reviewable KEM and track independent concrete estimates. Do not turn informal `2^1000` operation claims into normative bounds; state assumptions and concrete costs separately from asymptotics. |
| Claimed RH/GRH proof by Levent Alpöge and Claude (announced 20 Nov 2026) | A claim and Lean artifacts are public: an original Lean proof of about 175,000 files, and a much shorter one released on 25 Nov 2026 by Luke Sernau with colleagues at Anthropic and Claude. As of December 2026 the host page's expository papers are works in progress. The outline of the shortened proof (v1.5.15, revised 11 Dec 2026) proves its reduction steps but only states three key theorems, which rest on the Lean development, and the guide to the original proof is labelled a working draft. This is a high-profile claim under scrutiny, not a basis to treat GRH as community-established. | Even if ultimately accepted, RH/GRH would not itself solve ECDLP or Module-LWE, and no concrete AQS attack bound follows. Its possible implications for number-theoretic algorithms merit separate review, but no current AQS arithmetic change is justified. |
| NSA/government migration advisory | Public advisories describe accelerated PQC migration after private disclosures by AI companies. UK NCSC and Singapore CSA say the published lattice results do not practically threaten deployed ML-KEM/ML-DSA. | Continue PQ migration and inventory because ECC is quantum-vulnerable and long-lived confidentiality needs planning. The advisory is a migration signal, not evidence that AQS is stronger or that AES/ChaCha has been practically broken. |

### 30.1 Safe AQS optimization decisions

1. **Do not change cipher math based on these claims.** Keep AES-256-GCM-SIV (RFC 8452) and standardized ML-KEM in the current research composition. Do not add tensor-geometry transforms, SAT-inspired rounds, AI-generated permutations, enlarged tags, or a custom lattice KEM without a formal construction, concrete reduction, interoperable vectors, and independent cryptanalysis.
2. **Add an assumption ledger to future proofs.** Name each exact assumption, parameterization, classical/quantum adversary model, and any ETH/SETH dependence. If an assumption's status changes, revisit the reduction and its concrete bounds rather than changing the cipher by intuition.
3. **Track lattice results with parameter mapping.** Record ring, module rank, modulus, secret/error distributions, sample count, success probability, quantum query/circuit model, gate/depth/space costs, and mapping to FIPS 203 parameter sets. Asymptotic improvements alone do not establish a security level.
4. **Use formal methods for assurance, not as a strength multiplier.** Lean/EasyCrypt/Tamarin and differential tests can expose specification, reduction, protocol, and implementation errors. They do not increase key entropy or AES/ML-KEM security, and proof-assistant acceptance does not replace expert review of the modeled statement and assumptions.
5. **Keep rollout crypto-agile.** Maintain algorithm identifiers, versioned envelopes, explicit KEM/signature policy, vectors, and deprecation planning. Business migration can prohibit downgrade while implementations remain versioned and replaceable as standards evolve; do not freeze an unreviewed research primitive into permanent ciphertext formats.

### 30.2 References

- [OpenAI, BSD rank preprint (19 Dec 2026)](https://github.com/openai/math/tree/main/preprints/On-the-Birch-and-Swinnerton-Dyer-Conjecture-for-elliptic-curves-over-Q-December-19-2026).
- [OpenAI, ETH preprint](https://github.com/openai/math/tree/main/preprints/The-Exponential-Time-Hypothesis-is-False-October-25-2026) and [Anthropic's Lean artifact](https://github.com/anthropics/formal-math/tree/main/eth).
- [Anthropic, galactic quasi-polynomial lattice algorithms](https://www.alphaxiv.org/abs/2611.quantum-algorithms-module-lattices.pdf).
- [UK NCSC statement](https://www.ncsc.gov.uk/sites/default/files/2026-12/NCSC-statement-on-recent-post-quantum-cryptography-research.pdf) and [Singapore CSA advisory](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020/).
- [Alpöge/Claude RH and GRH claim with explanatory materials](https://www.math.uwaterloo.ca/~mrubinst/alpoge_claude_grh/), [Anthropic's earlier zeta-zero result](https://www.anthropic.com/research/riemann-zeta), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), and [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html).

**Conclusion:** these discoveries make AQS proof and assumption tracking more important, but do not justify a new AQS-CS-10 cipher or a superiority claim. The defensible next work is independent review of the existing composition, parameter-aware cryptanalysis tracking, and closing the documented replay-store, interoperability, and implementation-assurance gaps.

## 31. Implementation refinement after the 2026 math review

The reviewed discoveries do not map to a proved improvement of the AES-GCM-SIV or ML-KEM algorithms used by the current AQS research composition. Accordingly, no rounds, field representation, KDF, tag length, envelope encoding, or suite identifier changed. The implementation refinement is limited to secret cleanup in the AES wrapper:

- AES key assignment now copies the key into a short-lived managed array, assigns it to the .NET AES provider, and clears that temporary array in `finally`. This replaces implicit `key.ToArray()` temporaries in AES construction and POLYVAL tag generation.
- AES-GCM-SIV record-key derivation now clears its stack scratch blocks in `finally` and clears partially derived authentication/encryption key arrays if derivation throws.

This reduces avoidable managed-memory exposure; it does not guarantee that the provider, JIT, runtime, or hardware has no internal key copies. It is not a new cryptographic property or a security-strength increase. The source is unchanged on the wire and remains compatible with existing vectors. A Release build of `System.Aqs.Cipher` for `net10.0` succeeded with zero warnings and zero errors. The test suite was not run for this documentation/implementation refinement; run the full vectors and test suite before relying on the changed code. This code remains research-only pending all prior CS-9 gates.

## 32. Two-pass 2026 cryptanalysis review and CS-10 disposition

**Review date: 2026-12-23.** Two passes were used to decide whether newly reported math could safely change AQS cipher construction.

### Pass 1 — map published attacks to exact AQS primitives

Anthropic reports an AI-assisted automorphism/invariant attack specific to HAWK and a Möbius Bridge meet-in-the-middle improvement against a modified seven-round AES-128 target. Anthropic states these findings do not affect production systems; the AES attack does not break full AES, and the HAWK result is scheme-specific. AQS uses the platform AES implementation in AES-256-GCM-SIV, not reduced-round AES-128, and its current protocol candidate uses ML-DSA rather than HAWK. The lattice results remain theoretical at deployed ML-KEM parameters according to the UK NCSC assessment. These results justify adversarial review and crypto-agility, but no parameter adjustment or cipher replacement for this AQS construction.

### Pass 2 — test whether the new mathematical technique transfers constructively

The Möbius Bridge is a cryptanalytic fingerprint/invariant used to reduce work in a particular attack. That is a useful review prompt—look for symmetries, invariants, and state collisions in candidate designs—but it is not a generic cipher-strengthening transform. Adding a Möbius map, extra AES layer, tensor contraction, or AI-designed permutation would add an unproved primitive and would not establish a larger security bound. The ETH and elliptic-curve results similarly do not give a constructive AEAD improvement. A hardware carry-less-multiply POLYVAL path could be a performance experiment, but it would require careful bit-order/reduction proof, constant-time inspection, differential vectors, and matched benchmarks; it is not implemented in this pass.

### Selected implementation refinement

The second assurance pass extended the prior secret-cleanup change to exception paths: AES provider creation disposes the provider on setup failure; POLYVAL/tag-generation stack scratch is cleared in `finally`; and decryption's stack record-key derivation scratch is cleared in `finally`, with partially filled key outputs cleared if the provider throws. These are memory-lifetime improvements only. No new round function, field equation, key schedule, tag, wire identifier, or security assumption was introduced. Interoperable output is intended to remain byte-for-byte unchanged.

### CS-10 status

`AQS-CS-10` is recorded as an **assurance-hardened research revision**, not as a new cipher or a claim of higher cryptographic strength. It incorporates the failure-path clearing changes above and the two-pass review. It does not supersede CS-9's cryptographic construction, and it is not proven stronger than any prior AQS revision, AES-256, ChaCha20-Poly1305, or ML-KEM. No post-superintelligence or AGI security guarantee is established. The implementation remains research-only; build success is not a substitute for the existing RFC known-answer, differential, integration, side-channel, formal-proof, and independent-review gates. The full suite was not run after this pass.

References: [Anthropic's AI-assisted cryptanalysis findings](https://www.anthropic.com/research/discovering-cryptographic-weaknesses) (HAWK and reduced-round AES scope); [UK NCSC assessment](https://www.ncsc.gov.uk/sites/default/files/2026-12/NCSC-statement-on-recent-post-quantum-cryptography-research.pdf) (ML-KEM/ML-DSA practical-threat assessment); [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM standard).

## 33. Alignment with CIRG's lattice assessment and recommendations

Source: Cryptography Incident Review Group, *Initial Assessment of Anthropic's Findings on Lattice Cryptography*, November 30, 2026 ([cirg.org/statements/1](https://cirg.org/statements/1/)). Anthropic shared the underlying results with CIRG members on November 16, 2026. CIRG's assessment is applied as a threat-model and migration update, not as a claim that ML-KEM is broken. It distinguishes structured module lattices (used by ML-KEM and ML-DSA) from unstructured lattices; describes the new quantum algorithm as asymptotic and currently far more expensive than known attacks for NIST parameter sets; and notes that the speedup applies as ring degree `n` grows, while ML-KEM/ML-DSA raise security levels by increasing module rank with `n = 256` fixed. CIRG also reports no improvement in classical attacks on mainstream lattice systems and no quantum improvement against unstructured-lattice systems, and it describes the new theory as meaningful evidence for unstructured-lattice security. To convey scale, CIRG states that even 2^1000 quantum operations would be far below the attack's cost against ML-KEM-512 and ML-DSA-44. It also states that the attack can reasonably be expected to improve soon, and that the key question is whether improvements reduce the cost against the NIST standards (Section 33.5). Preserve these distinctions; do not reduce them to “PQC is broken” or “PQC is unaffected.”

### 33.1 Parameter-selection policy

- **Parameter policy:** CIRG recommends that adopters of the NIST standards "choose the highest security level each application can support." NIST IR 8547 recommends ML-KEM-768 as its default balance and permits higher sets. AQS therefore makes the highest parameter sets the default: CS-11 and CS-12 use ML-KEM-1024 and ML-DSA-87. The structure of the reported attack supports this. Its speedup grows with the ring degree *n*, while ML-KEM and ML-DSA keep *n* = 256 and reach higher levels through the module rank *k*. The burden of proof sits with any **lower** choice: a deployment that cannot carry the 1,568-byte ciphertext or the 4,627-byte signature must record the constraint before using a separately versioned lower profile. The local cost is measured in [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md): about 5 ms for the full mutual handshake on the reference host. Cross-platform provider qualification remains open.
- **No silent downgrade:** Bind selected KEM and signature identifiers into the signed transcript and profile/envelope identifier. If a deployment policy requires ML-KEM-1024 and a peer offers ML-KEM-768, reject the handshake. CS-7 remains a separately versioned compatibility suite; do not negotiate down within CS-11.
- **Signature policy:** Choose the ML-DSA parameter set according to applicable risk, standards, and performance requirements; document separate rationale for signatures and KEMs. Never collapse KEM and signature categories into one AQS strength score.
- **Evidence before rollout:** Record provider/runtime availability, sizes, latency, memory, interoperability, errata impact, validation status, and platform results per parameter set. Do not enable an evaluation-purpose provider merely to claim a higher category.
### 33.2 Mathematical diversity and hybrid policy

The current ML-KEM-1024 + P-256 combination (CS-11, CS-12) has two mathematical bases, and so did the older ML-KEM-768 + P-256 (CS-3 to CS-7). But P-256 is classical ECC and remains quantum-vulnerable. It is a transition hedge against present-day failure of either component under a reviewed combiner; it is not two post-quantum foundations and does not hedge against a Module-LWE break in a quantum-capable attacker model.

**Status against CIRG's hybrid recommendation: not met for KEMs; designed but not shipped for signatures.** Candidates, in order of readiness:

| Role | Candidate | Foundation | Standard status | Local availability | AQS decision |
| --- | --- | --- | --- | --- | --- |
| Signature co-sign | SLH-DSA (e.g. SLH-DSA-SHA2-256s, 29,792-byte signature, 64-byte public key) | Hash functions only | FIPS 205, final | .NET 10 API present; `SlhDsa.IsSupported` = False on the Windows reference host; Ubuntu 24.04's OpenSSL 3.0 predates SLH-DSA | First diversity step. Require ML-DSA-87 **and** SLH-DSA over the same transcript, with both SPKIs bound (CS-12 already binds signer keys). Ship only on a platform with a validated provider. |
| KEM | FrodoKEM | Unstructured LWE, the family CIRG's evidence favors | Not a NIST standard; international standardization in progress | No .NET provider | Track; prototype only behind a separately versioned profile with external vectors |
| KEM | HQC | Codes | Selected by NIST; final standard pending | No .NET provider | Adopt after the final FIPS and validated providers exist |
| KEM | Classic McEliece | Codes | Not a NIST standard | No .NET provider | Large public keys; evaluate only for static-key use cases |

AQS will not ship an in-house KEM or signature implementation to tick this box; an unvalidated new implementation is a larger risk than the one it hedges. For mathematical diversity, keep the suite architecture replaceable and assess independently standardized KEMs from different foundations. NIST IR 8547 reports HQC selected for standardization as a code-based alternative, but it is not yet a final published FIPS standard. Do not deploy HQC as if it were a final FIPS standard. Do not invent a dual-KEM combiner or assume concatenating secrets automatically gives a security hedge. Use NIST SP 800-227 combiner guidance where applicable and require an exact theorem, independent cryptanalysis, interoperable vectors, and protocol review before adoption.

### 33.3 Agility and collaborative review gates

1. Assign stable suite IDs to KEM, signature, KDF, AEAD, and parameter set. Bind them into handshakes, transcript signatures, envelopes, and audit/CBOM events.
2. Enforce a configured minimum parameter set before key establishment. Allow historical profile readers only for authorized decryption/migration; reject downgrade for new encryption and sessions.
3. Give any future code-based or revised ML-KEM suite a new profile version, vectors, benchmarks, proof, provider qualification, migration map, and recovery plan.
4. Maintain a cryptanalysis record with target/version, parameter set, attack model, data/time/memory, tools and model versions, research effort, negative results, and independent reproduction. Share findings responsibly with standards reviewers and affected maintainers.
5. Keep separate evidence for the mathematical primitive, KEM combiner, protocol state machine, implementation, side channels, and compliance. Formal correctness of one component does not prove the whole AQS composition or establish PCI/NIST compliance.

### 33.4 Implementation status and remaining gap

The existing `AqsCs7*` API remains fixed to ML-KEM-768 and ML-DSA-65. A separate `AqsCs11*` path now implements ML-KEM-1024 / ML-DSA-87, emits the distinct `AQH11` offer and CS-11 envelope marker, and rejects CS-7/768 offer identifiers and lower-parameter keys. `AqsSessionBootstrap.StartClient(...)` is the default entry point for new sessions and intentionally has no downgrade/fallback option. On the current local .NET 10 provider, the end-to-end high-parameter handshake and record exchange passed. The new code uses an HKDF-SHA-512-style extract/expand combiner with explicit length-prefixed component secrets, transcript context, suite domain, and epoch. This follows the shape of the approved KDF combiner category described by NIST SP 800-227, but this implementation has not been validated as a conforming FIPS module or formally reviewed against the exact SP 800-56C/SP 800-227 requirements. The challenge codec and replay-store interface are reused from CS-7. Other runtimes/platforms may report the evaluation-purpose .NET ML-KEM/ML-DSA APIs unsupported; CS-11 fails closed there and does not fall back. Cross-platform vectors, benchmark/resource results, formal combiner/protocol analysis, and independent review remain required before deployment. This is not evidence that the lower profile is broken.

References: [CIRG initial assessment](https://cirg.org/statements/1/), [NSA December 2026 guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), and [NIST HQC standardization status](https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection).

### 33.5 Cryptanalysis monitoring triggers

CIRG expects the attack to improve. AQS therefore defines what to watch and what each development triggers, instead of reacting by intuition:

| Trigger | Response |
| --- | --- |
| Published improvement that lowers the concrete (not asymptotic) cost estimate for module-lattice parameters with *n* = 256 | Re-estimate ML-KEM-1024/ML-DSA-87 margins with the published cost model; record the result in the cryptanalysis ledger (Section 33.3 item 4) |
| An improvement that applies to fixed *n* and grows with rank *k* | Treat as urgent: the parameter-rank argument in Section 33.1 no longer holds; prioritize the SLH-DSA co-signature and a non-lattice KEM profile |
| A validated SLH-DSA provider on a target platform | Start the co-signature profile (Section 33.2) |
| Final HQC FIPS with validated providers | Specify a three-component KEM combiner profile with its own proof obligations |
| Any classical improvement against mainstream lattice systems | Re-open the P-256 hedge assumptions and the migration timeline |

## 34. AQS-CS-11 high-parameter suite implementation

CS-11 is a separately identified handshake and record profile. It does not replace the CS-7 API. The public offer format is `AQH11 || version(1) || suite(11) || p256SpkiLength(uint16_be) || kemCiphertextLength(uint16_be) || P256-SPKI || ML-KEM-1024-ciphertext`. Import requires suite byte 11 and the exact ML-KEM-1024 ciphertext size; any other suite byte or size is rejected. The authenticated record envelope carries profile marker 11. The CS-7 canonical context codec is reused for client/server identity, epoch, challenge, and expiry; the CS-11 suite domain and full offer are separately bound into the SHA-512 transcript.

The handshake accepts only ML-KEM-1024, ML-DSA-87, and P-256 ECDH. The client verifies a pinned ML-DSA-87 server signature, signs the transcript with its ML-DSA-87 key, and proves possession of the derived secret. The server verifies client signature and key confirmation, atomically consumes the expected one-use challenge via the injected replay-store interface, then returns server key confirmation. CS-11 derives directional traffic and confirmation keys with transcript-salted HKDF-SHA-512-style extraction and expansion over length-prefixed ML-KEM and ECDH secrets. It rejects ML-KEM-768, ML-DSA-65, and non-CS-11 offer markers rather than negotiating downward.

The record layer remains AES-256-GCM-SIV (RFC 8452) with the existing scalar POLYVAL and batched CTR implementation. This change raises the selected KEM/signature parameter sets where supported; it does not alter AES rounds, tag size, AEAD security bounds, or establish that CS-11 is stronger than any prior AQS profile. P-256 remains quantum-vulnerable and is a classical/PQ migration hybrid component, not a second PQ mathematical foundation. HQC is not implemented because its final NIST standard is not yet published.

### 34.1 Validation evidence

The local .NET 10 Release validation executable passed all 18 groups, including default bootstrap selection, ML-KEM-1024 / ML-DSA-87 handshake completion, server/client authentication, challenge replay-store use, profile-11 record round trip, ML-KEM-768 and ML-DSA-65 downgrade rejection, and tampered suite-byte rejection. The existing 17 groups also passed. This is one local provider/runtime result, not cross-platform evidence or formal proof. The provider API emits evaluation-purpose warnings; the source suppresses those warnings because the public APIs are used for research, not because they are production-validated. Preliminary single-host CS-11 measurements are recorded in `AQS-Benchmark-Results.md`; repeated multi-host and cross-platform measurements remain open.

### 34.2 Remaining adoption gates

- Confirm the KDF combiner against the exact NIST SP 800-227 and SP 800-56C requirements and obtain independent cryptographic review.
- Test on Windows, Linux, and macOS runtimes/providers. Spec-derived vectors from an independent implementation now exist ([vectors/aqs-cs11-v1.1.json](vectors/aqs-cs11-v1.1.json)); third-party reproduction and vectors from real ML-KEM/ML-DSA operations remain open.
- Add downgrade/tampering/failure-path tests across client/server and record parsing, and formally model replay, expiry, and concurrent acceptance with a durable distributed replay store.
- Expand the preliminary benchmark to repeated randomized runs, allocation/GC and concurrency measurements, additional payload sizes, other platforms/providers, and a controlled CS-7 comparison before application-specific parameter selection.
- Obtain independent cryptanalysis, compiled-code/side-channel review, and required module/product certification before production use.

CS-11 remains research-only. It is not NIST-approved as an AQS profile, not FIPS 140-3 validated, and not demonstrated immune to AI-assisted cryptanalysis or future quantum/AGI attacks.


## 35. AQS-CS-12: authentication-key binding, sequence-scheduled ratchet, and optimization round 12

**Date: 2026-12-23.** Normative specification: [AQS-CS-12-Specification.md](AQS-CS-12-Specification.md). Vectors: [vectors/aqs-cs12-v1.0.json](vectors/aqs-cs12-v1.0.json).

### 35.1 Request and disposition

The request was to invent new cipher mathematics from 2026 breakthroughs that would be stronger than AES-256, ChaCha20-Poly1305, ML-KEM, and every earlier AQS profile, for a post-quantum, post-superintelligence, post-AGI era. AQS does not do this, for the same reasons as Section 30.1. No 2026 result reviewed in Sections 30, 32, and 33 gives a constructive way to strengthen a cipher. The only result that touches an AQS primitive, the module-lattice quantum algorithm, points the other way: towards *less* reliance on one structure. A newly invented primitive would be the least-analyzed component in the system, and therefore its weakest point. "Stronger against superintelligence" is not a property any finite test or document can establish.

CS-12 therefore applies 2026 knowledge where it supports a defensible change:

- the CIRG/Anthropic lattice findings justify the highest parameter sets and a designed path to foundation diversity (Section 33);
- the CS-11 v1.1 review found real protocol gaps;
- the GPU review passes and the benchmark found where the effort pays.

### 35.2 Two-pass research

| Pass | Method | Output used | Output discarded |
| --- | --- | --- | --- |
| 1 — protocol review | The CS-11 v1.1 spec was written from the code and checked by an independent reference implementation (Section 34; CS-11 spec Section 9). A local Phi-4 (ONNX, CUDA, ~49 tok/s) brainstorm was run via a local CUDA script (not included here) with a description of CS-11 | The CS-11 transcript binds neither ML-DSA-87 key, independently noted by the model. A fixed AEAD key per direction has no usage cap or in-session forward secrecy. Freshness is checked only before the expensive work | Generic: "enforce replay protection" (already specified), "use unique nonces" (already random 96-bit under SIV), "add entropy to the HKDF" (no defect) |
| 2 — change-list review | A second Phi-4 pass rated a draft CS-12 change list KEEP/CHANGE/DROP. Separately, the CS-11 record path was benchmarked to find the real hotspot | KEEP for key binding, usage limits, PCLMULQDQ, distinct markers, and SLH-DSA later. "Missing: key rotation" became the sequence-scheduled ratchet. The benchmark showed bit-serial POLYVAL dominating (64 KiB round trip 2.36 ms) | "Derive keys per record": keys derived from the same traffic key give no protection if that key leaks; the ratchet addresses the real concern |

The model output was brainstorming input only. It performed no cryptanalysis and proves nothing.

### 35.3 Algorithm changes

1. **Authentication-key binding (protocol).** The transcript adds length-prefixed server and client ML-DSA-87 SPKIs. Every signature, confirmation, and traffic key now depends on both authentication keys, as TLS 1.3 binds certificates into its transcript. The client checks, in constant time, that its signing key matches the SPKI it bound before it signs.
2. **Freshness at commit (protocol).** The server rechecks the challenge acceptance window immediately before atomic `TryConsume`, after signature verification, decapsulation, and confirmation.
3. **Sequence-scheduled one-way traffic ratchet (protocol).** `TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-12 traffic ratchet" ‖ epoch ‖ g+1))` every 2^16 records, with erasure of `TK_g`. No wire field is added: the generation is `seq / 2^16` and the sequence number is already authenticated and strictly ordered. Effects:
   - each AEAD key is bounded to 2^16 records, so the random-nonce collision probability is about `2^32 / 2^97 = 2^-65` per key and the data per key is at most 2^40 bytes;
   - compromise at generation *g* does not reveal earlier generations, subject to memory erasure actually working.
4. **Record keys derived once per generation (optimization).** CS-11 re-ran HMAC extract plus two expands on every record. CS-12 caches the record keys for the current generation and clears them at the ratchet. The derivation function and its output bytes are unchanged.
5. **PCLMULQDQ POLYVAL (optimization round 12, applies to every profile).** POLYVAL is computed directly with the x86 carry-less multiply: a 256-bit product followed by a Montgomery reduction. Because `P⁻¹ ≡ P (mod x^128)` in characteristic 2 and `P − x^128 − 1 = c·x^64` with `c = 0xC200000000000000`, the reduction costs two extra 64×64 products. The code has no secret-dependent branch, table, or loop bound. The bit-serial CS-8 kernel remains the fallback and the test oracle. The wire output is byte-identical: the RFC 8452 vectors, the CS-11 and CS-12 reference vectors, and a 2,048-case differential all pass.
6. **Distinct identifiers.** `AQH12` offer, suite `0x0C`, record marker `0x0C`, `AQS-CS-12` labels. A CS-12 server rejects CS-11 offers, and CS-12 sessions reject CS-11 records. `AqsSessionBootstrap.DefaultNewSessionProfile` is now `AQS-CS-12`.

What did not change: ML-KEM-1024, P-256, ML-DSA-87, SHA-512, HMAC-SHA-512, AES-256-GCM-SIV, the commitment-tag construction, the context codec, frame layout, and size limits. **No new cipher mathematics was introduced, and no claim is made that CS-12 is stronger than AES-256, ChaCha20-Poly1305, ML-KEM, or CS-11 in primitive security.** The improvements are protocol properties P1–P5 (CS-12 spec Section 2) and speed.

### 35.4 Evidence

- **Tests:** 22 validation groups pass on .NET 10.0.16 (SDK 11.0.101), Windows x64. New groups:
  - CS-11 independent reference vectors;
  - PCLMULQDQ-vs-scalar POLYVAL differential, including the RFC 8452 POLYVAL example;
  - CS-12 reference vectors across a live ratchet boundary;
  - CS-12 handshake: default bootstrap, profile markers, replay rejection, challenge reuse, both key-substitution attempts, wrong-trusted-key rejection without challenge consumption, CS-11 offer and record rejection, and lockstep ratchet.
- **Benchmarks** (reference host, single sessions, median of 5 alternating rounds × 200 records; see [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md)):
  - PCLMULQDQ cut the CS-11 64 KiB round trip from 2.36 ms to about 0.4–0.64 ms and the 4 KiB round trip from 0.28 ms to about 0.04–0.06 ms;
  - CS-12 key caching made 128-byte records 31–37% faster than CS-11, made 4 KiB records 6–21% faster, and left 64 KiB unchanged;
  - handshake medians were 5.19 ms (CS-11) and 5.25 ms (CS-12).

### 35.5 Remaining gates for CS-12

All CS-11 gates in Section 34.2 still apply. In addition:

- a formal model of the ratchet (one-wayness and erasure), and of key binding (no key substitution or unknown-key-share) in a symbolic tool;
- the SLH-DSA co-signature once a validated provider exists (Section 33.2);
- execution of the ARM64 `PMULL` path and its differential test on real ARM64 hardware (code present, not yet run);
- Linux handshake runs on OpenSSL 3.5 or later;
- binary-level constant-time review of the PCLMULQDQ path;
- a concurrency and allocation benchmark.

**Cross-platform run (2026-12-24).** The suite also ran on Linux: WSL2 Ubuntu 24.04 x86_64, .NET SDK 10.0.405 / runtime 10.0.16, OpenSSL 3.0.13. Use `tools/Run-LinuxValidation.sh` to reproduce it. Result: 17 groups pass and 6 are skipped. The passing groups include the RFC 8452 vectors, the record layer, both independent reference-vector groups, and the PCLMULQDQ POLYVAL differential. A new group checks that the CS-11 and CS-12 entry points fail closed with `PlatformNotSupportedException`, with no fallback, when ML-KEM/ML-DSA are missing. The skipped groups are the CS-3 to CS-12 handshakes, because .NET's ML-KEM/ML-DSA on Linux need OpenSSL 3.5 or later. Linux handshake evidence therefore remains open, but the record layer and wire format are confirmed byte-identical across Windows and Linux.

**ARM64 (2026-12-24).** The hardware POLYVAL now also selects ARMv8 PMULL (`Arm.Aes.PolynomialMultiplyWideningLower`). It shares the verified Montgomery reduction, so only the 64×64 multiply instruction differs. **The PMULL path has not been executed:** no ARM64 host or emulator was available. Its differential test runs automatically on ARM64 and must pass there before the path is relied on. Until then, ARM64 support is source-reviewed only.

CS-12 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10). It is no longer the bootstrap default; see Section 36.

## 36. AQS-CS-13: post-compromise healing key update and optimization round 13

**Date: 2026-12-24.** Normative specification: [AQS-CS-13-Specification.md](AQS-CS-13-Specification.md). Vectors: [vectors/aqs-cs13-v1.0.json](vectors/aqs-cs13-v1.0.json).

### 36.1 Request and disposition

The request repeated Section 35.1's: invent new cipher mathematics from 2026 breakthroughs, stronger than AES-256, ChaCha20-Poly1305, ML-KEM, and every earlier AQS profile, for a post-quantum, post-superintelligence, post-AGI era. The disposition is unchanged, and the user approved it for this round, along with keeping the SLH-DSA co-signature blocked until a validated provider exists.

- **2026 mathematics review.** No result reviewed in Sections 30, 32, and 33 gives a constructive way to strengthen a primitive. The module-lattice quantum algorithm assessed by CIRG is the one 2026 result that touches an AQS primitive. CIRG's reading is that it is asymptotic in ring degree *n* and far from practical against the standardized *n* = 256 parameters. Its consequence for AQS is defensive: use the highest parameter sets, keep agility, and pursue foundation diversity (Section 33). Up to this date no further publication has met a Section 33.5 monitoring trigger.
- **Why no new primitive.** A newly invented primitive would be the least-analyzed component in the system. No test or document can establish "stronger against superintelligence". Strength against a more capable adversary comes from conservative, heavily analyzed primitives at high parameters and from protocol properties that limit the damage of a compromise.

CS-13 therefore targets the largest remaining protocol-assurance gap, and the largest remaining record-layer cost.

### 36.2 Two-pass research

| Pass | Method | Output used | Output discarded |
| --- | --- | --- | --- |
| 1 — growth area | A local Phi-4 pass (a local CUDA script (not included here), CUDA) was asked for the most important property CS-12 lacks, using only standardized primitives. This was checked against the CS-12 spec's own limits: the ratchet is deterministic, and sessions may last days | **Post-compromise security.** CS-12's ratchet protects the past, but anyone who copies `TK_g` can compute every later key. The standard remedy is a fresh asymmetric secret mixed in during the session, as in Signal's DH ratchet and MLS commits. TLS 1.3 KeyUpdate, like CS-12, is deterministic and does not heal | The model's main proposal, session resumption with tickets, adds a new long-lived secret and a replay surface without healing anything |
| 2 — change list plus profiling | A second Phi-4 pass rated the draft CS-13 list KEEP/CHANGE/DROP. Separately, the record path was profiled per component (`AQS_RUN_PROFILE=1`) and the hash candidates benchmarked on 64 KiB | KEEP for the healing update, the per-phase ratchet, and vectorized XOR, and KEEP for HMAC-SHA-256. The named risk, an active attacker with stolen state replacing the encapsulation key, is documented as the limit of P6. Profile: HMAC-SHA-512 commitment ≈ 88–125 µs, AES-CTR ≈ 54 µs (bytewise XOR 53 µs of that), POLYVAL ≈ 38 µs. HMAC-SHA-256 ≈ 22 µs (SHA extensions), and a vector XOR ≈ 8 µs | "Keep backward compatibility with CS-12": dropped, because AQS profiles are never negotiated. Heap-allocated larger CTR batches: measured slower and reverted. HMAC-SHA3-256 and KMAC256 (144 and 134 µs): slower here |

The model output was brainstorming input only. It performed no cryptanalysis and proves nothing.

### 36.3 Algorithm changes

1. **Root key (protocol).** The handshake also derives `RK_0 = HMAC-SHA-512(PRK, "AQS-CS-13 root" ‖ epoch ‖ 0x01)`, all 64 bytes. Everything else in the handshake is CS-12's, re-labeled `AQH13` / suite 13 / `AQS-CS-13`.
2. **Healing key update (protocol, the main change).** Inside the session, the client sends a fresh ML-KEM-1024 encapsulation key and the server returns the ciphertext. Both compute `UT_p = SHA-512("AQS-CS-13 key update v1" ‖ TH ‖ p ‖ ek ‖ ct)`, `RK_p = HMAC-SHA-512(UT_p, RK_{p−1} ‖ ss)`, and new directional traffic keys `first32(HMAC-SHA-512(RK_p, "AQS-CS-13 <dir> phase" ‖ epoch ‖ p ‖ 0x01))`. Each side switches its send direction after the response, and its receive direction on the first record of the new phase that authenticates. The old root, keys, decapsulation key, and `ss` are erased. Effect: a passive attacker who copied the full session state loses access after the next update, provided ML-KEM-1024 is IND-CCA secure. If the KEM fails, the old root still keeps the new keys secret, so the update never weakens the session.
3. **Authenticated key phase and record type (protocol).** The frame becomes `AQF5 ‖ seq ‖ uint32 phase ‖ uint8 type` (17 bytes), all in the record AAD. Records cannot be moved between phases or types. Control records use a reserved key ID. An update that authenticates but cannot be processed closes the session.
4. **Per-phase ratchet.** The CS-12 ratchet continues inside each phase, counted from the phase's first record, with the phase number in its label.
5. **HMAC-SHA-256 commitment (optimization round 13).** The 32-byte commitment tag is now the full HMAC-SHA-256 output instead of truncated HMAC-SHA-512. The input is the same (whole record AAD and AEAD body), the length is the same, and the generic collision cost is the same, about 2^128. It is about 5.7× faster on 64 KiB on this host.
6. **Vectorized CTR XOR (optimization round 13, applies to every profile).** The keystream XOR uses `Vector<byte>` with a scalar tail. The output is wire-identical: every earlier vector still matches.
7. **Default.** `AqsSessionBootstrap.DefaultNewSessionProfile` is now `AQS-CS-13`. CS-12 remains available through `AqsCs12ClientHandshake.Start`. Profiles are never negotiated.

What did not change: ML-KEM-1024, P-256, ML-DSA-87, SHA-512, HMAC-SHA-512, AES-256-GCM-SIV, the context codec, the handshake messages, and the limits. **No new cipher mathematics was introduced, and no claim is made that CS-13 is stronger than AES-256, ChaCha20-Poly1305, ML-KEM, or CS-12 in primitive security.** The improvements are protocol properties P6–P9 (CS-13 spec Section 2) and speed.

### 36.4 Evidence

- **Tests (Windows x64, .NET 10.0.16):** 24 validation groups pass. There are two new groups:
  - CS-13 reference vectors across a key update. A real session opens a phase-0 frame, then applies update 1 and opens a phase-1 frame. The phase-1 frame fails without the update, when relabeled to phase 0, and under a different update secret.
  - A CS-13 handshake with three updates in both directions. It covers in-flight old-phase records, control records refused by `Decrypt` without consumption, server-initiated and double updates, a replayed phase-0 record, CS-12 offer and record rejection, the reserved key ID, lockstep ratchet, and session closure after a malformed authenticated update.

  The CS-11 and CS-12 vector files are byte-identical after this round.
- **Tests (Linux, WSL2 Ubuntu 24.04, OpenSSL 3.0.13):** 18 pass, including the CS-13 vector group, and 7 are skipped. The skipped groups are the provider-dependent handshakes, which need OpenSSL 3.5 or later.
- **Benchmarks** (reference host, `DOTNET_TieredCompilation=0`, two runs of alternating 21 × 200 record round trips; [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md)):

  | Payload | CS-12 → CS-13 median |
  | --- | --- |
  | 128 B | 0.013–0.014 → 0.010–0.011 ms |
  | 4 KiB | 0.033–0.034 → 0.022–0.025 ms |
  | 64 KiB | 0.340–0.362 → 0.197–0.201 ms |

  One key update, counting the request, the response, and the first record each way, has a median of 0.20 ms and costs 3,490 bytes on the wire.

### 36.5 Remaining gates for CS-13

All CS-11 and CS-12 gates (Sections 34.2 and 35.5) still apply. In addition:

- a proof that the update combiner is a dual PRF in `(RK_{p−1}, ss)`, and a PCS game for the phase switch;
- an **authenticated** update for active-attacker PCS: ML-DSA-87 signatures over `UT_p`, at a cost of about 9 KB per update, as a candidate CS-14 option;
- server-initiated updates, or a policy-driven update cadence, as an API decision;
- a symbolic model, for example in Tamarin or ProVerif, of the phase state machine, including in-flight records and failure closure;
- confirmation that HMAC-SHA-256's speed advantage holds on target hosts without SHA extensions, where SHA-512 may be faster.

CS-13 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10). It is no longer the bootstrap default; see Section 37.

## 37. AQS-CS-14: key-agreement parity with ML-KEM-1024

**Date: 2026-12-24.** Normative specification: [AQS-CS-14-Specification.md](AQS-CS-14-Specification.md). Vectors: [vectors/aqs-cs14-v1.0.json](vectors/aqs-cs14-v1.0.json).

### 37.1 Request and finding

The request: bring AQS to parity with "if you only need key agreement, standard ML-KEM-1024 alone has the better-established security", or make it stronger.

Review of CS-11 to CS-13 against ML-KEM-1024 used the standard ephemeral way found that AQS was **below** parity in one respect, and short of the standard form in another:

1. **No handshake forward secrecy.** The client encapsulated to the server's long-term ML-KEM-1024 key, and ECDH used the server's long-term P-256 key. Theft of both keys after the fact exposes every recorded handshake. Ephemeral ML-KEM, as in TLS 1.3 hybrid key exchange, does not have this weakness. CS-13's key update repairs it from phase 1 on, but not for phase 0.
2. **Combiner framing.** The combiner was HKDF-shaped, but its key input carried a domain string and length fields. The standard hybrid form is a plain concatenation of the shared secrets (SP 800-56C Rev. 2 `Z' = Z ‖ T`; SP 800-227).

"Better-established security" also covers years of public analysis, standard status, and validated implementations. No code change can supply those. This round therefore targets the parts code can deliver: construction-level parity, and a defined way to be stronger.

### 37.2 Algorithm changes

1. **Ephemeral key agreement.** The client sends a fresh ML-KEM-1024 encapsulation key and a fresh P-256 key. The server encapsulates, uses a fresh P-256 key of its own, and signs the transcript. The ephemeral private keys are erased once the shared secrets exist. The server's only long-term key is its ML-DSA-87 identity key, which never derives keys.
2. **Standard combiner.** `PRK = HKDF-SHA-512-Extract(salt = TH, IKM = ss_kem ‖ ss_ecdh ‖ psk)`, and every key is `HKDF-Expand(PRK, "AQS-CS-14 <label>" ‖ epoch, L)`. The transcript binds `ek`, `ct`, both ephemeral P-256 keys, both identities, and the PSK identity, as robust combiners do. The outputs were checked against .NET `HKDF`.
3. **Optional PSK (the "stronger" option).** A 256-bit external PSK fills the third combiner slot (zeros without one; the mode is bound in `TH`). It is symmetric, so it is a second quantum-safe input that rests on neither lattices nor ECC. With a PSK, a quantum attacker must both break ML-KEM-1024 and steal the PSK. This is the one configuration in which AQS key agreement is stronger than ML-KEM-1024 alone. PSK modes must match exactly, with no fallback.
4. **Exporter.** `ExportKeyingMaterial(label, context, length)` is HKDF-Expand from a handshake exporter secret, for applications that need only a shared key.
5. **Unchanged from CS-13:** the session, records, HMAC-SHA-256 commitment, ratchet, and healing key updates, with CS-14 identifiers (`AQH14`, `AQR14`, marker 14, `AQF6`). The bootstrap default is now `AQS-CS-14`. CS-13 remains available through `AqsCs13ClientHandshake.Start`.

No new primitive was introduced. CS-14 vs ML-KEM-1024 alone, by attacker (spec Section 2.1):

- **parity** when only quantum attacks are considered and ML-KEM holds;
- **stronger** against a classical attacker who breaks ML-KEM, through P-256;
- **stronger** against a quantum attacker who breaks ML-KEM, *only with a PSK*;
- forward secrecy in every case.

These rest on the published concatenation-combiner argument, not on a proof of this composition.

### 37.3 Evidence

- **Tests (Windows x64):** 26 groups pass. The two new groups are:
  - CS-14 vectors in PSK and no-PSK modes: transcript, keys, root, exporter secret and output, confirmations, a frame, and the key-update root and keys.
  - A live CS-14 handshake. It covers PSK and no-PSK modes, records, exporter agreement and label/context separation, and a key update. It also checks rejection of a wrong PSK key (at confirmation, with the challenge unconsumed), PSK identity and mode mismatches, a tampered share and offer, reuse of a spent handshake or consumed challenge, and CS-13/CS-14 offers and records presented to the other profile. It also checks that server randomness is fresh on every response.

  The CS-11, CS-12, and CS-13 vector files are unchanged.
- **Tests (Linux, WSL2, OpenSSL 3.0.13):** 19 pass, including the CS-14 vectors, and 8 skip. The skipped groups are the handshakes, which need OpenSSL 3.5 or later.
- **Benchmarks** (n = 40, two runs): handshake medians were CS-13 5.59–5.61 ms, CS-14 5.66–5.77 ms, and CS-14 with a PSK 5.69–5.74 ms. The server response is 6,297 bytes, against 4,627 for CS-13.

### 37.4 Remaining gates for CS-14

All earlier gates apply. In addition:

- an independent proof, or a check by a reviewer, that this combiner and transcript meet SP 800-227 / SP 800-56C Rev. 2, and of the PSK-or-KEM security claim;
- a symbolic model of the CS-14 handshake (authentication, forward secrecy, PSK mode binding);
- PSK identity privacy, if needed (the identity is currently sent in clear);
- a validated FIPS 140-3 ML-KEM-1024 provider, which is required before any claim beyond research use.

CS-14 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10).

## 38. AQS-CS-15: the continuity chain

**Date: 2026-12-24.** Normative specification: [AQS-CS-15-Specification.md](AQS-CS-15-Specification.md). Vectors: [vectors/aqs-cs15-v1.0.json](vectors/aqs-cs15-v1.0.json).

### 38.1 Request and finding

The request was to find one thing ML-KEM lacks that AQS can address, to gain a security advantage rather than parity, and not to stop until it was found.

The finding is structural, not a defect: **ML-KEM is stateless by construction.** Each encapsulation is a memoryless event resting entirely on Module-LWE at that moment, and no parameter set changes this, because a KEM has nowhere to keep anything between calls. A protocol above it can be stateful, so it can accumulate secrecy across sessions where the KEM cannot.

Alternatives examined and set aside:

- **Decapsulation failure rate** (δ ≈ 2⁻¹⁷⁴): too small to exploit.
- **Misbinding:** ML-KEM with the expanded private-key format is neither MAL-BIND-K-CT nor MAL-BIND-K-PK (Schmieg, ePrint 2024/523), and FIPS 203 removed round-3 Kyber's hash of the ciphertext into the shared secret. AQS already binds the whole transcript, so this is a property it has rather than a new gain. Worth stating in the specification, not worth a profile.
- **Assumption diversity:** the textbook answer is a second, structurally different KEM, which is why NIST selected HQC in 2025. No validated HQC or Classic McEliece implementation is available here, and writing one would be new primitive math, which this program excludes.

The chain delivers much of what the HQC answer would: a second secret whose security rests on HMAC-SHA-512 as a PRF, unrelated to lattices or curves, built from primitives already in the profile.

### 38.2 Algorithm changes

- **Fourth combiner input.** `PRK = HMAC-SHA-512(salt = TH, IKM = ss_kem ‖ ss_ecdh ‖ psk ‖ chain)`, 128-byte IKM, still exactly HKDF-Extract in the SP 800-56C two-step form.
- **Chain derivation.** `chain_next = HKDF-Expand(PRK, "AQS-CS-15 continuity" ‖ epoch, 32)`. Because it comes from the PRK, it depends on that handshake's ephemeral secrets, which gives forward secrecy for superseded values and cross-session self-healing.
- **Chain identity.** `chainId = SHA-256("AQS-CS-15 chain id v1" ‖ L(serverSpki) serverSpki ‖ L(clientSpki) clientSpki)[0..16]`, derived rather than negotiated.
- **Possession proof.** An offer naming a chain carries `binder = HMAC-SHA-512(chain, "AQS-CS-15 chain binder v1" ‖ chainId ‖ index ‖ L(ek) ek ‖ L(p256) p256 ‖ pskMode ‖ L(pskId) pskId)[0..32]`, bound to that offer's ephemeral keys.
- **Fail-closed continuity.** A peer holding a chain rejects a chain-less offer, and a peer holding none rejects an offer claiming one. Stripping cannot force CS-14-level security.
- **Index follows the value, not the side.** Advancing sets `index = usedIndex + 1`, so a server that recovered through its previous value converges with the client in one handshake.
- **Wire:** `AQH15`/`AQR15` messages (the offer gains a flag, a uint64 index and the binder), marker 15, `AQF7` frames, control key id `aqs-cs15-key-update`. Session, records, ratchet, key updates and commitment are CS-13's with CS-15 labels. **No new primitive.**

### 38.3 Evidence

- 28 local groups pass on Windows x64 / .NET 10; 20 pass on Linux (WSL2 Ubuntu 24.04, OpenSSL 3.0.13), where the 9 provider-dependent groups skip because ML-KEM and ML-DSA need OpenSSL 3.5 or later.
- Independent vectors in all three combiner modes (bootstrap, chain, chain + PSK) from `tools/aqs_cs11_reference.py --cs15`, reproduced byte for byte, including the chain identifier, both binders, the `continuity` output, a sealed phase-0 frame and a phase-1 key update. CS-11 to CS-14 vector files are unchanged.
- Behavioral tests: chain bootstrap and advance over three handshakes, state export/import including rejection for a foreign identity pair, fail-closed stripping in both directions, tampered and replayed binders, one-step desynchronization recovery with convergence checked over two further handshakes, and CS-14/CS-15 offer and record downgrade rejection.
- Cost (reference host, `DOTNET_TieredCompilation=0`, n = 40): handshake medians 5.932 ms CS-14, 5.605 ms CS-15 without a chain, 5.940 ms with one, a spread within run-to-run noise. Offer 1671 → 1712 bytes; server message unchanged at 6297; stored state 98 bytes per peer.
- A pre-existing flaky CS-14 check was fixed in passing: it flipped a bit inside the encapsulation key, which FIPS 203's modulus check rejects some of the time, so the test sometimes failed in the server rather than in the client it was testing. It now has the server answer a different well-formed offer, which tests transcript binding deterministically.

### 38.4 Remaining gates for CS-15

- an independent proof, or a reviewer's check, that the four-input concatenation combiner and the chain argument hold, which is the gate keeping the component at AAMS 5/10;
- a symbolic model covering continuity: chain authentication, the fail-closed rules, and the recovery path;
- guidance and locking rules for a chain store shared by replicas under one identity;
- detection, rather than only outgrowing, of a chain that has been read from an endpoint;
- the carried-over CS-14 gates: durable distributed replay, certificate and trust lifecycle, PSK identity privacy, cross-platform provider validation, and a validated FIPS 140-3 ML-KEM-1024 provider.

CS-15 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10). First contact is trust on first use and equals CS-14; the advantage begins at the second handshake with a persisted chain.

## 39. AQS-CS-16: reducing the assumption footprint

### 39.1 The question this round asked

Not "what can be added", but "what does ML-KEM assume, or decline to provide, that a profile above it can address without inventing a primitive". Iterating and triaging produced three gaps, plus one that belongs to AQS rather than to ML-KEM.

1. **Structured-lattice monoculture.** ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so one advance against Module-LWE threatens key agreement and authentication together. Anthropic's lattice papers of 2026-11-30, with Lean 4 formalizations, give a quasi-polynomial quantum algorithm for search Module-LWE at fixed rank. It is galactic at standardized parameters (reported above 2^1000 operations), Cloudflare disputes the framing as exponential once parameters scale as the standards intend, and a reproducibility study reports the quantum route incomplete. Nothing is broken. It is the right reason to want a second foundation.
2. **ML-KEM does not commit.** FIPS 203 dropped round-3 Kyber's final ciphertext hash and NIST declined to restore it; Schmieg (ePrint 2024/523) shows the expanded-key format is neither MAL-BIND-K-CT nor MAL-BIND-K-PK. The AEADs above it are non-committing too (Len, Grubbs, Ristenpart, USENIX Security 2021).
3. **No usage discipline.** A KEM hands over 32 bytes and says nothing about how much may be sealed under them.
4. **AQS's own hidden assumption.** HKDF-Extract keys HMAC with the *public* salt, so CS-14 and CS-15 rely on HMAC being a **dual-PRF** — assumed by the TLS 1.3 proofs, never proven.

### 39.2 What was implemented

**M1 dual-PRF extract:** `PRK = HMAC-SHA-512(TH, IKM) XOR HMAC-SHA-512(IKM, "AQS-CS-16 dual extract v1" ‖ TH)`. The RFC 5869 term is retained for conformance review; the second keys HMAC with the secret. **M2 key-committing record layer:** the CS-2 commitment construction, unchanged, but now specified normatively as a property and tested as one, and verified before any AEAD decryption. **M3 usage limits:** 2^32 application records and 2^40 application bytes per phase per direction, failing closed, with the key-update control record deliberately uncapped so a spent phase fails closed rather than stuck. Wire format unchanged; `AQH16`/`AQR16`, marker 16, `AQF8`.

### 39.3 What this round did not do, and will not

- **No new primitive mathematics.** The request that opened this round asked for invented cipher math. It was declined and should stay declined: a new primitive carries no cryptanalytic history, and AES-256 and SHA-2 are trusted precisely because decades of attempts to break them have failed. Inventing a primitive would *lower* assurance.
- **No claim of resistance to AGI or superintelligence.** No construction can be shown to resist an unspecified future adversary.
- **No claim of superiority over AES-256 or ChaCha20-Poly1305 on strength.** CS-16's record layer *is* AES-256-GCM-SIV. The defensible claim is narrower and still real: CS-16 provides properties those algorithms do not — key commitment, enforced usage limits, forward secrecy, cross-session accumulation — and reduces the assumption footprint.
- **The lattice monoculture is not fixed** and is the largest remaining gap. `SlhDsa.IsSupported` is False on the reference host and no validated HQC, FrodoKEM or Classic McEliece provider exists, so public-key diversity stays blocked; an in-house implementation is refused as new primitive math. From handshake 2 a chain or PSK already means a lattice break alone yields no session keys and no completed handshake. **First contact without a PSK remains lattice-only.**

### 39.4 Evidence and gates

34 validation groups pass on Windows; 24 pass and 10 skip on Linux (WSL2, OpenSSL 3.0.13, where ML-KEM/ML-DSA need 3.5+). Reference vectors publish both extract terms separately so the XOR composition can be checked independently, not just its output. Cost: the extract doubles, 1.027 µs to 2.054 µs, invisible against a ~6 ms handshake (medians 6.383 ms CS-15, 6.248 ms CS-16); no wire growth.

Open gates specific to this round:

- M1's XOR-combiner independence is **heuristic**, since both terms read the same TH and IKM. An adversary controls neither, because TH commits to both peers' ephemeral keys. This is an argument, not a theorem, and needs an independent game-based treatment.
- M2 follows current CFRG direction (RFC 9771 vocabulary, draft-sullivan-cfrg-raae shape) but no shipping standard mandates committing AEAD.
- M3's defaults are engineering judgment informed by draft-irtf-cfrg-aead-limits, not a bound derived for this composition.
- A second public-key foundation remains the highest-value next step and remains blocked by provider availability.

CS-16 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10). None of M1, M2 or M3 raises the score: level 6 requires an independent game-based analysis with concrete bounds, which repository work cannot supply.

## 40. AQS-CS-17: a second foundation, and the price of getting one

### 40.1 Where this round came from

Not from a new idea, but from checking CS-16 against an external document: the Ericsson submission to the NIST Workshop on Guidance for KEMs (Section 26 of the technical guide). Six of its nine items were already met or out of scope. Three were gaps, and this round closed all three.

### 40.2 What was implemented

- **Gap C, the one that matters.** HQC-256 joins ML-KEM-1024 in the combiner: `ss_mlkem ‖ ss_hqc ‖ ss_x448 ‖ psk ‖ chain`, 184 bytes. Key agreement now rests on two unrelated problems. This removes the correlated failure that Section 25.1 identified as the largest gap and that the Ericsson paper independently identified as item 5.
- **Gap A.** X448 (RFC 7748) replaces P-256, with all-zero agreements rejected.
- **Gap B.** KMAC256 and SHA3-512 replace HMAC-SHA-512 and SHA-512 everywhere above the record AEAD, including record key derivation and the commitment tag.

Wire: `AQH17`/`AQR17`, suite `0x11`, marker 17, `AQF9`. Record format unchanged.

### 40.3 What the round concluded, including against its own result

- **Only Gap C improved security.** Gap A changes a fallback margin from ~128-bit to ~224-bit in a scenario that needs lattices to fall *and* the attacker to be bounded between those figures. Gap B is not cryptanalytically stronger at all; its value is removing SHA-2 from a trust base that already contains Keccak through FIPS 203 and FIPS 204, plus SHA-3's indifferentiability, which matters for future analysis rather than for today's security. Writing this down matters more than the code: a profile that claims three improvements where it made one is the kind of claim this programme exists to avoid.
- **CS-17 spends implementation assurance to buy assumption diversity.** It is the first profile to depend on a library outside the BCL, because .NET has neither X448 nor a second KEM. BouncyCastle is not a FIPS-validated build. HQC is not a published standard — round-4 bytes, NIST selected it in March 2025 — so a breaking revision is expected. The handshake is 5.2× larger. CS-16 remains supported and BCL-only, and the inventory now tells adopters to choose between them deliberately.
- **The speed result was investigated before it was published.** CS-17 measured ~3 ms *faster* than CS-16, which is implausible for a profile that adds a KEM. Component timing showed .NET's P-256 on Windows CNG costs ~5.24 ms for four operations against BouncyCastle X448's ~0.89 ms, while HQC adds ~1.29 ms: predicted −3.055 ms against measured −3.106 ms. It is a platform artifact of slow CNG P-256, not a property of CS-17, and the documents say so.

### 40.4 Evidence

39 groups pass on Windows; 28 pass and 12 skip on Linux (WSL2, OpenSSL 3.0.13), with all four provider-independent CS-17 groups passing on both, confirming the dependency is cross-platform. The reference implementation gained Keccak-f[1600], cSHAKE256 and KMAC256 written from FIPS 202 and SP 800-185, because `hashlib` has `shake_256` but not cSHAKE and KMAC cannot be built on SHAKE (domain suffix `0x04` against `0x1F`); it is verified against `hashlib.shake_256`, against .NET's `Kmac256`, and against SP 800-185 Sample 4, so the vectors remain a genuine cross-implementation check.

### 40.5 The next gate, which is now a different monoculture

**Authentication is lattice-only and is now the largest open gap.** CS-17 diversified key agreement and left ML-DSA-87 untouched, because nothing is available to pair it with: `SlhDsa.IsSupported` is False on the reference host, and a second signature would add to ML-DSA-87's 4,627 bytes. An attacker who broke Module-LWE could still forge the server signature and would be stopped only by the continuity chain or a PSK. CS-17 moved the monoculture from "everything" to "authentication". That is progress and not a solution, and it should be stated that way.

Open gates otherwise unchanged: M1's independence is heuristic (now over KMAC); the X448 known-answer check validates BouncyCastle against RFC 7748 using the same library the implementation uses, so it is not an independent reimplementation; no independent proof or review; trust on first use at first contact; durable chain state; no durable distributed replay; no certificate or trust lifecycle; no FIPS/CNSA/PCI validation.

CS-17 remains research-only, with AAMS 5/10 for the scoped component (Section 13.10). Gap C is worth having, but level 6 needs an independent game-based analysis with concrete bounds, and the new dependency cuts the other way.

## 41. Profile lifecycle, and the limits of a BCL-only build

### 41.1 Retiring the write path rather than removing profiles

The question was whether to delete CS-2 through CS-16 so consumers cannot select anything but the newest profile. Rejected, on three grounds recorded in Section 28 of the technical guide.

The premise is false: higher profile numbers are a version lineage, not a security ranking, and CS-16 is genuinely the better choice than CS-17 for a deployment that cannot take a non-FIPS-validated dependency, needs a wire format that will not break when NIST publishes HQC, or cannot afford a 5.2× larger handshake. Removal buys nothing against an attacker, because profiles are never negotiated and already fail closed; it only stops a developer choosing deliberately, and not even that, since published versions and history keep the code. And it would cost evidence: CS-17's own downgrade test builds a real CS-16 offer, the CS-8 scalar kernel is the POLYVAL oracle, the CS-2 reader is what makes stored CS-2 envelopes recoverable, and unrunnable vectors are not a research record.

Implemented instead: `[Obsolete(DiagnosticId = "AQSLEGACY")]` on the CS-11 to CS-15 **client** entry points only. Decryptors, sessions and server entry points stay clean, so servers can answer unmigrated clients and stored data stays readable. Measured: a consumer gets `warning AQSLEGACY` naming the replacement, and `Build FAILED` under `TreatWarningsAsErrors` — the outcome deletion was wanted for, without its costs. The test project suppresses the diagnostic in one place with a written justification, because exercising legacy profiles is the evidence.

Also fixed: four rows of the migration map still told adopters that new sessions use CS-15 as the bootstrap default, two profiles stale. That was live incorrect guidance, not cosmetic.

### 41.2 What a base-class-library-only build can close

Probed on .NET 10, 2026-12-25. **One of CS-17's three gaps, not three.**

- **Gap B (KMAC256/SHA3-512): fully available.** `SHA3_512`, `HMACSHA3_512`, `Kmac256`, `Shake256` all supported.
- **Gap A (Montgomery curve): unavailable.** Every RFC 7748 curve name throws `PlatformNotSupportedException`; the one resolvable name, `curve25519`, is not X25519 and cannot import a peer key.
- **Gap C (second KEM): unavailable.** The BCL exports only `MLKem`, `MLKemAlgorithm`, `MLKemCng`, `MLKemOpenSsl`. No HQC, BIKE, FrodoKEM, Classic McEliece, NTRU or SABER.

**This is a packaging criticism of CS-17.** Gap B needs no dependency; Gaps A and C force one. Bundling all three means a consumer who wants only the smaller assumption footprint cannot have it without BouncyCastle. A BCL-only profile carrying Gap B alone is the obvious remedy and is the recommended next build. Implementing X448 or a code-based KEM in-house is refused on the same grounds as inventing mathematics: RFC 7748 is published, but a constant-time ladder in managed code is a real hazard, and a hand-written HQC would be far worse than the dependency it replaced.

### 41.3 A new BCL-only candidate for the authentication gap

`CompositeMLDsa.IsSupported` is **true** on the reference host, with `MLDSA87-ECDSA-P384-SHA512`, `MLDSA87-ECDSA-P521-SHA512`, `MLDSA87-RSA3072-PSS-SHA512` and `MLDSA87-RSA4096-PSS-SHA512` usable. Composite ML-DSA (IETF LAMPS) forces a forger to break both schemes, needs no third-party library, and would mean an attacker who broke Module-LWE classically still faces ECDSA-P384.

Its limit belongs in the same sentence: the classical half falls to Shor, so it provides **no post-quantum authentication diversity**. It is the authentication analogue of Gap A — a classical-fallback margin. The only true fix remains a hash-based signature, and `SlhDsa.IsSupported` is still false. Recorded as a candidate gate, not a closed gap.

AAMS remains 5/10. Nothing in this round changes the score: it changes which profile a consumer reaches for by default, corrects incorrect guidance, and records what is and is not reachable without a dependency.

## 42. Round 19: the dependency-free line (CS-18, CS-19)

**Question.** Section 41 found that CS-17 had bundled one change needing no dependency (Gap B, the Keccak schedule) with two that need BouncyCastle (Gap A's X448, Gap C's HQC-256), so a deployment under a supply-chain or FIPS constraint could reach none of them. Could the reachable part be delivered on its own, and was a second signature worth a second signature on the wire?

**What was built.**

- **CS-18** — CS-16 with Gap B and nothing else. SHA3-512 transcript, KMAC256 everywhere above the AEAD, P-256 and a single ML-KEM retained, wire format byte-for-byte CS-16's. Base class library only.
- **CS-19** — CS-18 with `MLDSA87-ECDSA-P384-SHA512` composite identities, both halves required, bare ML-DSA-87 rejected at both ends, and the response signature length-prefixed. Base class library only.

**Findings.**

1. **CS-18 adds no security over CS-16.** Same foundations, same authentication. Its value is that it reaches deployments CS-17 could not. Stated plainly in the spec and the guide rather than dressed up as a strength increase.
2. **CS-19's margin is classical-only.** ECDSA-P384 falls to Shor, so against a quantum adversary CS-19's authentication is ML-DSA-87 — CS-18. It is the authentication analogue of Gap A, not of Gap C. Post-quantum authentication diversity still needs SLH-DSA, which remains unsupported.
3. **The cost estimate used to approve CS-19 was wrong by 7×.** A sign-and-verify micro-benchmark predicted +0.44 ms; the full handshake costs **+3.13 ms**, dominated by composite SPKI import (about five per handshake). The feature is still worth its +105 bytes, but the earlier figure should not have been the basis for the call. Recorded in guide Section 29.4 rather than quietly replaced.
4. **A variable-length signature nearly became a non-deterministic parsing bug.** Composite signatures are 4729–4731 bytes (observed 90 / 214 / 96 over 400 keys). Inheriting the fixed-size response layout would have failed about three handshakes in four while passing any test that drew a maximum-length signature. Caught before the first test run; the response now carries the length and a test covers truncation.
5. **The default did not move.** CS-17 keeps the bootstrap default: its second KEM is the only mechanism in the repository that survives a quantum adversary attacking confidentiality, and that is the threat post-quantum migration exists to address. CS-19 is the explicit choice under a dependency constraint.

**Gates opened or closed:** Gap B without a dependency — closed. Authentication needing two forgeries — closed classically, open quantum. Second KEM and Montgomery curve without a dependency — open, the platform ships neither. Composition proof, independent review, formal analysis — open.

**Score impact:** none. AAMS stays 5/10. This round improved reach and added a classical authentication margin; it added no proof, no review and no certification, which are what the remaining points require.

## 43. Round 20: post-quantum authentication diversity (CS-20)

**Question.** Every round since CS-11 left the same gate open: authentication rested on module lattices alone, so one advance against ML-DSA-87 would break impersonation resistance even though CS-17 had given key agreement a second foundation. CS-19's second signature was classical and falls to Shor. Section 29.7 recorded the real fix as SLH-DSA (FIPS 205) and recorded it as blocked. Was it still blocked?

**Finding that unblocked it.** Not entirely. The whole `System.Security.Cryptography.SlhDsa` surface exists on .NET 10 — all twelve FIPS 205 parameter sets, `SlhDsaCng`, `SlhDsaOpenSsl`. What is missing is a *backend*: Windows CNG has not shipped SLH-DSA and `SlhDsaOpenSsl` needs OpenSSL 3.5+, against 3.0.13 here. So the profile could be written against the normative API and will run unchanged where a backend exists.

**What was built.** CS-20 = CS-17 + SLH-DSA-SHAKE-256f. Identities become a pair of public keys in a 2686-byte encoding that the transcript binds whole; both peers sign the same transcript with both algorithms; both must verify; a bare ML-DSA-87 SPKI does not parse as a CS-20 identity. SLH-DSA signatures carry the FIPS 205 context string. CS-17's two KEM foundations are retained, so **key agreement and authentication each now rest on two unrelated post-quantum problems.**

**Findings.**

1. **The gate is closed, heuristically.** Forging CS-20 authentication needs both a lattice break and a hash-function break, and no reduction between them is known. It is not a theorem, and Keccak is shared at the primitive level by SLH-DSA, the key schedule, ML-KEM and ML-DSA — so the schemes are independent in their *hard problems*, not their *primitives*. Recorded as such rather than claimed as proven.
2. **The cost is severe and bounds where CS-20 belongs.** +203 ms per handshake (42× CS-17) and +49,856 bytes of response, roughly 100 KB of signature across both directions. Sensible only where handshakes are rare and sessions long, which is how AQS is built — the continuity chain rekeys without a new handshake. For many short sessions it is the wrong profile. **Not proposed as the default.**
3. **Parameter choice was decided by measurement.** SHAKE-256s signs in 898 ms with a 29,792-byte signature; SHAKE-256f in 88 ms with 49,856 bytes. Two signatures per handshake made `s` cost ~1.8 s of signing, so `f` was taken and the extra bytes accepted. Both sizes match FIPS 205 Table 2 exactly.
4. **A profile the platform cannot run still needed test evidence.** The SLH-DSA engine sits behind one explicit seam, passed in at each call site rather than a mutable global. The shipped engine wraps `SlhDsa` and fails closed naming FIPS 205 and the missing support; the suite supplies a BouncyCastle-backed engine and drives real handshakes, covering transcript binding, independent verification of both signatures, wire layout and refusal of single-signature peers. The adapter is in the test project only.
5. **A reference-generation bug was caught by the vectors, twice.** Deriving the CS-20 Python reference by replacing "17" with "20" corrupted both the context timestamps (`1798000000` to `2098000000`) and an HQC ciphertext byte pattern (`i*41+17` to `i*41+20`). The transcript vector failed, which is what the independent reference is for. The block was rebuilt with targeted identifier replacements and the byte patterns re-checked against CS-17's.

**Gates opened or closed:** post-quantum authentication diversity — closed, heuristically. SLH-DSA without a third-party library — **closed on Linux**, see round 20b. Second KEM and Montgomery curve without a dependency — open. Proven independence of the two signature problems — open. Composition proof, independent review, formal analysis — open.

**Score impact:** none. AAMS stays 5/10. The round closed a real design gate, but the remaining points need proof, review and certification, none of which this provides.

## 43b. Round 20b: obtaining the platform SLH-DSA backend

**Question.** Round 20 shipped CS-20 against `System.Security.Cryptography.SlhDsa` but no host could run it, so the shipped code path had no test evidence — only a stand-in engine did. Could a backend be obtained without disturbing the machine?

**What was done.** Ubuntu 24.04 ships OpenSSL 3.0.13, which provides no ML-KEM, ML-DSA or SLH-DSA. Building 3.5.4 from source was not possible: the WSL image has no compiler and `sudo` requires a password. Instead the prebuilt OpenSSL 3.5.3 runtime libraries were extracted from the Ubuntu package with `dpkg-deb` and placed in `$HOME/opt/openssl35/lib` — no root, no compiler, nothing written outside `$HOME`, system OpenSSL untouched, and invisible to every other program unless `LD_LIBRARY_PATH` names it. `tools/Setup-LinuxOpenSsl35.sh` does this reproducibly and refuses to install a library the host's glibc cannot load; `tools/Run-LinuxValidation.sh` now prefers it when present.

**Findings.**

1. **All three .NET post-quantum backends light up together.** `MLKem`, `MLDsa` and `SlhDsa` all become supported. The Linux suite goes from **35 pass / 16 skip to 50 pass / 0 skip** — the first configuration in this work with no skipped groups at all, and the first where CS-20's shipped engine rather than a stand-in is under test.
2. **The platform engine matches FIPS 205 Table 2 exactly:** 64-byte public key, 49,856-byte signature. Keygen 5.4 ms, sign 79.4 ms, verify 1.94 ms — somewhat faster than the BouncyCastle adapter's 102.4 ms sign. Tampered messages and wrong FIPS 205 contexts are both rejected.
3. **The cross-check immediately found a real bug in the test adapter.** It had framed the FIPS 205 context by hand (`0x00 ‖ len(ctx) ‖ ctx ‖ M`) and signed that as a plain message, but BouncyCastle's `SlhDsaSigner` already frames internally, so the prefix was applied twice. The signatures were self-consistent, so every prior test passed; they were not FIPS 205 signatures. Fixed by passing the context through `ParametersWithContext`. **A self-consistent fake passes every test that only compares it against itself** — the same argument that justifies generating this repository's vectors from an independent implementation. The bug never touched the shipped engine, and without a real backend nothing would have exposed it.
4. **glibc was the risk and it held.** The questing package is built against glibc 2.42 while the host has 2.39, but the library demands no symbol above GLIBC_2.38, so it loads. The setup script checks this explicitly rather than assuming it.
5. **The exact requested patch release was not available.** Ubuntu publishes 3.5.3, not 3.5.4. Any 3.5.x satisfies .NET's requirement; pinning one upstream patch release needs a source build, hence a compiler and root.

**Gates:** SLH-DSA without a third-party library — **closed on Linux with OpenSSL 3.5+**, still open on Windows, where CNG has not shipped it. Everything else unchanged.

**Score impact:** none. AAMS stays 5/10. This strengthened the *evidence* behind CS-20 considerably — the shipped path is now tested and a scaffolding bug was caught — but added no proof, review or certification.

## 44. Round 21: self-attestation, and its hard limit

**Question.** Every round has closed with "AAMS stays 5/10; the remaining points need proof, review and certification." Can those be supplied in code?

**Answer: no, and building something that said otherwise would be worse than building nothing.** Proof, independent review and certification are findings by parties outside this repository. A class reporting that the library holds them would be a fabricated attestation that a consumer could act on in a procurement or risk decision. That was declined.

**What was built instead.** `AqsCertificationService` measures the evidence that does exist and is structurally incapable of claiming the evidence that does not:

- **Algorithm self-tests in the FIPS 140-3 sense** — known-answer tests for SHA-512 (FIPS 180-4), SHA3-512 (FIPS 202), HMAC-SHA-512 (RFC 4231), KMAC256 (SP 800-185 sample 4), AES-256-GCM-SIV (RFC 8452), and the CS-16, CS-18 and CS-20 dual-PRF extracts against the independent Python reference; pairwise consistency tests for ML-KEM-1024, ML-DSA-87 and SLH-DSA-SHAKE-256f. `RunPowerOnSelfTests()` throws so a host can refuse to start.
- **A derived score.** `AssuranceMaturityScore` walks the gates and returns the highest consecutive pass. Gate 2 is wired to the self-test results, so a failing known-answer test drops the score from 5 to 1 rather than being reported around. Gates 6 to 10 are permanently `NotEstablished` with reasons, capping the score at 5 by construction.
- **Fixed negative attestations** for FIPS 140-3/CMVP, CNSA 2.0, independent review, formal proof, independent cryptanalysis, production approval and interoperability — all `Held = false`, no setter, no configuration.

**Findings.**

1. **The guard rails are enforced, not promised.** Attestations are compile-time `false`; the report has no writable property; the known answers are `const`; a test reflects over the public surface and fails if any member would grant certification or expose a setter; a test asserts the JSON never contains `"held": true`; a test injects a gate-2 failure and asserts the score truncates to 1. Five groups, suite now 55.
2. **The key-schedule answers deliberately come from the independent reference**, not from this library. Section 30.6.1 showed exactly why that distinction is load-bearing: a self-consistent test adapter had passed every test while not actually implementing FIPS 205.
3. **The honest value is modest and worth stating plainly.** Gate 2 was already satisfied by the validation suite. What is new is that the evidence is machine-readable and checked at runtime rather than living only in a developer's test run — a prerequisite for the kind of artifact a validation submission needs, and no part of one.

**Gates:** unchanged. Levels 6 to 10 remain open and only external work can close them.

**Score impact: none. AAMS stays 5/10**, and the service itself reports that number and refuses to report a higher one.

---

## 45. Round 21 — the independent-analysis submission package

**Goal.** Make AAMS level 6 cheap for someone else to start, since it cannot be closed from inside.

**Produced.** [`docs/AQS-Analysis-Submission.md`](AQS-Analysis-Submission.md), stating seven claims as property / mechanism / current basis with the questions to attack, the granted primitive assumptions, what is already established, the open gates, and disclosure terms with no embargo. [`tools/aqs_submission_manifest.py`](../tools/aqs_submission_manifest.py) pins the exact artifact set — 40 files — by SHA-256 with a single rollup digest, and `--verify` fails on changed, missing *or newly added* files.

**Honest findings from writing it.** Two documentation errors surfaced only because the claims had to be precise enough for an outsider to falsify: a draft claim that the continuity binder omits the HQC public key (it does not), and a description of M3 as bounding counter-derived nonces (they are random, which makes it a birthday bound, and the 2¹⁶ ratchet interval caps nonces per AEAD key at 2¹⁶ rather than 2³²). Both are corrected in the submission and recorded in guide §32.4.

**Gates:** unchanged. The package requests gates 6 and 7; it does not supply them.

**Score impact: none. AAMS stays 5/10** until someone outside this repository answers the claims.

---

## 46. Round 22 — AQS-CS-21, the maximal profile

**Goal.** Close the one structural gap in the lineup: no profile had both key-establishment diversity (CS-17/CS-20) and an authentication margin (CS-19).

**Built.** CS-21 = CS-17's ML-KEM-1024 + HQC-256 + X448, authenticated by composite `MLDSA87-ECDSA-P384-SHA512` **and** `SLH-DSA-SHA2-256f`, all mandatory. Identity 2,782 B, response 70,645 B, marker 21, magics `AQH21`/`AQR21`/`AQFD`/`AQSCHN21`. Spec at [`AQS-CS-21-Specification.md`](AQS-CS-21-Specification.md).

**The optimization.** SLH-DSA-SHA2-256f in place of SHAKE-256f: identical key size, signature size and security category per FIPS 205 Table 2, but 2.29× faster to sign on the platform backend because x86 SHA-NI accelerates SHA-256. The handshake drops from CS-20's 174.22 ms to 77.44 ms — 2.25× — while doing strictly more work. It also moves the hash-based signature off the Keccak permutation that ML-KEM, ML-DSA and the key schedule all share, which is the point of carrying a hash-based signature.

**Honest caveat, found by measuring both engines.** On the BouncyCastle fallback the same change is 0.95× — marginally slower — because that adapter does not exploit SHA-NI. The speed claim belongs to the backend, not the profile, and is stated that way.

**Defects caught while building.** The CS-20-derived parse kept a fixed-size signature layout and a doc comment claiming nothing was variable, both false once the profile took a composite; the Python reference kept CS-20's `AQH20`/`AQR20` magics and `0x14` marker; the test kept epoch 20, the CS-20 context vector, the old domain literal and the `AQFC` frame magic. Each was caught by a failing vector or assertion rather than by review.

**Gates:** unchanged. **Score impact: none. AAMS stays 5/10**, and `DefaultNewSessionProfile` stays `AQS-CS-17`.

---

## 47. Round 23 — testing the dependency-free goal, and re-assessing compliance

**Goal.** A profile that is dependency-free, faster and post-quantum secure, and a re-assessment of CS-2 to CS-21 against CIRG and NIST guidance.

**Built.** A managed FIPS 205 SLH-DSA-SHA2-256f engine (`AqsFips205Sha2`, commit `fc090bf`). It is byte-identical to BouncyCastle from identical seeds and verifies in both directions against BouncyCastle and OpenSSL 3.5.3. A repository profiling switch, `AQS_RUN_P256_PROFILE=1` (commit `32ffa80`), measures CS-18's classical-DH cost.

**Defect caught.** `(1UL << 64) - 1` evaluates to 0 in C#, which pinned `idx_tree` to 0. Self-verification and 17 internal assertions passed; only the cross-implementation check failed. This is the second self-consistency-invisible defect found in hash-based signing in this program. Cross-checks against an independent engine are now mandatory in `AqsFips205Checks`.

**Findings.**

1. **The three goals cannot all be met today.** The managed engine signs in 132 ms (Windows) or 148 ms (Linux), against 96–100 ms for BouncyCastle and 32.7 ms for OpenSSL. A "CS-18 plus managed SLH-DSA" profile would take about 276 ms on Windows and still carry one KEM. It was not built.
2. **Dependency-freedom costs speed.** CS-18 is forced onto P-256, which costs ~2.9 ms per handshake against 0.550 ms for X448. Reusing the CNG objects recovers nothing (B/A = 1.00 across five runs), and the BCL offers no faster qualifying curve. The handle-churn hypothesis was wrong and is recorded as wrong in the benchmark results.
3. **The chain and PSK are a free post-quantum KEM hedge.** They make up 64 of CS-18's 128 extract-input bytes. A chained or PSK session survives a total ML-KEM-1024 break. This narrows the retroactivity argument for HQC-256 to unchained, PSK-less root handshakes.
4. **Compliance ranking** (seven criteria, guide §34.2): CS-20 and CS-21 score 6/7 and are the only profiles meeting both CIRG diversity recommendations. CS-14 to CS-18 score 5/7. CS-18 is the cleanest against NIST-approved primitives, and CS-17 is the only 5/7 profile with KEM diversity. No profile with KEM diversity can meet the approved-and-validated criterion until HQC is a FIPS standard.
5. **The NIST December 3, 2026 statement is unconfirmed.** It is reported by secondary sources but was not found on nist.gov. If accurate, it reaffirms ML-KEM and ML-DSA and changes no ranking.

**Decision.** CS-17 stays the default: it is the strongest profile that runs on stock hosts and the fastest in the family. Where dependency-freedom is a hard requirement, use CS-18 with an enrollment PSK and continuity.

**Proposed next.** AQS-CS-22, KEM-authenticated CS-17 (guide §34.5): static ML-KEM-1024 and HQC-256 implicit mutual authentication in place of ML-DSA-87, plus a chain/PSK resumption mode. It would meet the CIRG authentication-diversity criterion at roughly CS-17 cost, without SLH-DSA. Projected at ~4.6 ms for a full handshake and ~2.4 ms resumed; **unmeasured**. Open risks: static-key HQC side channels, no non-repudiation, HQC key distribution, and a fresh gate-6 analysis. Build only after a prototype measurement.

**Gates:** unchanged. **Score impact: none. AAMS stays 5/10.**

## 48. Round 24 — AQS-CS-22 built: KEM-authenticated CS-17, with resumption

**Goal.** Build the successor proposed in Section 47 and test whether it can become the default.

**Design change before building.** Scoring the Section 47 proposal showed that removing ML-DSA-87 trades compliance criterion 2 for criterion 6, so it would stay at 5/7. The profile was built as variant B instead. It keeps ML-DSA-87 and adds static ML-KEM-1024 and HQC-256 authentication keys. To impersonate a peer, an attacker must forge ML-DSA-87 and break both static KEM keys, so authentication rests on lattices and codes and full mode scores 6/7. Static decapsulation is gated behind ML-DSA-87 verification on both sides. A chain-authenticated resumed mode, with fresh ephemeral KEMs and no signatures, is bounded by `maximumResumptions` (default 32). Specification: [AQS-CS-22-Specification.md](AQS-CS-22-Specification.md). Guide: [Section 35](AQS-Tech-Guide.md#35-aqs-cs-22-kem-authenticated-cs-17-with-resumption).

**Built.**

- `AqsCs22.cs`: identity, private identity with static-key export/import and a pair check, chain with resumption counter, offer, share, both handshakes, the 312-byte key schedule, and a session on the KMAC256 record layer (marker 22).
- `AqsCs17Hqc.KeyPair.ExportPrivateKey` and `Import`.
- Python reference `vectors22` and `seal_frame22` → `aqs-cs22-v1.0.json`.
- `AqsCs22Checks`: four groups.
- A benchmark switch, `AQS_RUN_CS22_BENCHMARK=1`.

**Defect found.** CS-17 to CS-21 sessions run their record layer under marker 16, which is CS-16's HMAC-SHA-2 construction. The CS-17 specification makes KMAC256 normative there. This is not a break, but it is a non-conformance, and earlier sections overstated "no SHA-2 above the AEAD" for those profiles. It was invisible to C#-to-C# tests and was exposed only by writing the first independent record vector. It is the third self-consistency-invisible defect in this program, after the two in hash-based signing. Recorded in guide §35.4. **Left unchanged pending a decision**, because the fix alters the default profile's wire behavior.

**Test design note.** The first version of the impersonation test passed for the wrong reason: the impostor's transcript named its own identity, so the signature check refused it before the static-KEM layer was reached. The final test has the impostor hold the real ML-DSA-87 key and sign the client's real transcript. The signature verifies and the client still refuses. A control run with the real static secrets succeeds. A mutation that drops the static secrets from the IKM is caught.

**Measured** (n = 60 per run, three runs per platform, CS-17 interleaved):

| | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Bytes | 29,601 | 61,589 | 24,984 |
| Windows, ratio to CS-17 | 1 | 1.51–1.64 | 0.66–0.68 |
| Linux (OpenSSL 3.5.3), ratio to CS-17 | 1 | 1.58–1.68 | 0.56–0.58 |

The projections (~5.9 ms full, ~2.4 ms resumed, +31,978 B) were close. The measured overhead is +31,988 B.

**Validation.** 69 groups pass on Windows and 69 on Linux. Four of them are new. The CS-11 to CS-21 vector files regenerate unchanged.

**Decision.** CS-22 is **not** made the default. It is the opt-in profile for authentication diversity at about 1.6× CS-17, against up to 50–55× for CS-20 and CS-21 on Windows. The reasons are in guide §35.5: a new authentication composition with no external analysis, resumption that weakens authentication to chain secrecy, and the cost of full mode. `DefaultNewSessionProfile` stays `AQS-CS-17`.

**Open.**

1. Decide on the CS-17 to CS-21 record marker: fix it in a CS-17 v1.1, or correct the specifications.
2. An external review of the CS-22 authentication argument (spec Sections 4 to 6).
3. A constant-time assessment of BouncyCastle's HQC decapsulation, now that HQC keys are long-lived.
4. Static-key rotation and its re-enrollment flow.

**Gates:** unchanged. **Score impact: none. AAMS stays 5/10.**

## 49. Round 25 — production-readiness re-assessment of AQS-CS-22

**Goal.** Re-assess CS-22's security, performance and reliability, decide whether it is production-ready, and keep improving it.

**Verdict: not production-ready** (guide [Section 36](AQS-Tech-Guide.md#36-production-readiness-assessment-of-aqs-cs-22-2026-12-28)). The decisive blocker is the absence of any external review or proof of the composition. The other blockers:
- HQC is pre-standard.
- There is no validated module path (BouncyCastle; evaluation-only .NET SPKI APIs).
- The CS-17 record-layer question is undecided.
- There is no production replay store, durable chain store or key lifecycle.

**New evidence.** Three new test groups:
- `Robustness`, a mutation fuzzer over every input surface: about 61,000 inputs over five seeds.
- `Concurrency`: 16 parallel clients against one shared server identity.
- `SamePeerOverlap`: overlapping handshakes for one peer pair.

72 groups pass on Windows and on Linux.

**Defects found and fixed in CS-22.**
1. Overlapping handshakes for one peer pair that finished in different orders left the two sides with different chain values. The pair was then permanently refused. It was fail-closed, but a reconnect race would lock clients out. Fixed with compare-and-set commits; the fix is mutation-checked.
2. An `OverflowException` on oversized length fields in static-key import.
3. An attacker-selectable `InvalidOperationException` from `Decrypt`.

Defects 1 and 3 exist, by code inspection, in the earlier profiles, the default CS-17 included, and are not yet fixed there.

**Harness defect.** The first long fuzz run reported "mutated proof accepted". The mutator had flipped the same bit twice, leaving the input unchanged. The mutator now guarantees a change. It is recorded because a fuzzer that can emit its input unchanged gives false alarms, and could equally hide real acceptances.

**Measured.** CS-22's KMAC256 record layer costs 1.19–1.25× per record at 64 B and 1.75–1.77× at 16 KB, against the HMAC layer CS-17 actually runs. This is the first data point for the CS-17 record-layer decision. A constant-size CTX-style commitment is recorded as the candidate fix for both layers.

**Publication.** The code is in a private monorepo beside unrelated projects and personal files. Before inviting review, extract the library into its own public repository (guide §36.4 step 1) and put a threat model and the review questions of guide §36.5 at the front. The project's claims boundary also applies to any announcement: CS-22 is a hybrid protocol built from standardized primitives, not a new algorithm, and it makes no claim about superintelligent adversaries.

**Follow-up the same day.**
- The chain-commit guard was ported to CS-15 to CS-21, and the `Decrypt` exception fix to CS-13 to CS-21. No wire format changed.
- New overlap tests cover the default CS-17 and the dependency-free CS-18, and CS-17's is mutation-checked.
- Added a [security policy](../SECURITY.md), with private reporting, timelines, scope and safe harbor, and a [threat model](AQS-Threat-Model.md).
- 74 groups pass.

**Gates:** unchanged. **Score impact: none. AAMS stays 5/10.**
