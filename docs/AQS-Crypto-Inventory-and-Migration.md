# AQS-CS-11 to CS-22 Cryptographic Inventory and Migration Plan

**Scope:** `System.Aqs.Cipher` component release and the integration contract presented to adopters. This is not an inventory of any customer's deployed systems and does not assert that a customer's environment has migrated. Firmware, hardware roots, PKI, TLS, cloud services, supplier fleets, and organization-wide data inventories require an adopter-side assessment.

**Current status:** Component inventory complete from the current source tree; migration procedure and adopter evidence checklist documented. Provider qualification remains local to the .NET 10 test environment. No FIPS 140 validation, CNSA 2.0 approval, PCI DSS assessment, or production endorsement is claimed.

## 1. Component cryptographic inventory

| Component/use | Current AQS-CS-11 to CS-22 mechanism | Standard/assumption | Code or owner boundary | Known migration/security concern |
| --- | --- | --- | --- | --- |
| Key establishment, PQ | ML-KEM-1024. CS-11 to CS-13: client encapsulates to the server's long-term key (no handshake forward secrecy). CS-14 and CS-15: ephemeral client key, server encapsulates | NIST FIPS 203; Module-LWE assumption | `AqsAlgorithms.cs`; server private key and rotation owned by caller/KMS | Highest FIPS 203 category; .NET API is evaluation-purpose in current source; provider/API validation and cross-platform results remain open. NIST IR 8547's default balance is ML-KEM-768; 1024 needs workload-specific rationale. |
| Key establishment, classical | P-256 ECDH. CS-11 to CS-13: client ephemeral × server long-term. CS-14 and CS-15: ephemeral × ephemeral | ECDH on elliptic-curve discrete logarithm; quantum vulnerable | `AqsAlgorithms.cs`; server key lifecycle and public-key authorization external | Classical/PQ transition hedge only. It is not a second PQ foundation; static server key compromise may expose the classical component for recorded handshakes. |
| Authentication signatures | Mutual ML-DSA-87 over the profile transcript; CS-12 also binds both signer SPKIs into the transcript and checks that the client's private key matches | NIST FIPS 204; module-lattice signature assumption | `AqsAlgorithms.cs`; trust-anchor, certificate, revocation and identity-to-key mapping external | Key bytes/identity strings are supplied by the application. PKI lifecycle and authorization are not included. |
| Transcript/context | SHA-512; canonical AQS7 context; domain and length-prefix binding | FIPS 180-4 SHA-512; custom transcript encoding | `AqsAlgorithms.cs` | Encoding is specified in AQS-CS-11 spec; no independent interoperable vectors yet. |
| Hybrid combiner and confirmation | CS-11 to CS-13: HMAC-SHA-512 extract/expand-style schedule with domain and length framing in the key input. CS-14: exactly HKDF-SHA-512, salt `TH`, IKM `ss_kem ‖ ss_ecdh ‖ psk`. CS-15 adds the continuity chain as a fourth input, IKM `ss_kem ‖ ss_ecdh ‖ psk ‖ chain`. CS-16 replaces the extract with a dual-PRF form, `HMAC(TH, IKM) XOR HMAC(IKM, label ‖ TH)`, so the schedule no longer relies on HMAC being a dual-PRF; the second term keys HMAC with the secret and needs only the ordinary PRF assumption. The XOR-combiner independence argument is heuristic, since both terms read the same TH and IKM. CS-17 keeps the dual form but moves it to KMAC256 over SHA3-512 transcripts, and adds HQC-256 as a second KEM: IKM is `ss_mlkem ‖ ss_hqc ‖ ss_x448 ‖ psk ‖ chain`. **CS-17 is the first profile with a third-party dependency** (BouncyCastle, not FIPS-validated) and HQC is not yet a published NIST standard, so expect a breaking revision; CS-16 stays BCL-only. Role/epoch labels; 32-byte HMAC confirmations | HMAC-SHA-512 is standardized; custom composition needs SP 800-56C/SP 800-227 review | `AqsAlgorithms.cs` | No formal reduction or validated combiner conformance. Do not infer security solely from concatenating KEM/ECDH secrets. |
| Record encryption | AES-256-GCM-SIV, random 96-bit nonce, 128-bit AEAD tag; POLYVAL via PCLMULQDQ when available (`AqsPolyvalClmul.cs`), otherwise the scalar kernel | RFC 8452 and AES-256 | `AqsAlgorithms.cs`, `AqsPolyvalClmul.cs`, provider AES | Nonce misuse resistant construction; platform/provider behavior and constant-time properties still need independent review. |
| Extra record commitment | CS-11/CS-12: HMAC-SHA-512 truncated to 256 bits. CS-13: full HMAC-SHA-256 (256 bits). Each uses a separate derived key and covers the whole record AAD and AEAD body | HMAC-SHA-512 / HMAC-SHA-256 standard (FIPS 198-1, FIPS 180-4); composition custom | `AqsAlgorithms.cs` | Key/context commitment goal is not proven as CMT-4. Not an established security-strength increase. The CS-13 change is for speed; the generic collision cost is unchanged at about 2^128. |
| Traffic-key ratchet (CS-12) | `TK_{g+1} = first32(HMAC-SHA-512(TK_g, label ‖ epoch ‖ g+1))` every 2^16 records; previous generation erased; record keys cached per generation | HMAC-SHA-512 as a one-way function/PRF; custom schedule | `AqsCs12.cs` | Per-key usage ≤ 2^16 records. In-session forward secrecy depends on memory erasure. No formal model yet. |
| In-session key update (CS-13) | Client-initiated ML-KEM-1024 update: `RK_p = HMAC-SHA-512(UT_p, RK_{p-1} ‖ ss)`, new directional keys per 32-bit key phase. The phase and record type are authenticated in the `AQF5` frame header. The old root, keys, decapsulation key, and `ss` are erased | FIPS 203 ML-KEM-1024; HMAC-SHA-512 as a dual PRF (not proven for this composition) | `AqsCs13.cs` | Heals after a passive state compromise only. An active attacker holding stolen state during an update can substitute it. Update cadence is the adopter's policy. An authenticated update that cannot be processed closes the session. |
| External PSK (CS-14 and CS-15, optional) | 256-bit PSK as the third HKDF input; identity (1–255 bytes, sent in clear) and PSK mode bound in the transcript; exact match required | Symmetric secret; quantum-safe; no lattice or ECC assumption | `AqsCs14.cs`; provisioning, rotation, and erasure by the adopter | Must be random, not a password. Static, so it provides no forward secrecy of its own. The identity is visible on the wire. |
| Key exporter (CS-14 and CS-15) | `HKDF-Expand(exporter secret, "AQS-CS-1x exporter " ‖ label ‖ 0x00 ‖ L(ctx) ‖ ctx, L)` (profile label per profile) | RFC 5869 | `AqsCs14.cs`; use and storage of exported keys by the adopter | Bound to the handshake, so not refreshed by key updates. |
| Continuity chain (CS-15) | 32-byte per-pair secret as the fourth HKDF input; `chain_next = HKDF-Expand(PRK, "AQS-CS-15 continuity" ‖ epoch, 32)`; possession proved by a 32-byte HMAC-SHA-512 binder bound to the offer; `chainId = SHA-256(...)[0..16]` from the identity pair | Symmetric secret; security rests on HMAC-SHA-512 as a PRF, with no lattice or ECC assumption | `AqsCs15.cs`; storage, backup, and erasure of the chain are the adopter's | **New durable secret.** Must be stored encrypted at rest and treated as key material; it is the input that survives a break of ML-KEM and P-256. Backups must stay in step with the peer: a stale chain desynchronizes, and only the server being one handshake ahead is recoverable. First contact is trust on first use. Compromise is outgrown at the first unobserved handshake, never detected. Replicas under one identity must share the store; locking is unspecified. |
| Chain state at rest (CS-15) | `"AQSCHN15" ‖ 0x01 ‖ flags ‖ chainId ‖ uint64 index ‖ current ‖ previous` (98 bytes), via `Export`/`Import` | Repository format, not a standard | `AqsCs15.cs`; the adopter chooses the encryption and store | Import checks the identity pair but is not authenticated beyond that; wrap it with your own AEAD. The retained previous value is a second live secret for one generation. |
| Ordered framing/replay challenge | AQF4 uint64 sequence (CS-11/CS-12); AQF5 sequence, phase, and type (CS-13); random 256-bit challenge; injected replay-store interface | Application/distributed-store contract | `AqsAlgorithms.cs`; production store external | Tests use an in-memory fake. Shared, durable, atomic, expiry-aware storage is required across server replicas. |
| Entropy | .NET cryptographic RNG for nonce, challenge, and platform algorithms | Operating-system/provider entropy services | Runtime/provider boundary | No independent entropy-source assessment or module validation is included. |
| PQ foundation diversity | None: ML-KEM-1024 and ML-DSA-87 both rest on module lattices; P-256 is classical | CIRG recommends hybrids across different foundations | Planned SLH-DSA (FIPS 205) co-signature; HQC/FrodoKEM tracked | Gap. Blocked on validated providers (`SlhDsa.IsSupported` = False on the reference host). Do not substitute an in-house implementation. |
| Dependencies/build | .NET 10 target; no third-party NuGet package references in the library project | Runtime and platform cryptographic providers are still dependencies | `System.Aqs.Cipher.csproj` | SDK/runtime and provider versions must be pinned and inventoried per release; validated on Windows x64 (all groups) and Linux x64 (OpenSSL 3.0.13: record layer and vectors; handshakes fail closed because ML-KEM/ML-DSA need OpenSSL 3.5+). ARM64 has not been run. |

## 2. Risk-prioritized adopter migration procedure

1. **Inventory first.** Record algorithms and owners across TLS/IKE/SSH, application protocols, certificates and CAs, software/firmware signing, boot/update paths, HSM/KMS, dependencies, vendors, and persisted ciphertext. Record data sensitivity, retention horizon, exposure, updateability, and replacement lead time. Identify harvest-now/decrypt-later data and irreversible firmware/root-of-trust dependencies.
2. **Set policy and scope.** State whether NIST or CNSA 2.0 requirements apply. CNSA 2.0 and validated-product requirements for National Security Systems are separate from this AQS component. Follow applicable deadlines and acquisition requirements; do not treat federal dates as universal private-sector obligations.
3. **Choose between CS-17 and CS-16 first.** CS-17 is the only profile whose key agreement does not fail as a unit when module lattices do, and the only one that depends on a library outside the .NET base class library. Take CS-17 when a correlated lattice failure is the risk you care about and you can accept a non-FIPS-validated dependency, a wire format that will change when NIST publishes HQC, and a 5.2× larger handshake. Take CS-16 otherwise; it is unchanged, supported and BCL-only.
4. **Pilot CS-16 or CS-15 where supported.** CS-16 is CS-15 on the wire, so the chain guidance below applies unchanged; CS-16 additionally commits each record to one key and context, verified before decryption, and enforces per-phase usage budgets. Plan the key-update path for channels that could reach them.
5. **Pilot CS-15 where supported.** Decide first whether each peer pair can keep durable state. If it can, persist the continuity chain encrypted and back it up in step with the peer: from the second handshake on, an attacker must also read that state, which is the only configuration here that beats ML-KEM-1024 alone against a quantum attacker without provisioning a PSK. If it cannot, CS-15 behaves as CS-14 on every connection and a PSK remains the only such configuration. Continuity is fail-closed, so a lost or stale chain refuses the handshake rather than downgrading; plan re-enrollment.
6. **Pilot CS-14 where supported.** Decide whether to provision per-pair 256-bit PSKs. They are the only configuration in which key agreement is stronger than ML-KEM-1024 alone against a quantum attacker. CS-14 servers no longer need long-term ML-KEM or P-256 keys. Set a key-update cadence (time- or record-based) and route every inbound frame through `Open` so control records are handled. Both peers must hold each other's trusted ML-DSA-87 SPKI before the handshake. Provision and authorize ML-KEM-1024/ML-DSA-87 keys through the existing trust/KMS boundary. Record provider validation, key ownership, revocation, recovery, resource, interoperability, and incident procedures. CS-11 fails closed when providers are unavailable; do not downgrade silently.
7. **Dual-read, single-write migration.** For a staged migration, identify each stored object by its authenticated profile/version and key ID. Continue authorized decryption with the historical profile and key context. Write new data through a completed CS-11 session. Re-encrypt old data only after authenticated decryption; preserve original data until integrity, restore, and retention policy checks pass. Never reinterpret an old envelope as CS-11 or try arbitrary keys/profiles.
8. **Move protocol and trust infrastructure.** Update certificates, trust roots, code/firmware signatures, network protocols, client/server products, and KMS policies independently. Prioritize long-lived secrets, sensitive in-transit records, firmware, and hardware roots that are hard to update. Establish replacement plans for systems that cannot support the required cryptography.
9. **Maintain agility and evidence.** Pin algorithm/profile identifiers, define minimum policy, monitor and report remaining vulnerable systems as applicable, and reserve CPU, memory, bandwidth, storage, and packet-size capacity for PQC. Test migration rollback/recovery operationally while keeping cryptographic downgrade prohibited. Publish benchmark and interoperability evidence per target platform.

## 3. AQS profile migration map

| Existing data/session | New session/write policy | Read/migration treatment |
| --- | --- | --- |
| CS-2 direct envelope | CS-17 (or CS-16) for newly established authenticated sessions | Use the historical CS-2 key, transcript, epoch, and expected key ID with the CS-2 reader. Authenticate fully, then re-encrypt under an established CS-11 session. |
| CS-3/CS-7 session record | CS-17 (or CS-16); no negotiation fallback | Historical session records require their original profile-specific session/root keys and transcript. The profile marker alone cannot reconstruct lost secrets. |
| CS-11 | **Legacy for new sessions.** New sessions use CS-17 (bootstrap default) or CS-16. CS-11 remains available only through its explicit entry point, for peers not yet migrated; that entry point now warns `AQSLEGACY` | Resolve only the expected key ID/epoch and use the matching authenticated session. Reject altered profile markers, sequence, AAD, or transcript. |
| CS-12 | **Legacy for new sessions.** New sessions use CS-17 or CS-16. CS-12 remains available through `AqsCs12ClientHandshake.Start`, which now warns `AQSLEGACY` | Same as CS-11. Records are session-bound; the ratchet generation follows the sequence number. A record lost from its session cannot be re-opened after the generation has ratcheted, by design. |
| CS-13 | **Legacy for new sessions.** New sessions use CS-17 or CS-16. CS-13 remains available through `AqsCs13ClientHandshake.Start`, which now warns `AQSLEGACY` | Same as CS-12. Additionally, a record cannot be opened after its key phase has been replaced, by design. |
| CS-14 | **Legacy for new sessions.** New sessions use CS-17 or CS-16. CS-14 remains available through `AqsCs14ClientHandshake.Start`, which now warns `AQSLEGACY` | Same as CS-13. Exported keys are the application's to store and retire. |
| CS-17 | Default for new sessions | Same as CS-16, plus: a BouncyCastle dependency to vendor-review and track; an 8,916-byte offer and 20,685-byte response, so check MTU, buffer and timeout assumptions; HQC round-4 bytes that will change when NIST publishes the standard. Authentication is still ML-DSA-87 only. |
| CS-16 | Supported, no longer default; **the BCL-only choice** | Same as CS-15, plus per-phase usage budgets that fail closed: a caller must handle the key-update path when a long-lived channel reaches 2^32 application records or 2^40 application bytes in one phase. |
| CS-15 | **Legacy for new sessions**, through `AqsCs15ClientHandshake.Start`, which now warns `AQSLEGACY` | Same as CS-14, plus the continuity chain state above. |

`AqsCertificationService` reports this inventory's assurance posture programmatically: FIPS 140-3 style algorithm self-tests, the AAMS gates with the score derived from them, and the attestations the library does not hold. It issues no certification and has no API that could; guide Section 31 explains the design. CS-20 adds SLH-DSA-SHAKE-256f (FIPS 205) beside ML-DSA-87, so authentication needs two post-quantum forgeries rather than one; it costs +203 ms and +49,856 bytes per handshake and needs a platform SLH-DSA backend that most hosts do not yet have, so it suits rare handshakes and long sessions only. Guide Section 30 covers it.

Three profiles are supported for new sessions, and they are not a ranking. CS-17 alone has a second KEM, the only mechanism here that survives a quantum adversary attacking confidentiality, at the cost of a non-FIPS dependency and a wire format that will change when HQC is standardized. CS-19 and CS-18 are base-class-library only; CS-19 adds composite MLDSA87-ECDSA-P384-SHA512 identities, whose classical half falls to Shor and so gives a classical margin only. Guide Section 29.5 has the decision table.

### 3.1 Profile lifecycle: the write path is retired, the read path is not

No profile is removed, and none will be. Removing a superseded profile is tempting — it looks like it stops consumers choosing something weaker — but it does not do that and it costs real evidence.

**What removal would not buy.** Profiles are never negotiated: every profile rejects every other marker and fails closed, so an attacker already cannot force a peer down to an older suite. The only thing removal prevents is *your own developers* selecting an old profile deliberately, and it does not even prevent that, because the code stays in published package versions and in history. The threat is a usability one, so the control belongs in the compiler, not in the absence of code.

**What removal would cost.** Four concrete things: AQS-CS-17's downgrade test builds a real CS-16 offer to prove a CS-17 server rejects it; the CS-8 scalar POLYVAL kernel is the differential oracle for the hardware carry-less path; this migration map's own instruction to read a CS-2 envelope with the CS-2 reader needs that reader to exist, or the data is lost; and the published CS-11 to CS-16 vectors stop being verifiable, which turns the research record into documentation of something nobody can run.

**The policy instead:**

| Tier | Profiles | Status |
| --- | --- | --- |
| Supported for new sessions | CS-17 (default), CS-16 | Choose deliberately: CS-17 for assumption diversity, CS-16 for a base-class-library-only, stable-format build. |
| Legacy for new sessions, fully supported for reading | CS-11 to CS-15, CS-2 envelopes | Client entry points carry `[Obsolete(DiagnosticId = "AQSLEGACY")]`. Decryptors, sessions and **server-side** entry points are untouched, so a server can keep answering unmigrated clients and stored data stays readable. |
| Historical | CS-1, CS-3 to CS-10 | Documentation only; no separate current entry point. |

A consumer that starts a new session under a legacy profile gets `warning AQSLEGACY` naming the replacement, and a hard build failure if the project sets `TreatWarningsAsErrors`, which is the behavior that was wanted from removal without any of its costs. Suppress it only at the call sites that must reach a legacy peer, and record why.

Note that **higher profile numbers are not a security ranking.** CS-16 is the correct choice over CS-17 for a deployment that cannot take a non-FIPS-validated dependency or needs a wire format that will not change when NIST publishes HQC.

The library does not yet provide a unified multi-profile historical-key router or automated bulk re-encryption service. Adopters must implement those using their authorized key-management and data-migration systems.

## 4. Adopter checklist required beyond this component score

- Completed enterprise cryptographic bill of materials and owner/system inventory, including suppliers and cryptographic firmware/roots.
- Data sensitivity and retention-based prioritization with accountable deadlines and replacement funding.
- NIST IR 8547/OMB and NSA/CNSA applicability decision; evidence of validated products where required.
- Per-platform provider qualification and benchmark/interoperability evidence.
- Durable shared replay store and identity/PKI trust, revocation, disaster recovery, and incident response.
- Independent AQS composition review, implementation/binary side-channel assessment, and required PCI/NIST/CNSA certifications for the actual deployment.

Passing the component-level AAMS gate does not imply this adopter checklist is complete.

## AQS-CS-21

Adds the composite `MLDSA87-ECDSA-P384-SHA512` alongside `SLH-DSA-SHA2-256f` on CS-17's key establishment, so authentication rests on a lattice problem, a classical elliptic-curve problem and a hash-based one, all mandatory.

| Component | Source | Migration note |
| --- | --- | --- |
| ML-KEM-1024, ML-DSA-87 (inside the composite) | .NET 10 BCL, stable API | none |
| `CompositeMLDsa` | .NET 10 BCL, **`[Experimental]` SYSLIB5006** | may change or be removed; pin the .NET version |
| `SlhDsa` (SHA2-256f) | .NET 10 BCL, **`[Experimental]` SYSLIB5006**, needs OpenSSL 3.5+ or Windows CNG | fails closed with no backend; BouncyCastle adapter is test-only |
| HQC-256, X448 | BouncyCastle, **not FIPS-validated**; HQC is **pre-standard** | wire format **will** change when NIST publishes HQC |
| SHA3-512, KMAC256, AES-256-GCM-SIV | .NET 10 BCL | none |

**Identity migration.** A CS-21 identity is `uint32 len ‖ compositeSpki(2710) ‖ uint32 len ‖ slhDsaPublicKey(64)` = 2,782 bytes. It is not interchangeable with any earlier profile's: a CS-17 client refuses it, and `AqsCs21Identity.Validate` refuses a bare ML-DSA-87 SPKI. Moving a deployment to CS-21 is a full identity re-issue.

**Key management gap.** `AqsKeyControl` is algorithm-agnostic and has no algorithm-specific support for any key type (composite and SLH-DSA included), so CS-21 key material is caller-managed. This is the main item blocking anything beyond research use.

## AQS-CS-22

CS-17's key establishment and ML-DSA-87, plus static ML-KEM-1024 and HQC-256 authentication keys per peer and a chain-authenticated resumed mode ([specification](AQS-CS-22-Specification.md)). It adds no new primitive or dependency to CS-17.

| Component | Source | Migration note |
| --- | --- | --- |
| ML-KEM-1024 (ephemeral and static), ML-DSA-87 | .NET 10 BCL, stable API | static ML-KEM keys persist as the 64-byte FIPS 203 seed |
| HQC-256 (ephemeral and **static**), X448 | BouncyCastle, **not FIPS-validated**; HQC is **pre-standard** | wire format **and stored static keys** will change when NIST publishes HQC; long-lived HQC keys need a constant-time decapsulation assessment |
| SHA3-512, KMAC256, AES-256-GCM-SIV | .NET 10 BCL | none; the record layer is KMAC256 under marker 22 |

**Identity migration.** A CS-22 identity is `L ‖ ML-DSA-87 SPKI(2,614) ‖ L ‖ ML-KEM-1024 ek(1,568) ‖ L ‖ HQC-256 pk(7,237)` = 11,431 bytes. It keeps the CS-17 ML-DSA-87 key, so moving a peer from CS-17 needs new static KEM keys but no new signing key. The identity encoding changes, so pins and continuity chains are re-established.

**Key management.** `AqsCs22PrivateIdentity.ExportKemPrivateKeys` produces the static KEM key blob (`AQSKEM22`), which is secret and MUST be stored encrypted. Rotating either static key changes the identity and therefore re-enrols the peer.

**Record-layer finding.** CS-17 to CS-21 sessions use the CS-16 HMAC-SHA-2 record layer (marker 16), not the KMAC256 layer their specifications describe (technical guide §35.4). Inventory entries for those profiles that list KMAC256 at the record layer should be read with that correction until a decision is made.
