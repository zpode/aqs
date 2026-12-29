# AQS-CS-12 Profile Specification

**Document ID:** AQS-SPEC-CS12-001  
**Version:** 1.0 (2026-12-23)  
**Status:** Normative research profile for the repository implementation. It is frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS11-001 v1.1](AQS-CS-11-Specification.md). Every rule there applies unless this document replaces it.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs12*` types; `AqsCs12ClientHandshake.Start`), .NET 10  
**Security claims:** none beyond the targeted properties listed in Section 2. No formal proof, no proven key commitment, no AI/AGI-resistance guarantee, and no claim of superiority over AES-256, ChaCha20-Poly1305, ML-KEM, or any earlier AQS profile.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose and non-goals

CS-12 is a **protocol-assurance revision** of CS-11. It uses the same primitives (ML-KEM-1024, P-256 ECDH, ML-DSA-87, SHA-512, HMAC-SHA-512, AES-256-GCM-SIV) and introduces no new cryptographic mathematics. It closes three gaps found in the CS-11 v1.1 review:

1. The CS-11 transcript did not bind either party's ML-DSA-87 authentication key.
2. CS-11 used one AEAD key per direction for the whole session, with no enforced per-key usage limit and no forward secrecy inside a session.
3. CS-11 checked challenge freshness only before its expensive verification work.

Non-goals: CS-12 does not add a second post-quantum KEM foundation, and it does not add a hash-based co-signature (Section 8).

## 2. Targeted properties

These are design targets supported by tests and independent vectors. None is proven.

| ID | Property | Mechanism |
| --- | --- | --- |
| P1 | **Authentication-key binding.** A signature or confirmation produced in a session with one client or server authentication key does not verify in a session that names a different key. | Both ML-DSA-87 SPKIs are in the transcript (Section 3), so every signature, confirmation, and derived key depends on them. |
| P2 | **Proof of possession of the bound key.** | The client verifies that its signing key matches the SPKI it bound into the transcript before it signs (Section 4). |
| P3 | **Bounded per-key usage.** At most 2^16 records under any one AEAD key. | Sequence-scheduled ratchet (Section 5). |
| P4 | **Forward secrecy within a session.** Compromise of a direction's state at generation *g* does not reveal traffic keys of generations below *g*. | One-way HMAC ratchet with erasure of the previous generation (Section 5). Holds only if the erased memory is not recoverable. |
| P5 | **Freshness at commit.** A challenge that expires during processing is not consumed. | The acceptance window is rechecked immediately before `TryConsume` (Section 4). |

## 3. Wire identifiers and transcript

| Item | CS-11 | CS-12 |
| --- | --- | --- |
| Offer | `AQH11 ‖ 0x01 ‖ 0x0B ‖ …` | `ASCII("AQH12") ‖ 0x01 ‖ 0x0C ‖ uint16_be(p256Len) ‖ uint16_be(ctLen) ‖ clientP256Spki ‖ mlKem1024Ciphertext`, with the same length rules |
| Record profile marker (inner header byte 6) | `0x0B` | `0x0C` |
| Domain string `DOMAIN12` | `AQS-CS-11 transcript …` | `ASCII("AQS-CS-12 transcript ML-KEM-1024 P-256 ML-DSA-87 v1")` |
| Label prefix in all derivations, signature messages, record AAD prefix, and commitment domain | `AQS-CS-11` | `AQS-CS-12` |

The transcript is

`TH = SHA-512( DOMAIN12 ‖ L(context) ‖ context ‖ L(serverMldsa87Spki) ‖ serverMldsa87Spki ‖ L(clientMldsa87Spki) ‖ clientMldsa87Spki ‖ L(serverKemSpki) ‖ serverKemSpki ‖ L(serverP256Spki) ‖ serverP256Spki ‖ L(offer) ‖ offer )`

where `L(x) = uint32_be(byte_length(x))`. Each ML-DSA-87 SPKI MUST be 64–8192 bytes and MUST import as ML-DSA-87.

The handshake key schedule, confirmations, and signature messages are those of CS-11 Section 5, with `DOMAIN12` and the `AQS-CS-12` label prefix. Signature messages are `ASCII("AQS-CS-12 server authentication ML-DSA-87 v1") ‖ TH` and `ASCII("AQS-CS-12 client authentication ML-DSA-87 v1") ‖ TH`.

## 4. Handshake changes

Each peer MUST know the other peer's trusted ML-DSA-87 SPKI before it signs or verifies. Both keys are transcript inputs.

1. `AqsSessionBootstrap.StartClient(trustedServerMldsa87Spki, clientMldsa87Spki, serverKemSpki, serverP256Spki, context)` starts a CS-12 handshake. `AqsSessionBootstrap.DefaultNewSessionProfile` was `"AQS-CS-12"` when this version was frozen; since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`, and a CS-12 handshake starts through `AqsCs12ClientHandshake.Start` with the same arguments (wire format unchanged). The four-argument overload explicitly starts a CS-11 handshake. The two profiles are separate and are never negotiated.
2. `CreateServerSignature` takes the trusted client SPKI and derives the server's own SPKI from its private key.
3. Before signing, `VerifyServerAndCreateClientProof` MUST check, in constant time, that the client private key's SPKI equals the transcript-bound `clientMldsa87Spki`. Only then does it verify the server signature.
4. `Accept` takes the server's ML-DSA-87 SPKI and the trusted client SPKI. After every verification step succeeds, it MUST recheck `issuedAt − 30 ≤ now < expiresAt` and then call `TryConsume`. Failure at either step yields no session, and a failure before that point leaves the challenge unconsumed.
5. A CS-12 server MUST reject `AQH11` offers. A CS-12 session MUST reject records with any profile marker other than `0x0C`.

## 5. Traffic-key ratchet and record keys

Each direction keeps a sequence number `seq` (starting at 0), a generation `g = floor(seq / R)` with **R = 2^16**, and a traffic key `TK_g`. `TK_0` is the handshake output for that direction (`client-to-server` or `server-to-client`).

`TK_{g+1} = first32( HMAC-SHA-512( key = TK_g, data = ASCII("AQS-CS-12 traffic ratchet") ‖ uint64_be(epoch) ‖ uint64_be(g + 1) ) )`

Before sealing or opening the record with sequence `seq`, an implementation MUST ratchet forward until `g = floor(seq / R)`. It MUST zero `TK_g` and that generation's record keys as soon as `TK_{g+1}` exists. Ratcheting is one-way; an implementation MUST NOT keep earlier generations. The generation is not on the wire: both sides derive it from the authenticated sequence number. CS-4 ordering (exact next sequence, no gaps) keeps the two sides in lockstep.

Record keys for generation `g` follow CS-11 Section 6.1 with `TK = TK_g` and the CS-12 labels:

`PRK_rec = HMAC-SHA-512(key = TH, data = TK_g)`; `AEAD_KEY = first32(HMAC-SHA-512(PRK_rec, "AQS-CS-12 record key AES-256-GCM-SIV" ‖ uint64_be(epoch) ‖ 0x01))`; `COMMIT_KEY = first32(HMAC-SHA-512(PRK_rec, "AQS-CS-12 envelope commitment HMAC-SHA-512" ‖ uint64_be(epoch) ‖ 0x01))`.

An implementation SHOULD derive `AEAD_KEY` and `COMMIT_KEY` once per generation and keep them only while that generation is current. The reference implementation does this, and it produces exactly the same bytes as per-record derivation.

Frame, header, AAD layering, commitment tag, and size limits are those of CS-11 Section 6, with the profile byte `0x0C` and the `AQS-CS-12` prefixes. Sequence numbers MUST NOT wrap.

### 5.1 Usage-bound rationale

AES-256-GCM-SIV with a uniformly random 96-bit nonce repeats a nonce among `q` records under one key with probability at most about `q² / 2^97`. In GCM-SIV a repeat reveals only whether the two plaintexts were equal (RFC 8452). With `q ≤ 2^16` per key, that bound is about `2^-65` per generation. Each key also protects at most `2^16 × 16 MiB = 2^40` bytes. Both figures are far inside the usage guidance cited by RFC 8452 Section 9. This is a conservative engineering bound, not a proof of a concrete multi-user advantage for the AQS composition.

## 6. Failure behavior

Failure behavior is the same as CS-11 Section 5.1, plus:

- a mismatch between the client private key and the bound SPKI aborts before any signature is produced;
- a freshness failure at commit aborts without consuming the challenge;
- a record presented at the wrong generation fails authentication, because the sequence number is in the AAD and the key differs.

## 7. Test vectors

The file [vectors/aqs-cs12-v1.0.json](vectors/aqs-cs12-v1.0.json) was generated by [tools/aqs_cs11_reference.py](../tools/aqs_cs11_reference.py) `--cs12`. That is a standard-library Python implementation written from this specification and RFC 8452; it uses no AQS code and no platform AEAD. It contains:

- the context, the transcript (over synthetic SPKI and ciphertext inputs), the four handshake keys, and both confirmations;
- `TK_1` for client-to-server;
- complete frames at `seq = 65535` (generation 0) and `seq = 65536` (generation 1).

The validation group "AQS-CS-12 implementation matches independent reference vectors across a ratchet boundary" checks every value. A real receiving `AqsCs12Session` opens both frames in order and must ratchet live between them, and a frame relabeled into the wrong generation must fail closed.

## 8. Known limits and next gates

- **KEM foundation diversity is not achieved.** P-256 is quantum-vulnerable, so the only post-quantum KEM foundation is module lattices. CIRG encourages hybrids across different mathematical foundations. The candidates are an unstructured-lattice KEM such as FrodoKEM, or code-based HQC once its NIST standard is final. Neither has a provider in the .NET 10 runtime used here, and AQS will not ship an unvalidated in-house KEM.
- **Signature foundation diversity is designed but not shipped.** SLH-DSA (FIPS 205, hash-based) is the natural co-signature. The .NET 10 API exposes `SlhDsa`, but `SlhDsa.IsSupported` was `False` on the reference host. A future profile would require both ML-DSA-87 and SLH-DSA signatures over `TH` (AND-composition), each with its SPKI bound into `TH`.
- The ratchet protects past generations only as well as memory erasure works on the platform (managed runtime, JIT, paging).
- The ARM64 PMULL POLYVAL path has not been executed on ARM64 hardware. Linux handshakes have not been run, because they need OpenSSL 3.5 or later. The Linux run of the vector and record-layer groups passes.
- Durable distributed replay storage, identity/PKI trust, cross-platform qualification, formal proofs (combiner, handshake, ratchet, commitment, multi-user bounds), independent review, and certification all remain open. These are the same gates as CS-11.
