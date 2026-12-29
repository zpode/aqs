# AQS-CS-13 Profile Specification

**Document ID:** AQS-SPEC-CS13-001  
**Version:** 1.0 (2026-12-24)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS12-001 v1.0](AQS-CS-12-Specification.md), which builds on [AQS-SPEC-CS11-001 v1.1](AQS-CS-11-Specification.md). Every rule there applies unless this document replaces it.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs13*` types; `AqsCs13ClientHandshake.Start`), .NET 10  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no proven key commitment, and no AI/AGI-resistance guarantee. No claim is made that CS-13 is stronger than AES-256, ChaCha20-Poly1305, ML-KEM, or any earlier AQS profile.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose and non-goals

CS-13 is a **protocol-assurance and performance revision** of CS-12. It uses no new primitive. Every operation is ML-KEM-1024, P-256 ECDH, ML-DSA-87, SHA-512, HMAC-SHA-512, HMAC-SHA-256, or AES-256-GCM-SIV, composed by standard extract/expand and ratchet patterns. It makes two changes:

1. **Post-compromise healing.** CS-12's ratchet gives forward secrecy within a session, but it is deterministic. An attacker who copies a direction's state can derive every later key. CS-13 adds an in-session ML-KEM-1024 key update that mixes a fresh post-quantum shared secret into a 64-byte root key, so a passive attacker with a stolen state loses access after the next update.
2. **Commitment-tag cost.** The 32-byte record commitment tag becomes the full output of HMAC-SHA-256 instead of truncated HMAC-SHA-512. The tag is the same length, it still covers the whole record AAD and AEAD body, and it is about twice as fast on the reference host (Section 9).

Non-goals: CS-13 does not add a second post-quantum KEM foundation or a hash-based co-signature. Both remain blocked on validated providers (Section 10). CS-13 does not negotiate with CS-12 or any other profile.

## 2. Targeted properties

P1–P5 of CS-12 apply unchanged. These additional design targets are supported by tests and independent vectors. None is proven.

| ID | Property | Mechanism |
| --- | --- | --- |
| P6 | **Post-compromise security against a passive attacker.** An attacker who learns all of a session's key state at phase *p*, and only observes traffic afterwards, cannot derive the phase *p+1* keys. | `RK_{p+1}` depends on a fresh ML-KEM-1024 shared secret. Only the client's ephemeral decapsulation key and the server's encapsulation step know that secret (Section 5). |
| P7 | **Update transcript binding.** The new root depends on the handshake transcript, the phase number, the encapsulation key, and the ciphertext. | `UT_p = SHA-512(… TH ‖ p ‖ ek ‖ ct)` is the HMAC key for `RK_p` (Section 5.2). |
| P8 | **Phase and type are authenticated.** A record cannot be moved to another key phase or record type. | The 17-byte frame header, carrying the sequence number, phase, and type, is part of the record AAD (Section 4). |
| P9 | **Forward secrecy across phases.** After the switch, the previous root, the previous phase's traffic keys, the ephemeral decapsulation key, and the update shared secret are erased. | Section 5.4. As in CS-12, this holds only if the erased memory is not recoverable. |

**Limit of P6.** Healing does not hold against an **active** attacker who holds the stolen state *during* the update. That attacker can forge records under the current keys. It can therefore replace the client's encapsulation key or the server's ciphertext with its own and run a separate update with each side. An authenticated update would need a fresh ML-DSA-87 signature over `UT_p` from each side. CS-13 does not include one, because a 4,627-byte signature on every update conflicts with its cost target. That is a candidate gate for a later profile.

## 3. Wire identifiers and handshake

| Item | CS-12 | CS-13 |
| --- | --- | --- |
| Offer | `AQH12 ‖ 0x01 ‖ 0x0C ‖ …` | `ASCII("AQH13") ‖ 0x01 ‖ 0x0D ‖ uint16_be(p256Len) ‖ uint16_be(ctLen) ‖ clientP256Spki ‖ mlKem1024Ciphertext` |
| Record profile marker (inner header byte 6) | `0x0C` | `0x0D` |
| Domain string `DOMAIN13` | `AQS-CS-12 transcript …` | `ASCII("AQS-CS-13 transcript ML-KEM-1024 P-256 ML-DSA-87 v1")` |
| Label prefix in all derivations, signature messages, record AAD prefix, and commitment domain | `AQS-CS-12` | `AQS-CS-13` |
| Frame | `AQF4 ‖ uint64_be(seq) ‖ record` | `AQF5 ‖ uint64_be(seq) ‖ uint32_be(phase) ‖ uint8(type) ‖ record` |

The transcript, handshake messages, key binding, proof of possession, and freshness-at-commit rules are those of CS-12 Sections 3–4, with `DOMAIN13` and the `AQS-CS-13` labels. `AqsSessionBootstrap.DefaultNewSessionProfile` was `"AQS-CS-13"` when this version was frozen. Since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`, and CS-13 handshakes start through `AqsCs13ClientHandshake.Start` (same arguments, wire format unchanged). CS-12 handshakes start through `AqsCs12ClientHandshake.Start`. A CS-13 server MUST reject `AQH11` and `AQH12` offers, and a CS-13 session MUST reject records with any profile marker other than `0x0D`.

**Root key.** In addition to the CS-12 outputs, both sides derive

`RK_0 = HMAC-SHA-512( key = PRK, data = ASCII("AQS-CS-13 root") ‖ uint64_be(epoch) ‖ 0x01 )`, all 64 bytes,

where `PRK` is the handshake pseudorandom key (CS-11 Section 5). Phase 0 traffic keys `TK^(0)` are the handshake `client-to-server` and `server-to-client` outputs.

## 4. Frames and record types

`frameHeader = ASCII("AQF5") ‖ uint64_be(seq) ‖ uint32_be(phase) ‖ uint8(type)` is 17 bytes. The record AAD layering is that of CS-11 Section 6, with `frameAad = frameHeader ‖ uint32_be(len(userAad)) ‖ userAad`.

| type | Name | Payload | Key ID |
| --- | --- | --- | --- |
| 0 | application | application plaintext, ≤ 16 MiB | caller-chosen; `aqs-cs13-key-update` is reserved and MUST be refused |
| 1 | key-update request | ML-KEM-1024 encapsulation key, 1,568 bytes | `aqs-cs13-key-update` |
| 2 | key-update response | ML-KEM-1024 ciphertext, 1,568 bytes | `aqs-cs13-key-update` |

Control records (types 1 and 2) carry empty user AAD. Any other type value MUST be rejected. Every record of either type uses the strict CS-4 sequence: each direction keeps one sequence counter across all phases and types. The maximum frame length is `17 + 93 + 128 + 16 MiB + 16 + 32` bytes.

## 5. Key update

### 5.1 Message flow

Only the client initiates an update, and at most one update is outstanding at a time. For update `p = current root phase + 1`:

1. **Client.** It generates an ephemeral ML-KEM-1024 key pair and sends a type-1 record with the encapsulation key `ek` under its current send keys.
2. **Server.** It opens the request, encapsulates to `ek` to get `(ct, ss)`, and sends a type-2 record with `ct` under its **current** send keys. It then derives phase-*p* keys (Section 5.2) and switches its **send** direction to phase *p* immediately. It keeps the phase-*p* receive key pending.
3. **Client.** It opens the response, decapsulates `ct` to `ss`, derives phase-*p* keys, and switches its **send** direction to phase *p* immediately. It keeps the phase-*p* receive key pending.
4. **Receive switch (both sides).** The first received frame whose header phase is `current receive phase + 1` is authenticated under the pending key. Only if it authenticates does the receive direction switch, after which the old phase's receive keys are erased. A frame with any other phase value fails.

Application records the client sends between steps 1 and 3 travel in the old phase and open normally on the server, because the server's receive direction has not switched. Records the server sends after step 2 are phase *p*. The client opens them after it has processed the response, which precedes them in order. The phase number is 32 bits, and an implementation MUST refuse to start an update past `2^32 − 1`.

### 5.2 Derivation

`UT_p = SHA-512( ASCII("AQS-CS-13 key update v1") ‖ TH ‖ uint32_be(p) ‖ L(ek) ‖ ek ‖ L(ct) ‖ ct )`

`RK_p = HMAC-SHA-512( key = UT_p, data = RK_{p−1} ‖ ss )`

`TK_d^(p) = first32( HMAC-SHA-512( key = RK_p, data = ASCII("AQS-CS-13 " ‖ d ‖ " phase") ‖ uint64_be(epoch) ‖ uint32_be(p) ‖ 0x01 ) )`, for `d ∈ {client-to-server, server-to-client}`.

`RK_p` is a dual-PRF combination in the same style as the handshake combiner. If `ss` is unknown to the attacker and ML-KEM-1024 is IND-CCA secure, the output is pseudorandom even when `RK_{p−1}` is known. If `RK_{p−1}` is secret, the output is pseudorandom even when the KEM is broken. Neither statement is proven for this composition (Section 10).

### 5.3 Ratchet within a phase

The CS-12 ratchet runs inside each phase, counted from the phase's first record. If `s_p` is the sequence number of the first record sent in phase *p* in that direction, then `g = floor((seq − s_p) / 2^16)` and

`TK_{g+1} = first32( HMAC-SHA-512( key = TK_g, data = ASCII("AQS-CS-13 traffic ratchet") ‖ uint64_be(epoch) ‖ uint32_be(p) ‖ uint64_be(g + 1) ) )`.

Record keys for each generation follow CS-12 Section 5, with the `AQS-CS-13` labels and the commitment label `"AQS-CS-13 envelope commitment HMAC-SHA-256"`.

### 5.4 Erasure and failure

- After an update, an implementation MUST zero `RK_{p−1}`, the ephemeral decapsulation key and its exported encapsulation key, `ss`, the old send traffic key and its record keys, and, at the receive switch, the old receive keys.
- An update record that fails authentication is rejected without consuming the sequence number or changing any state.
- An update record that authenticates but cannot be processed (wrong payload length, malformed key or ciphertext, unexpected direction, out-of-order update) **closes the session** and erases all key state, because its sequence number has been consumed.
- A server MUST NOT initiate an update. A client MUST NOT start an update while one is outstanding.

## 6. Commitment tag

`COMMIT = HMAC-SHA-256( COMMIT_KEY, ASCII("AQS-CS-13 envelope commitment v1") ‖ nonce ‖ uint64_be(len(recordAad)) ‖ recordAad ‖ uint64_be(len(body)) ‖ body )`, all 32 bytes.

The tag covers the full AEAD body, not only the GCM-SIV tag. A commitment over the tag alone would be unsound here: POLYVAL is linear, so a party that holds both keys can find two different messages with the same GCM-SIV tag cheaply. Truncated HMAC-SHA-512/256 (CS-11/CS-12) and full HMAC-SHA-256 (CS-13) both give a 256-bit tag with a generic collision cost of about 2^128. Neither profile has a proof of key commitment for the composition.

## 7. API (reference implementation)

- `AqsCs13Session.Encrypt/Seal(keyId, plaintext, aad)` sends an application record.
- `CreateKeyUpdateRequest()` is client only and returns the request frame.
- `Open(keyId, frame, aad)` opens any record type and returns `AqsCs13Inbound { Kind, Plaintext, Reply }`. When a server opens a request, `Reply` is the response frame, and the caller MUST send it next.
- `Decrypt` and `TryOpen` accept application records only. For a control record, `Decrypt` throws `InvalidOperationException` and `TryOpen` returns `false`; neither consumes the record, which can then be passed to `Open`.
- `KeyUpdatePending` reports whether an update is outstanding.

## 8. Test vectors

[vectors/aqs-cs13-v1.0.json](vectors/aqs-cs13-v1.0.json) was generated by [tools/aqs_cs11_reference.py](../tools/aqs_cs11_reference.py) `--cs13`. That reference is a standard-library Python implementation written from this specification and RFC 8452; it uses no AQS code and no platform AEAD. The file contains:

- context, transcript, handshake keys, `RK_0`, and both confirmations;
- a phase-0 generation-1 ratchet key;
- for update 1 over fixed synthetic `ek`, `ct`, and `ss`: `UT_1`, `RK_1`, and both phase-1 traffic keys;
- complete frames: phase 0 at `seq 0`, and phase 1 at `seq 5` with phase start 5.

The validation group "AQS-CS-13 implementation matches independent reference vectors across a key update" checks every value. A real receiving session opens both frames, applying update 1 before the phase-1 frame. The phase-1 frame MUST fail without the update, after its phase field is relabeled to 0, and under a different update secret.

The group "AQS-CS-13 handshake and ML-KEM-1024 healing key updates" runs a real handshake, then three updates in both directions. It covers in-flight old-phase records, Decrypt refusing control records, server-initiated and double updates, a replayed phase-0 record, rejection of CS-12 offers and records, the reserved key ID, and session closure after a malformed authenticated update.

## 9. Measured cost (reference host, Windows x64, PCLMULQDQ, `DOTNET_TieredCompilation=0`)

Two runs of alternating 21 × 200 record round trips:

| Payload | CS-12 median (ms) | CS-13 median (ms) | Change |
| --- | --- | --- | --- |
| 128 B | 0.0132–0.0140 | 0.0103–0.0109 | about 22% faster |
| 4 KiB | 0.0333–0.0340 | 0.0224–0.0245 | about 28–33% faster |
| 64 KiB | 0.3404–0.3615 | 0.1971–0.2007 | about 42–45% faster |

The gain comes from HMAC-SHA-256 (about 22 µs vs 125 µs per 64 KiB on this host) and is specific to hosts with SHA extensions. One complete key update costs a median of about 0.20 ms and 3,490 bytes on the wire: request, response, and the first record each way. The CS-12 figures in this table already include the vectorized CTR XOR that both profiles now share; [AQS-Benchmark-Results.md](AQS-Benchmark-Results.md) has the earlier baseline.

## 10. Known limits and next gates

- **The active-attacker limit of P6** (Section 2). Updates are authenticated only by the current traffic keys.
- **KEM and signature foundation diversity are still not achieved.** This is unchanged from CS-12 Section 8. SLH-DSA is unavailable (`SlhDsa.IsSupported = False`), and there is no validated FrodoKEM, HQC, or Classic McEliece provider.
- Only the client initiates updates. A server that wants healing must ask through the application.
- Erasure depends on the managed runtime. CS-13 does not lock or pin key memory.
- The ARM64 PMULL path has not been executed. Linux handshakes need OpenSSL 3.5 or later. The Linux run covers the vector and record-layer groups.
- No formal proof covers the update combiner, the phase switch, the commitment, or multi-user bounds. Independent review and certification are also outstanding, so the AAMS gates for level 6 and above are unchanged.
