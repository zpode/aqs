# AQS-CS-14 Profile Specification

**Document ID:** AQS-SPEC-CS14-001  
**Version:** 1.0 (2026-12-24)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS13-001 v1.0](AQS-CS-13-Specification.md). Its session, record, key-update, ratchet, and commitment rules apply with CS-14 identifiers. The CS-14 handshake replaces the CS-11 to CS-13 handshake.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs14*` types), .NET 10. `AqsSessionBootstrap.DefaultNewSessionProfile` was `"AQS-CS-14"` when this version was frozen. Since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`, and CS-14 handshakes start through `AqsCs14ClientHandshake.Start` (same arguments, wire format unchanged).  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.1 states exactly what is and is not claimed relative to ML-KEM-1024.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-14 answers one question: *if an application only needs key agreement, is AQS at least as good as using ML-KEM-1024 directly?* For CS-11 to CS-13 the answer was **no**, for two reasons:

1. **No handshake forward secrecy.** The client encapsulated to the server's *long-term* ML-KEM-1024 key and ran ECDH against its *long-term* P-256 key. Anyone who recorded a handshake and later stole those two server keys could recompute the session keys. ML-KEM used the standard ephemeral way, as in TLS 1.3 hybrid key exchange, does not have this weakness.
2. **Non-standard combiner framing.** The combiner put a domain string and length fields inside the key input. The result was HKDF-shaped, but not the plain concatenation that SP 800-56C Rev. 2 and SP 800-227 describe for hybrid shared secrets.

CS-14 fixes both, adds an optional pre-shared key as a non-lattice, quantum-safe second input, and exposes a key exporter. It introduces no new primitive.

## 2. Targeted properties

The properties of CS-12 (P1–P5) and CS-13 (P6–P9) apply. These additional design targets are supported by tests and independent vectors. None is proven.

| ID | Property | Mechanism |
| --- | --- | --- |
| P10 | **Handshake forward secrecy.** Theft of any long-term key after a session ends does not reveal that session's keys. | Ephemeral ML-KEM-1024 and ephemeral-ephemeral P-256 ECDH. Long-term keys are ML-DSA-87 signing keys only, which authenticate and never derive keys. Ephemeral private keys are erased as soon as the shared secrets exist. |
| P11 | **Standard combiner.** The key-agreement output is a published, standard construction of the shared secrets. | `PRK = HKDF-SHA-512-Extract(salt = TH, IKM = ss_kem ‖ ss_ecdh ‖ psk)`; all keys are `HKDF-SHA-512-Expand(PRK, label ‖ epoch, L)` (Section 4). |
| P12 | **Optional quantum-safe second input.** With a PSK, the keys stay secret unless the attacker both breaks ML-KEM-1024 and obtains the PSK. | 256-bit external PSK in the IKM. Its identity, and whether one is used, are bound in `TH`. |
| P13 | **Key export.** Applications that need only key agreement get independent keys with label and context separation. | `ExportKeyingMaterial(label, context, length)` (Section 6). |

### 2.1 Relation to ML-KEM-1024 alone

| Attacker | ML-KEM-1024 used ephemerally on its own | CS-14 without PSK | CS-14 with PSK |
| --- | --- | --- | --- |
| Quantum, ML-KEM-1024 holds | secure | secure: **parity** | secure |
| Classical, ML-KEM-1024 broken (cryptanalysis or a bug) | broken | secure while P-256 holds | secure while P-256 holds or the PSK stays secret |
| Quantum, ML-KEM-1024 broken | broken | broken | secure while the PSK stays secret: **stronger** |
| Later theft of long-term keys | n/a, no long-term key | secure (P10) | secure, unless the PSK and ML-KEM-1024 are both compromised |

These rows rest on the standard argument for concatenation combiners. If HKDF-SHA-512 behaves as a random oracle, or HMAC as a dual PRF, the output is pseudorandom as long as *any one* IKM component is unknown to the attacker. That argument is published for such combiners (Giacon–Heuer–Poettering 2018; Bindel et al. 2019; the X-Wing analysis) and is reflected in SP 800-227. Hashing `ek` and `ct` into `TH` adds the "robust combiner" binding that does not rely on properties specific to ML-KEM. **It is not a proof of this composition.** The independent review that would settle it is still open, so CS-14 cannot claim ML-KEM-1024's *track record*, only construction-level parity.

## 3. Handshake

### 3.1 Messages

| # | Direction | Content |
| --- | --- | --- |
| 1 | S → C | Canonical CS-7 context: identities, epoch, issue/expiry, 32-byte challenge. The server records it in the replay store. |
| 2 | C → S | **Offer:** `ASCII("AQH14") ‖ 0x01 ‖ 0x0E ‖ uint16_be(len(p256)) ‖ uint16_be(len(ek)) ‖ uint8(len(pskId)) ‖ p256 ‖ ek ‖ pskId`. `p256` is the client's ephemeral P-256 SPKI (32–512 bytes), `ek` is the client's ephemeral ML-KEM-1024 encapsulation key (exactly 1,568 bytes), and `pskId` is 0–255 bytes, where 0 means no PSK. |
| 3 | S → C | **Response:** `share ‖ σ_S`. `share = ASCII("AQR14") ‖ 0x01 ‖ 0x0E ‖ uint16_be(len(p256)) ‖ uint16_be(len(ct)) ‖ p256 ‖ ct`, where `p256` is the server's ephemeral P-256 SPKI and `ct` is the ML-KEM-1024 ciphertext for `ek` (exactly 1,568 bytes). `σ_S` is the 4,627-byte ML-DSA-87 signature on `"AQS-CS-14 server authentication ML-DSA-87 v1" ‖ TH`. |
| 4 | C → S | **Proof:** the context bytes, `σ_C` (the ML-DSA-87 signature on `"AQS-CS-14 client authentication ML-DSA-87 v1" ‖ TH`), and the client confirmation. |
| 5 | S → C | Server confirmation. |

Confirmations are `first32(HMAC-SHA-512(confirmKey, signatureMessage(role, TH)))`, as in CS-11.

### 3.2 Transcript

`TH = SHA-512( ASCII("AQS-CS-14 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK v1") ‖ L(context) ‖ context ‖ L(serverMldsa87Spki) ‖ serverMldsa87Spki ‖ L(clientMldsa87Spki) ‖ clientMldsa87Spki ‖ L(offer) ‖ offer ‖ L(share) ‖ share )`, where `L(x) = uint32_be(len(x))`.

`TH` covers both identities, both ephemeral public keys, the ciphertext, and the PSK identity. Both signatures and every derived key therefore depend on all of them.

### 3.3 Processing rules

- **Client, Start.** Generate fresh ML-KEM-1024 and P-256 key pairs and build the offer.
- **Server, Respond.** Check that the context is acceptable now, and parse the offer. The PSK mode MUST match exactly: the offer names a PSK identity if and only if the server supplies a PSK, and the identities are compared in constant time. Then encapsulate to `ek`, run ECDH with a fresh P-256 key, build `share` and `TH`, sign, and derive keys. The server's ephemeral private P-256 key is discarded at this point.
- **Client, Verify.** Check, in constant time, that the client signing key matches the bound SPKI. Then parse the response, verify `σ_S` over `TH` **before** decapsulating, decapsulate, run ECDH, and derive keys. Then erase the ephemeral ML-KEM and P-256 private keys and the PSK copy, and sign.
- **Server, Accept.** Compare the proof's context with the issued one, verify `σ_C`, and verify the client confirmation. Then recheck freshness and atomically `TryConsume` the challenge. Any failure before consumption leaves the challenge unconsumed. Success spends the server handshake object.
- A CS-14 server MUST reject `AQH11`–`AQH13` offers, and CS-11 to CS-13 servers reject `AQH14`.

## 4. Key schedule (HKDF-SHA-512)

```
IKM  = ss_kem (32) ‖ ss_ecdh (32) ‖ psk (32, or 32 zero bytes without a PSK)
PRK  = HKDF-Extract(salt = TH, IKM) = HMAC-SHA-512(TH, IKM)
K(label, L) = HKDF-Expand(PRK, ASCII("AQS-CS-14 " ‖ label) ‖ uint64_be(epoch), L)

client-to-server, server-to-client, client-confirm, server-confirm : L = 32
root (RK_0), exporter                                              : L = 64
```

The ML-KEM secret comes first, followed by the classical secret and then the PSK, which matches the SP 800-56C Rev. 2 hybrid form `Z' = Z ‖ T`. All three components have a fixed length, so the concatenation is unambiguous. When no PSK is used, the zero block contributes nothing secret. The PSK mode is still separated, because the PSK identity, or its absence, is in `TH`. The outputs were checked byte for byte against .NET's `HKDF` class.

Record keys, the per-phase ratchet, healing key updates (`UT_p`, `RK_p`, phase keys), record types, and the HMAC-SHA-256 commitment follow CS-13 Sections 4–6, with these changes:

- the `AQS-CS-14` label prefix;
- profile marker `0x0E`;
- frame magic `AQF6`;
- reserved control key ID `aqs-cs14-key-update`.

## 5. PSK requirements

- **Form.** A PSK MUST be 32 bytes from a cryptographic RNG, or from a KDF over such a value. It MUST NOT be a password: a low-entropy PSK adds no protection in the "ML-KEM broken" rows of Section 2.1.
- **Identity.** The identity is sent in clear and is visible to observers. Use an opaque identifier if linkability matters.
- **Static secret.** A PSK is static and adds no forward secrecy of its own. Forward secrecy comes from the ephemeral ML-KEM and ECDH (P10). Rotate PSKs on a schedule, and erase them when retired.
- **Scope.** Each PSK SHOULD be specific to one client–server pair.

## 6. Exporter

`ExportKeyingMaterial(label, context, length) = HKDF-Expand(exporter, ASCII("AQS-CS-14 exporter " ‖ label) ‖ 0x00 ‖ uint32_be(len(context)) ‖ context, length)`.

- `label` is 1–64 printable ASCII characters with no space.
- `context` is at most 65,535 bytes.
- `length` is 16–1,024 bytes.

The exporter secret comes from the handshake and is not changed by key updates. Applications that need post-update keys should derive them from records exchanged after the update, or run a new handshake. Exported keys are the application's responsibility to store, use, and erase.

## 7. Measured cost (reference host, Windows x64, `DOTNET_TieredCompilation=0`, n = 40, two runs)

| | CS-13 | CS-14 | CS-14 + PSK |
| --- | --- | --- | --- |
| Full handshake median (ms) | 5.59–5.61 | 5.66–5.77 | 5.69–5.74 |
| Offer (bytes) | 1,670 | 1,676 + len(pskId) | |
| Server response (bytes) | 4,627 | 6,297 | |

Forward secrecy costs about 1–3% in handshake time and 1,670 extra bytes in the server response: the ciphertext plus the server's ephemeral P-256 key. The server no longer stores or rotates long-term KEM or ECDH keys. Record and key-update cost are unchanged from CS-13.

## 8. Test vectors

[vectors/aqs-cs14-v1.0.json](vectors/aqs-cs14-v1.0.json) was generated by [tools/aqs_cs11_reference.py](../tools/aqs_cs11_reference.py) `--cs14`. The generator is a standard-library implementation written from this specification, RFC 5869, and RFC 8452. For both PSK and no-PSK modes, the file contains the transcript, all handshake keys, `RK_0`, the exporter secret, both confirmations, and a 32-byte exported key. It also contains a PSK-mode phase-0 frame, and the phase-1 root and key after a key update.

Validation groups:

- "AQS-CS-14 implementation matches independent reference vectors" checks every value and opens the frame in a real session.
- "AQS-CS-14 ephemeral ML-KEM-1024 handshake" covers:
  - handshakes with and without a PSK, records in both directions, the exporter (agreement, label separation, context separation), and a key update;
  - a wrong PSK key, rejected at key confirmation without consuming the challenge;
  - mismatched PSK identities and mismatched PSK modes, both rejected;
  - a tampered server share and a tampered offer, both rejected;
  - fresh server randomness on every response;
  - reuse of a spent handshake object and of a consumed challenge, both rejected;
  - rejection of CS-13 offers and records, in both directions.

## 9. Known limits and next gates

- **Construction parity, not track-record parity.** No independent proof or review of this composition exists yet (Section 2.1).
- **Without a PSK, the post-quantum foundation is still module lattices only.** SLH-DSA, HQC, and FrodoKEM remain blocked on validated providers.
- **The PSK identity is visible on the wire.** There is no identity protection.
- **Key updates authenticate only with the current keys.** CS-13's active-attacker limit still applies.
- The ARM64 PMULL path and Linux handshakes (OpenSSL 3.5 or later) are still unrun. Durable replay, PKI, formal proofs, independent review, and certification remain open.
