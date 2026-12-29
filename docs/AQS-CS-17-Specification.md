# AQS-CS-17 Profile Specification

**Document ID:** AQS-SPEC-CS17-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. **CS-17 additionally depends on a non-FIPS-validated third-party library and on HQC, which is not yet a published NIST standard; see Section 7.** Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS16-001 v1.0](AQS-CS-16-Specification.md). Its session, record, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-17 identifiers. CS-17 changes the key-agreement components and the key schedule.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs17*` types; `AqsSessionBootstrap.StartClient`), .NET 10 with BouncyCastle.Cryptography 2.7.0  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states what is **not** claimed.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-17 closes the three gaps that Section 26 of the technical guide found when AQS-CS-16 was assessed against the Ericsson submission to the NIST Workshop on Guidance for KEMs.

| | Gap | Mechanism |
| --- | --- | --- |
| **A** | ML-KEM was hybridized with P-256, where the paper argues Montgomery curves "should be the sole choice" | X448 ephemeral agreement (RFC 7748) replaces P-256 |
| **B** | The key schedule was HMAC-SHA-512 and SHA-512, where the paper wants SHA-3/KMAC and notes SHA-2 side channels | KMAC256 and SHA3-512 throughout the handshake and the record key derivation |
| **C** | ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so one advance breaks key agreement and authentication together | HQC-256 added as a second, independent KEM in the combiner |

**Gap C is the one that changes the security argument.** A and B are alignment and assumption-footprint work. See Section 2.2.

## 2. Targeted properties

In addition to CS-16's P1–P22:

- **P23 Assumption diversity in key agreement.** Session keys MUST remain secret unless an attacker breaks **both** Module-LWE (ML-KEM-1024) **and** the decoding of random quasi-cyclic codes (HQC-256), **and** X448.
- **P24 No SHA-2 in key derivation.** Every derivation step above the record AEAD MUST use KMAC256 or SHA3-512.
- **P25 Montgomery-curve hybridization.** The classical component MUST be X448 as specified in RFC 7748, with all-zero agreements rejected.

### 2.1 What CS-17 provides over CS-16

| Property | CS-16 | CS-17 |
| --- | --- | --- |
| Asymmetric foundations | 1 (module lattices) | **2** (module lattices + quasi-cyclic code decoding) |
| Correlated failure of agreement and authentication | yes | **no, for agreement** |
| Classical component | P-256 (~128-bit) | X448 (~224-bit) |
| Key derivation | HMAC-SHA-512 | KMAC256 |
| Transcript hash | SHA-512 | SHA3-512 |
| Distinct primitive families in the trust base | Keccak **and** SHA-2 | Keccak only (above the AEAD) |
| External dependency | **none** | **BouncyCastle** |

### 2.2 What is **not** claimed

1. **Gaps A and B do not make AQS stronger.** The combiner concatenates, so P-256 never weakened CS-16; X448 raises the *classical fallback* from roughly 128-bit to roughly 224-bit, a margin that matters only if lattices fall to an attacker who has between 2^128 and 2^224 of work. KMAC256 is not cryptanalytically stronger than HMAC-SHA-512. Gap B's real benefit is a **smaller assumption footprint** — Keccak is already a hard dependency through FIPS 203 and FIPS 204, so SHA-2 was an *extra* primitive family — and SHA-3's indifferentiability from a random oracle, which Merkle–Damgård SHA-2 lacks and which matters for future analysis.
2. **Gap C is a real security improvement, and it is the only one.** It removes a correlated failure, not a known break; nothing published breaks ML-KEM today.
3. **ML-DSA-87 authentication is still lattice-only.** CS-17 diversifies *key agreement*. An attacker who broke Module-LWE could still forge the server signature, and would then be stopped only by the continuity chain or a PSK, exactly as in CS-16. SLH-DSA remains unavailable (`SlhDsa.IsSupported` = False). **Authentication diversity is the next gap, and it is open.**
4. **No new primitive mathematics.** CS-17 composes ML-KEM-1024, HQC-256, X448, KMAC256, SHA3-512 and AES-256-GCM-SIV, all taken from published standards and existing implementations.
5. **No AGI or superintelligence resistance**, and **no strength advantage over AES-256 or ChaCha20-Poly1305**: the record AEAD is still AES-256-GCM-SIV.
6. **M1's dual-PRF combiner argument remains heuristic**, now over KMAC rather than HMAC.
7. **CS-17 lowers implementation assurance relative to CS-16.** See Section 7.

## 3. Wire format

`AQH17`/`AQR17` messages with suite byte `0x11`, profile marker 17, `AQF9` frames, control key ID `aqs-cs17-key-update`, chain state magic `AQSCHN17`. The record envelope, frame header and session rules are CS-16's.

```
offer = "AQH17" || 0x01 || 0x11 || uint16 len(x448) || uint16 len(ek) || uint16 len(hqcPk)
        || uint8 len(pskId) || uint8 chainFlag || uint64 chainIndex
        || x448 || ek || hqcPk || pskId || binder                      // binder present iff chainFlag = 1
share = "AQR17" || 0x01 || 0x11 || uint16 len(x448) || uint16 len(kemCt) || uint16 len(hqcCt)
        || x448 || kemCt || hqcCt
response = share || ML-DSA-87 signature
```

Field sizes MUST be exactly: x448 56, ek 1568, hqcPk 7237, kemCt 1568, hqcCt 14421, signature 4627. A receiver MUST reject any other length.

```
TH = SHA3-512("AQS-CS-17 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 PSK continuity dual-extract KMAC v1"
              || L(ctx) ctx || L(serverMldsaSpki) serverMldsaSpki || L(clientMldsaSpki) clientMldsaSpki
              || L(offer) offer || L(share) share)
```

## 4. Key agreement and the combiner

The client generates three ephemeral key pairs per handshake — ML-KEM-1024, HQC-256 and X448 — and MUST use each in exactly one handshake, per SP 800-56A. The server generates an ephemeral X448 key pair and encapsulates against both of the client's KEM public keys.

```
IKM = ss_mlkem (32) || ss_hqc (32) || ss_x448 (56) || psk (32) || chain (32)      // 184 bytes
```

`psk` is `0^32` when no PSK is configured and `chain` is `0^32` before first contact; both modes, the PSK identity and the chain index are bound in TH.

An implementation MUST reject an all-zero X448 agreement, which signals a low-order peer key (RFC 7748 §6.2).

**HQC-256 is mandatory in CS-17.** There is no mode that omits it; a deployment that does not want it uses CS-16. This keeps the profile meaning one thing — a two-foundation hybrid — and keeps the vector set to three combiner modes.

## 5. Key schedule (Gap B)

```
PRK_salt   = KMAC256(key = TH,  msg = IKM, 64, "AQS-CS-17 extract v1")
PRK_secret = KMAC256(key = IKM, msg = TH,  64, "AQS-CS-17 dual extract v1")
PRK        = PRK_salt XOR PRK_secret                                             // M1, carried over from CS-16
```

KMAC's customization string supplies the domain separation that CS-16 encoded by prepending a label to the message, so the two terms are separated by construction. Expansion:

```
Expand(label, len) = KMAC256(PRK, uint64 epoch, len, "AQS-CS-17 " || label)
```

for `client-to-server`, `server-to-client`, `client-confirm`, `server-confirm`, `continuity` (32 bytes each), `root` and `exporter` (64). KMAC emits the requested length directly, so unlike HKDF-Expand there is no counter byte and no truncation of a longer block.

```
confirmation = KMAC256(confirmKey, TH, 32, "AQS-CS-17 <role> key confirmation v1")
chain binder = KMAC256(chain, chainId || uint64 index || L(ek) ek || L(x448) x448 || L(hqcPk) hqcPk
                              || uint8 pskMode || L(pskId) pskId, 32, "AQS-CS-17 chain binder v1")
ratchet      = KMAC256(TK_g, uint64 epoch || uint32 phase || uint64 g+1, 32, "AQS-CS-17 traffic ratchet v1")
exporter     = KMAC256(exporterSecret, 0x00 || uint32 L(context) || context, length,
                       "AQS-CS-17 exporter " || label)
UT_p         = SHA3-512("AQS-CS-17 key update v1" || TH || uint32 p || L(ek) ek || L(ct) ct)
RK_p         = KMAC256(UT_p, RK_{p-1} || ss, 64, "AQS-CS-17 key update v1")
TK_d^(p)     = KMAC256(RK_p, uint64 epoch || uint32 p, 32, "AQS-CS-17 <d> phase")
```

The chain binder now covers **all three** ephemeral public values, so none can be swapped in a chain-bearing offer.

**Record layer.** Record keys and the commitment tag also move to KMAC256:

```
PRK_record    = KMAC256(TH, trafficKey, 64, "AQS-CS-17 record extract v1")
aeadKey       = KMAC256(PRK_record, uint64 epoch, 32, "AQS-CS-17 record key AES-256-GCM-SIV")
commitKey     = KMAC256(PRK_record, uint64 epoch, 32, "AQS-CS-17 envelope commitment KMAC256")
commitmentTag = KMAC256(commitKey, nonce || uint64 L(aad) aad || uint64 L(body) body, 32,
                        "AQS-CS-17 envelope commitment v1")
```

The record **wire format is unchanged** — same nonce, same body, same 32-byte tag in the same position — and the tag is still verified in constant time before any AEAD decryption. The AEAD itself remains AES-256-GCM-SIV, so SHA-2 is gone from the profile but AES is not.

## 6. Sizes and measured cost

| Measure | CS-16 | CS-17 |
| --- | ---: | ---: |
| Offer | 1,712 B | **8,916 B** |
| Server response | 6,297 B | **20,685 B** |
| Handshake median, n = 40 | 7.407 ms | **4.301 ms** |
| Handshake minimum | 5.776 ms | 3.248 ms |

CS-17 is about **5.2× larger on the wire** and, on the reference host, about 3 ms **faster**. The speed result is a platform artifact and MUST NOT be read as CS-17 being cheaper in general: .NET's P-256 on Windows CNG costs about 5.24 ms for the four operations a handshake needs (1.118 ms key generation, 1.500 ms import-and-agree, twice each), while BouncyCastle's managed X448 costs about 0.89 ms for the same four, and HQC-256 adds only about 1.29 ms (0.212 key generation, 0.430 encapsulation, 0.645 decapsulation). Predicted net −3.055 ms against a measured −3.106 ms. On a platform with fast P-256 the saving would shrink or reverse, and this was not measured on Linux because the WSL2 host has OpenSSL 3.0.13 and no ML-KEM provider.

The size growth is the honest price of a second KEM and is dominated by HQC-256's 7,237-byte public key and 14,421-byte ciphertext. CS-17 is unsuitable for constrained networks, as item 7 of the assessment already said of ML-KEM.

## 7. Known limits and next gates

1. **CS-17 trades implementation assurance for assumption diversity.** `BouncyCastle.Cryptography` is **not** a FIPS-validated build; the separate BouncyCastle FIPS distribution is. The dependency adds supply-chain surface that CS-11 through CS-16 do not have. All BouncyCastle use is confined to `AqsCs17Providers.cs` so the cost is visible and removable in one file. **CS-16 remains supported and remains BCL-only** for deployments that judge this the wrong trade.
2. **HQC is not a published NIST standard.** NIST selected it in March 2025; this is the round-4 parameter set. These bytes will very likely **not** match the eventual standard, so CS-17 must be expected to need a breaking revision. Treat it as research, not as a migration target.
3. **Authentication is still lattice-only** (Section 2.2 item 3). This is now the largest open gap, having replaced the key-agreement monoculture.
4. **X448 is verified against RFC 7748 §6.1 and §6.2 known-answer tests** through BouncyCastle, which is also what the implementation uses — so that check confirms the library against the RFC, not an independent reimplementation.
5. **M1 remains unproven**, M2 is not a standard, M3's defaults are judgment, and every CS-15 and CS-16 gate stays open: no independent proof or review, trust on first use at first contact, durable chain state, no durable distributed replay store, no certificate or trust lifecycle, and no FIPS/CNSA/PCI validation.

The component assurance score remains **AAMS 5/10**. Gap C removes a correlated failure, which is worth having, but level 6 needs an independent game-based analysis with concrete bounds that repository work cannot supply — and item 1 above cuts the other way.

## 8. Test vectors

[`docs/vectors/aqs-cs17-v1.0.json`](vectors/aqs-cs17-v1.0.json), produced by [`tools/aqs_cs11_reference.py`](../tools/aqs_cs11_reference.py) (`--cs17`) and checked byte for byte by `AqsCs17Checks`. The reference implements **Keccak-f[1600], cSHAKE256 and KMAC256 from FIPS 202 and SP 800-185 directly**, because Python's `hashlib` offers `shake_256` but not cSHAKE, and KMAC cannot be built on `shake_256` (cSHAKE uses domain suffix `0x04` where SHAKE uses `0x1F`). That implementation is verified against `hashlib.shake_256`, against .NET's `Kmac256`, and against SP 800-185 Sample 4, so the vectors are a genuine cross-implementation check rather than a tautology.

`ss_hqc` and `ss_x448` are fixed synthetic inputs exactly as `ss_kem` always was: the vectors pin the transcript and the key schedule, not the KEMs. Both dual-extract terms are published separately alongside the XOR. The CS-11 through CS-16 vector files are unchanged by this profile.

## 9. Validation evidence

39 groups pass on Windows x64 (.NET 10). On Linux (WSL2 Ubuntu 24.04, OpenSSL 3.0.13) 28 pass and 12 skip, the skips being the ML-KEM/ML-DSA handshake groups that need OpenSSL 3.5 or later. The four provider-independent CS-17 groups — reference vectors, the KMAC/SHA-3 schedule, X448 and HQC-256 — pass on both platforms, so the new dependency is confirmed cross-platform.
