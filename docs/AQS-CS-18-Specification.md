# AQS-CS-18 Profile Specification

**Document ID:** AQS-SPEC-CS18-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS16-001 v1.0](AQS-CS-16-Specification.md). Its session, record, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-18 identifiers. CS-18 changes the key schedule and nothing else.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs18*` types), .NET 10, **base class library only**  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states what is **not** claimed.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-17 closed three gaps at once, and in doing so bundled a change that needs no third-party code (Gap B, the Keccak key schedule) with two that do (Gap A's X448 and Gap C's HQC-256). A deployment that cannot take a BouncyCastle dependency — because of supply-chain policy, a FIPS boundary, or a platform restriction — was therefore left on CS-16 and got none of the three.

That was a packaging mistake, not a cryptographic one. **CS-18 is CS-16 with Gap B applied and nothing else.** It is obtainable with no dependency beyond .NET 10.

| | Gap | In CS-18 |
| --- | --- | --- |
| **A** | Montgomery curve instead of P-256 | **No.** .NET exposes no X25519 or X448; all RFC 7748 curve names raise `PlatformNotSupportedException`. |
| **B** | SHA-3 / KMAC key schedule instead of SHA-2 | **Yes.** `SHA3_512` and `Kmac256` are base-class-library types and are supported on this platform. |
| **C** | A second, independent KEM | **No.** .NET ships `MLKem` only; there is no HQC, BIKE, FrodoKEM, Classic McEliece or NTRU. |

## 2. Targeted properties

In addition to CS-16's P1–P22:

- **P24 No SHA-2 in key derivation.** Every derivation step above the record AEAD MUST use KMAC256 or SHA3-512.

P23 and P25 of CS-17 are deliberately **not** claimed: CS-18 has one asymmetric foundation and a P-256 classical component.

### 2.1 What CS-18 provides over CS-16

| Property | CS-16 | CS-18 |
| --- | --- | --- |
| Transcript hash | SHA-512 | **SHA3-512** |
| Key derivation | HMAC-SHA-512 | **KMAC256** (SP 800-185) |
| Dual-PRF extract (M1) | HMAC, both orders | **KMAC, both orders**, distinct customization strings |
| Key commitment (M2), usage limits (M3) | yes | yes, unchanged |
| Third-party dependency | none | **none** |
| Asymmetric foundations | 1 (module lattices) | 1 (module lattices) |
| Classical component | P-256 | P-256 |
| Offer / response size | 1712 / 6297 bytes | **1712 / 6297 bytes, identical** |

### 2.2 What is not claimed

1. **No added security against a lattice break.** CS-18 rests on ML-KEM-1024 alone for key agreement and ML-DSA-87 alone for authentication, exactly as CS-16 does. An advance against module lattices breaks CS-18's confidentiality and authentication together. Only CS-17 addresses this, and only for confidentiality.
2. **No claim that Keccak is stronger than SHA-2.** SHA-512 and HMAC-SHA-512 are not broken and are not expected to be. The change narrows the *assumption footprint* of the key schedule and removes the SHA-2 length-extension and side-channel surface that the Ericsson submission raised. It is hygiene, not a strength increase.
3. **No interoperability with CS-16.** The profile marker, domain strings and customization strings all differ. A CS-16 offer presented to a CS-18 server is rejected, and the reverse.
4. **No Montgomery curve.** The classical component remains P-256, at roughly the 128-bit classical level against ~224 bits for X448.
5. **No formal analysis.** No proof, no certification, no third-party review.
6. **No protection of data already sent under another profile.** CS-18 changes nothing about records written by CS-11 through CS-17.
7. **The .NET post-quantum APIs are evaluation-only** (`SYSLIB5006`): `MLKem` and `MLDsa` may change or be removed. This applies to every AQS profile from CS-11 onward, not only to CS-18.

## 3. Components

| Role | Algorithm | Source |
| --- | --- | --- |
| Key encapsulation | ML-KEM-1024 | FIPS 203 |
| Classical agreement | P-256 ECDH | SP 800-56A |
| Authentication | ML-DSA-87 | FIPS 204 |
| Transcript hash | SHA3-512 | FIPS 202 |
| Extract / expand / confirm / bind | KMAC256 | SP 800-185 |
| Record AEAD | AES-256-GCM-SIV | RFC 8452 |

## 4. Wire format

Byte-for-byte identical to CS-16 except the magics and the profile marker.

```
Offer    AQH18 || 0x01 || 0x12 || uint16 len(p256Spki) || uint16 len(ek)
         || uint8 len(pskId) || uint8 chainFlag || uint64 chainIndex
         || p256Spki || ek || pskId || binder                        header 21 bytes
Response AQR18 || 0x01 || 0x12 || uint16 len(p256Spki) || uint16 len(ct)
         || p256Spki || ct || signature                              header 11 bytes
Record   AQFA || uint64 seq || uint32 len || ciphertext || tag
```

Note: byte 5 is the format version `0x01`; byte 6 is the profile marker, decimal **18** (`0x12`). A receiver MUST reject any message whose marker is not 18.

## 5. Key schedule

```
IKM  = ss_mlkem(32) || ss_p256(32) || psk(32) || chain(32)              = 128 bytes
TH   = SHA3-512("AQS-CS-18 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity
                 dual-extract KMAC v1" || len-prefixed(ctx, srvSpki, cliSpki, offer, share))

PRK  = KMAC256(key=TH,  data=IKM, 64, "AQS-CS-18 extract v1")
   XOR KMAC256(key=IKM, data=TH,  64, "AQS-CS-18 dual extract v1")      M1, both orders

k    = KMAC256(key=PRK, data=uint64(epoch), len, "AQS-CS-18 <label>")
```

Labels: `client-to-server`, `server-to-client`, `client-confirm`, `server-confirm`, `continuity` (32 bytes each); `root`, `exporter` (64 bytes each).

M1 is preserved exactly: the PRK stays secret if **either** the transcript **or** the IKM is unpredictable to the attacker. The two terms use different customization strings so the XOR cannot collapse when TH equals IKM.

## 6. Test vectors

[`vectors/aqs-cs18-v1.0.json`](vectors/aqs-cs18-v1.0.json), generated by `tools/aqs_cs11_reference.py --cs18` from an independent Python implementation that embeds its own Keccak-f[1600], cSHAKE256 and KMAC256 per FIPS 202 and SP 800-185. That implementation is checked against `hashlib.shake_256` and against SP 800-185 Sample 4 before use. Three modes are covered — bootstrap, chain, chain+PSK — plus both M1 terms separately so the XOR can be verified, a phase-1 key update, and an exporter output.

## 7. Known limits

1. **One asymmetric foundation.** The most significant limit, and the reason CS-17 exists. A deployment that can take the dependency and can tolerate a wire format that will change when HQC is standardized should weigh CS-17 instead.
2. **P-256.** Roughly 128-bit classical security in the classical half of the hybrid, and not a Montgomery curve. .NET offers no alternative.
3. **Evaluation-only platform APIs.** See 2.2 item 7.
4. **No review.** As with every AQS profile.

## 8. Conformance

An implementation conforms if it reproduces every value in the CS-18 vector file and rejects: a marker other than 18, a P-256 SPKI outside 32–512 bytes, a ciphertext of the wrong length, a chain binder that does not verify, a replayed context, and a record whose commitment tag does not match.

## 9. Relationship to the other profiles

CS-18 is a sibling of CS-17, not a successor. Neither contains the other:

| | CS-16 | CS-17 | CS-18 |
| --- | --- | --- | --- |
| Keccak schedule (Gap B) | no | yes | **yes** |
| Second KEM (Gap C) | no | **yes** | no |
| Montgomery curve (Gap A) | no | **yes** | no |
| Third-party dependency | none | BouncyCastle | **none** |
| Wire format stability | stable | will change with HQC | **stable** |

Choose by constraint, not by number. See Section 28 of the technical guide.
