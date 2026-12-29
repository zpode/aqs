# AQS-CS-21 Profile Specification

**Document ID:** AQS-SPEC-CS21-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Opt-in only; **not** the default (`AqsSessionBootstrap.DefaultNewSessionProfile` stays `"AQS-CS-17"`). Not production-ready.  
**Base:** [AQS-SPEC-CS17-001 v1.0](AQS-CS-17-Specification.md). Its key establishment, session, record, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-21 identifiers. CS-21 changes authentication.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs21*` types), .NET 10 with BouncyCastle.Cryptography 2.7.0 for X448 and HQC-256; composite ML-DSA via `CompositeMLDsa`; SLH-DSA via `System.Security.Cryptography.SlhDsa`. Profile `AQS-CS-21`, marker 21 (0x15).  
**Security claims:** none beyond the properties in this document. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 6 states what is **not** claimed.

CS-21 is CS-17's key establishment with **three** authentication schemes bound to one transcript, any one of which failing is not enough for an adversary: the composite `MLDSA87-ECDSA-P384-SHA512` **and** `SLH-DSA-SHA2-256f`. It is the strongest profile in the family and the most expensive.

## 1. Components

| Role | Primitive | Standard |
| --- | --- | --- |
| KEM 1 | ML-KEM-1024 | FIPS 203 |
| KEM 2 | HQC-256 | NIST round 4 (**pre-standard**) |
| Classical agreement | X448 | RFC 7748 |
| Signature 1 | MLDSA87-ECDSA-P384-SHA512 (composite) | FIPS 204 + FIPS 186-5, `draft-ietf-lamps-pq-composite-sigs` (**draft**) |
| Signature 2 | SLH-DSA-SHA2-256f | FIPS 205 |
| Transcript hash | SHA3-512 | FIPS 202 |
| KDF / MAC | KMAC256 | SP 800-185 |
| Record AEAD | AES-256-GCM-SIV + 32-byte commitment tag | RFC 8452 |

Security category 5 throughout. ECDSA-P384 is a *classical* component: it adds a margin against a classical break of ML-DSA and contributes nothing against a quantum adversary. All three signatures are **mandatory**; none substitutes for another.

### 1.1 Why SHA2-256f rather than SHAKE-256f

FIPS 205 Table 2 gives both SLH-DSA-SHA2-256f and SLH-DSA-SHAKE-256f a 64-byte public key, a 49,856-byte signature and security category 5. They are interchangeable on size and strength, so the choice is free on both. CS-21 takes SHA2 for two reasons:

1. **Speed.** On the platform backend, signing measured 37.34 ms against 85.51 ms — 2.29× — because x86 SHA-NI accelerates SHA-256 while Keccak has no hardware acceleration. The whole CS-21 handshake comes in at 77.44 ms against CS-20's 174.22 ms, 2.25× faster *while doing strictly more work*.
2. **Primitive independence.** Keccak already sits inside ML-KEM, ML-DSA and the CS-17/21 key schedule. With SHAKE-256f, every asymmetric component and the schedule share one permutation. SHA2-256f puts the hash-based signature on an unrelated primitive, which is the point of having it.

**This gain is backend-dependent and is not a property of the profile.** On the BouncyCastle fallback adapter, SHA2-256f measured 0.95× — marginally *slower* than SHAKE-256f — because that implementation does not exploit SHA-NI. CS-21 is faster than CS-20 only where a platform SLH-DSA backend is present.

## 2. Identity encoding

A CS-21 identity is a pair, length-framed and bound whole:

```
identity = uint32 len(compositeSpki) ‖ compositeSpki ‖ uint32 len(slhDsaPublicKey) ‖ slhDsaPublicKey
         = 4 + 2710 + 4 + 64 = 2782 bytes
```

`AqsCs21Identity.Validate` rejects a bare ML-DSA-87 SPKI and rejects an SLH-DSA key of any length but 64. There is therefore **no single-signature identity to present**: a peer cannot offer lattice-only authentication to a CS-21 server. The composite SPKI is itself validated to be `MLDSA87-ECDSA-P384-SHA512`, so a bare-lattice composite variant is refused too.

Reciprocally, a CS-17 client **refuses a CS-21 identity**, because a composite SPKI does not parse as a bare ML-DSA-87 key. Both directions are asserted in the test suite.

## 3. Key schedule

Identical in structure to CS-17 and CS-20, with CS-21's domain:

```
IKM = ss_mlkem(32) ‖ ss_hqc(32) ‖ ss_x448(56) ‖ psk(32) ‖ chain(32)                       = 184 bytes
TH  = SHA3-512(DOMAIN ‖ len32‖ctx ‖ len32‖srvIdentity ‖ len32‖cliIdentity ‖ len32‖offer ‖ len32‖share)
PRK = KMAC256(TH, IKM, 64, "AQS-CS-21 extract v1") XOR KMAC256(IKM, TH, 64, "AQS-CS-21 dual extract v1")
k   = KMAC256(PRK, uint64(epoch), len, "AQS-CS-21 <label>")
```

```
DOMAIN = "AQS-CS-21 transcript ML-KEM-1024 HQC-256 X448 MLDSA87-ECDSA-P384-SHA512
          SLH-DSA-SHA2-256f PSK continuity dual-extract KMAC v1"
```

Labels: `client-to-server`, `server-to-client`, `client-confirm`, `server-confirm`, `continuity` (32 bytes); `root`, `exporter` (64 bytes). The FIPS 205 context string is `"AQS-CS-21 SLH-DSA-SHA2-256f v1"`, at most 255 bytes as FIPS 205 requires.

## 4. Wire format

| Message | Magic | Bytes |
| --- | --- | ---: |
| Offer | `AQH21` | 8,916 |
| Server response | `AQR21` | **70,645–70,646** |
| Record frame | `AQFD` | — |
| Chain export | `AQSCHN21` | 98 |

The response is `share ‖ uint16 len(compositeSig) ‖ compositeSig ‖ slhDsaSig`, where `share` is 16,058 bytes, the composite signature is **4,729–4,731 bytes** (its ECDSA half is DER encoded) and the SLH-DSA signature is a fixed 49,856. **The composite length is carried on the wire**; deriving it by subtraction, as the fixed-size profiles do, would reject the short ones. Measured over 400 fresh keys, composite signatures were 4,729 / 4,730 / 4,731 in 90 / 214 / 96 cases, so a fixed-size parse would fail roughly three handshakes in four, non-deterministically.

## 5. Costs

Measured, platform backend (OpenSSL 3.5.3, Linux), n = 10:

| | CS-17 | CS-20 | CS-21 |
| --- | ---: | ---: | ---: |
| Handshake median | ~5 ms | 174.22 ms | **77.44 ms** |
| Offer | 8,916 B | 8,916 B | 8,916 B |
| Response | 20,685 B | 70,541 B | 70,645 B |
| Identity | 2,614 B | 2,686 B | 2,782 B |

CS-21 costs about +104 response bytes and +96 identity bytes over CS-20 and is 2.25× faster on that backend. Against CS-17 it is roughly 15× slower with a 3.4× larger response, which is the price of hash-based plus classical authentication diversity.

## 6. What is not claimed

- **No proof.** Nothing here has a security proof. The combiner, the dual-PRF extract, key commitment, the continuity chain and the composition are supported by construction-level reasoning only. See `AQS-Analysis-Submission.md`.
- **No independent review, no certification, no CMVP validation, no CNSA 2.0 approval.**
- **No interoperability.** There is no second independent implementation of CS-21, so interoperability is untested by construction.
- **No claim of superiority** over AES-256 or ChaCha20-Poly1305 on primitive strength, and no claim of resistance to future AI or AGI capability.
- Three signature schemes do **not** mean three times the security. They mean an adversary must break all three; they also mean three times the implementation surface in which a defect can live.

## 7. Known limits

1. **HQC-256 is pre-standard.** Inherited from CS-17. NIST has not published the standard, so this wire format **will** change. CS-21 is not a stable target.
2. **Two evaluation-only .NET APIs.** `CompositeMLDsa` and `SlhDsa` both carry `ExperimentalAttribute` (SYSLIB5006). Either can change or be removed. `AqsCs21.cs` carries one file-wide suppression and this is recorded as a maturity caveat, not hidden.
3. **Third-party dependency.** X448 and HQC-256 come from BouncyCastle, which is not FIPS-validated. CS-21 cannot be part of a validated story.
4. **Platform backend required for the speed claim, and for the normative engine.** Without `System.Security.Cryptography.SlhDsa` the shipped engine fails closed; the BouncyCastle adapter is test-only, and on it CS-21 is slightly slower than CS-20 rather than 2.25× faster.
5. **Keccak is still shared** between ML-KEM, ML-DSA and the key schedule. SHA2-256f removes the hash-based signature from that set; it does not make the rest independent.
6. **The key service has no composite or SLH-DSA key support.** `AqsKeyControl` knows nothing about either, so CS-21 key material is caller-managed. This is the main gap blocking any wider use.
