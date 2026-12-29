# AQS-CS-20 Profile Specification

**Document ID:** AQS-SPEC-CS20-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. **CS-20 inherits CS-17's dependency on a non-FIPS-validated third-party library and on HQC, which is not yet a published NIST standard, and additionally requires an SLH-DSA backend that most platforms do not yet provide; see Section 7.** Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS17-001 v1.0](AQS-CS-17-Specification.md). Its components, key schedule, session, record, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-20 identifiers. CS-20 changes authentication.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs20*` types), .NET 10 with BouncyCastle.Cryptography 2.7.0 for X448 and HQC-256; SLH-DSA via `System.Security.Cryptography.SlhDsa`  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states what is **not** claimed.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-17 gave key agreement two independent post-quantum foundations: module lattices (ML-KEM-1024) and the decoding of random quasi-cyclic codes (HQC-256). Authentication was left on ML-DSA-87 alone, so a single advance against module lattices would still break impersonation resistance. CS-19 added a second signature, but its classical half (ECDSA-P384) falls to Shor, so it buys nothing against a quantum adversary.

**CS-20 adds SLH-DSA-SHAKE-256f (FIPS 205) alongside ML-DSA-87.** Both signatures are made over the same transcript and both MUST verify. SLH-DSA's security rests on the properties of its hash function, not on any algebraic structure, so an advance against lattices leaves it standing — and, unlike ECDSA, so does a quantum computer.

This closes the gate that every previous round left open. It is also, by a wide margin, the most expensive profile here: see Section 2.1 and Section 7.

## 2. Targeted properties

In addition to CS-17's P1–P25:

- **P28 Post-quantum authentication diversity.** A peer MUST NOT be impersonated unless an attacker can forge **both** ML-DSA-87 (module lattices) **and** SLH-DSA-SHAKE-256f (hash functions) over the same transcript. Neither break alone suffices, and neither problem is known to reduce to the other.
- **P29 No single-signature identity.** A CS-20 identity is a pair of public keys. A bare ML-DSA-87 SPKI, as CS-11 through CS-18 use, MUST be rejected at both ends. There is no negotiation, configuration or fallback that reduces CS-20 to one signature.
- **P30 Whole-identity transcript binding.** The transcript MUST bind both halves of each peer's identity, so neither half can be substituted independently.

### 2.1 What CS-20 provides over CS-17 and CS-19

| Property | CS-17 | CS-19 | CS-20 |
| --- | --- | --- | --- |
| Asymmetric foundations, key agreement | **2** (lattice + code) | 1 | **2** (lattice + code) |
| Signature algorithms in an identity | 1 | 2 | **2** |
| Second signature survives a quantum adversary | — | **no** (ECDSA falls to Shor) | **yes** (hash-based) |
| Forging authentication requires | one break | one post-quantum break | **two post-quantum breaks** |
| Identity public keys | 2614 B | 2710 B | 2614 + 64 B |
| Handshake response | 20,685 B | 6,402 B | **70,541 B** |
| Handshake median | 4.978 ms | 9.119 ms | **208.212 ms** |
| Third-party dependency | BouncyCastle | none | BouncyCastle |

### 2.2 What is not claimed

1. **No proof that SLH-DSA and ML-DSA are independent.** The claim is that they rest on *different kinds* of assumption — unstructured hash-function security against structured lattice problems — and that no reduction between them is known. That is a strong heuristic, not a theorem. A break of SHAKE256 would take SLH-DSA, and SHAKE256 also appears in CS-20's key schedule and in ML-KEM and ML-DSA internally, so the two are not independent at the level of *primitives*, only at the level of *hard problems*.
2. **No improvement to confidentiality.** Key agreement is exactly CS-17's. CS-20 does nothing for harvest-now-decrypt-later beyond what CS-17 already does.
3. **Not usable on every platform today.** `System.Security.Cryptography.SlhDsa` has an API on every .NET 10 host but a backend only where the underlying provider supplies one: Windows CNG has not shipped SLH-DSA, and Linux needs OpenSSL 3.5 or later, which Ubuntu 24.04 does not ship by default. Where there is no backend CS-20 fails closed. See Section 7.
4. **No formal analysis**, no certification, no third-party review, no interoperability with any other profile.
5. **No claim that the cost is reasonable for general use.** 208 ms and 70 KB per handshake is roughly 42× the time and 3.4× the response size of CS-17. Section 7 states when this is and is not a sensible trade.
6. **Signatures are not in the test vectors.** ML-DSA and SLH-DSA are both randomized as used here, so a signature is not a reproducible value. The signature paths are covered by handshake tests instead.
7. **No protection of data already sent under another profile.**

## 3. Components

As CS-17, plus:

| Role | Algorithm | Source |
| --- | --- | --- |
| Second authentication | **SLH-DSA-SHAKE-256f** | FIPS 205 |

FIPS 205 Table 2 gives SLH-DSA-SHAKE-256f a 64-byte public key, a 49,856-byte signature, and security category 5 — the same category as ML-DSA-87. The implementation's measured sizes match the table exactly.

**Why SHAKE-256f and not SHAKE-256s.** FIPS 205 offers, at each security level, a set tuned for small signatures (`s`) and one tuned for fast signing (`f`). Measured here: `256s` signs in ~898 ms with a 29,792-byte signature; `256f` signs in ~102 ms with a 49,856-byte signature. A handshake performs two signatures, so `s` would cost about 1.8 s of signing against 0.2 s. CS-20 takes the 20,064 extra bytes to avoid that. Using `256s` instead would require a new profile; the parameter set is not negotiable within CS-20.

**Why SHAKE and not SHA2.** CS-17 established that no SHA-2 appears above the record AEAD (property P24). The SHAKE parameter sets keep that true.

## 4. Wire format

As CS-17, with marker **20** (`0x14`), magics `AQH20` / `AQR20` / `AQFC` / `AQSCHN20`, and the response carrying both signatures:

```
Response AQR20 || 0x01 || 0x14 || uint16 len(x448) || uint16 len(kemCt) || uint16 len(hqcCt)
         || x448 || kemCt || hqcCt
         || mldsaSignature(4627) || slhDsaSignature(49856)         header 13 bytes
```

Both signature lengths are fixed — FIPS 204 for ML-DSA-87 and FIPS 205 Table 2 for SLH-DSA-SHAKE-256f — so the layout stays fixed-size and nothing needs length-prefixing. This is unlike CS-19, whose composite signature is variable length. A receiver MUST reject a response of any other total length.

The client proof carries both signatures likewise.

### 4.1 Identity encoding

A CS-20 peer identity is:

```
uint32 len(mldsa87Spki) || mldsa87Spki || uint32 len(slhDsaPublicKey) || slhDsaPublicKey
```

With ML-DSA-87 this is 4 + 2614 + 4 + 64 = 2686 bytes. This encoding, not a bare SPKI, is what the transcript and the continuity chain identifier bind. Parsing MUST reject an SLH-DSA key of any length other than 64 and any trailing bytes. A bare ML-DSA-87 SPKI fails to parse, which is how P29 is enforced.

## 5. Key schedule

Identical to CS-17 with `AQS-CS-20` in every domain and customization string. The transcript domain additionally names the signature set:

```
"AQS-CS-20 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 SLH-DSA-SHAKE-256f PSK continuity dual-extract KMAC v1"
```

IKM remains 184 bytes: `ss_mlkem(32) ‖ ss_hqc(32) ‖ ss_x448(56) ‖ psk(32) ‖ chain(32)`.

### 5.1 SLH-DSA context string

Every CS-20 SLH-DSA signature is made with the FIPS 205 context string:

```
"AQS-CS-20 SLH-DSA-SHAKE-256f v1"
```

FIPS 205 permits up to 255 bytes of context in `slh_sign` and `slh_verify`. Binding the profile here means a CS-20 signature cannot be replayed as a signature made by the same key for another purpose.

## 6. Test vectors

[`vectors/aqs-cs20-v1.0.json`](vectors/aqs-cs20-v1.0.json), generated by `tools/aqs_cs11_reference.py --cs20`. Coverage matches CS-17: three modes, both M1 terms separately, a phase-1 key update, an exporter output. Identity inputs use the Section 4.1 pair encoding. As noted in 2.2 item 6, signatures are not vector values.

## 7. Known limits

1. **The platform may have no SLH-DSA backend.** This is the limit that decides whether CS-20 can be deployed at all. `SlhDsa.IsSupported` is false on Windows, where CNG has not shipped SLH-DSA, and on Linux before OpenSSL 3.5; `GenerateKey` then throws `PlatformNotSupportedException` and CS-20 refuses to run. It never substitutes a weaker signature. **On Linux with OpenSSL 3.5 or later the platform engine works**, and the validation suite runs the whole CS-20 handshake on it: see Section 30.6 of the technical guide, and `tools/Setup-LinuxOpenSsl35.sh`.
2. **Cost.** 208 ms per handshake against CS-17's 5 ms, and 70,541 bytes of response against 20 685. Both ends sign, so roughly 100 KB of SLH-DSA signature crosses the wire per handshake. **This is sensible only where handshakes are rare and sessions are long.** AQS is built that way — the continuity chain and ratcheting key updates mean a session rekeys without a new handshake, so the cost is paid once per session, not per message. For a workload that opens many short sessions, CS-20 is the wrong profile and CS-17 is the right one.
3. **Independence is heuristic, not proven.** See 2.2 item 1, and note the shared reliance on Keccak at the primitive level.
4. **Inherits every CS-17 limit**: BouncyCastle is not FIPS-validated, and HQC is pre-standard so a breaking revision is expected.
5. **Evaluation-only platform APIs**, as in every profile from CS-11 onward.
6. **No review.**

## 8. Conformance

An implementation conforms if it reproduces every value in the CS-20 vector file and rejects: a marker other than 20, a bare ML-DSA-87 SPKI at either end, an identity encoding with an SLH-DSA key of the wrong length, a response of the wrong total length, a response in which **either** signature fails to verify, a client proof in which either signature fails, a signing key that does not match the transcript-bound identity, a chain binder that does not verify, a replayed context, and a record whose commitment tag does not match.

## 9. Relationship to the other profiles

| | CS-17 | CS-18 | CS-19 | CS-20 |
| --- | --- | --- | --- | --- |
| Second KEM | **yes** | no | no | **yes** |
| Montgomery curve | **yes** | no | no | **yes** |
| Keccak schedule | yes | yes | yes | **yes** |
| Second signature | no | no | classical only | **post-quantum** |
| Third-party dependency | BouncyCastle | none | none | BouncyCastle |
| Runs on this host | yes | yes | yes | **no backend** |
| Handshake median | 4.978 ms | 5.989 ms | 9.119 ms | **208.212 ms** |

CS-20 strictly contains CS-17: every property CS-17 targets, CS-20 targets too. It is the strongest profile in the repository on the properties it claims, and the least deployable. See Section 30 of the technical guide.
