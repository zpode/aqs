# AQS-CS-19 Profile Specification

**Document ID:** AQS-SPEC-CS19-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. **CS-19 depends on `CompositeMLDsa`, which .NET 10 marks evaluation-only; see Section 7.** Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS18-001 v1.0](AQS-CS-18-Specification.md). Its key schedule, session, record, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-19 identifiers. CS-19 changes the identity keys and the response encoding.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs19*` types), .NET 10, **base class library only**  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states what is **not** claimed.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

Every AQS profile from CS-11 to CS-18 authenticates with bare ML-DSA-87. CS-17 gave key *agreement* a second foundation by adding HQC-256, but left authentication resting on module lattices alone. CS-19 gives authentication a second signature.

**CS-19 is CS-18 with MLDSA87-ECDSA-P384-SHA512 composite identities.** The composite is a single key and a single signature at the API, and both halves MUST verify.

## 2. Targeted properties

In addition to CS-18's P1–P22 and P24:

- **P26 Authentication requires two signature breaks.** A peer MUST NOT be impersonated unless an attacker can forge **both** ML-DSA-87 **and** ECDSA-P384 over the same transcript.
- **P27 No lattice-only authentication fallback.** A bare ML-DSA-87 identity key MUST be rejected at both ends. There is no negotiation that can reduce CS-19 to one signature.

### 2.1 What CS-19 provides over CS-18

| Property | CS-18 | CS-19 |
| --- | --- | --- |
| Signature algorithms in an identity | 1 (ML-DSA-87) | **2** (ML-DSA-87 + ECDSA-P384) |
| Forging requires | one break | **both breaks** |
| Identity SPKI | 2614 bytes | 2710 bytes |
| Signature | 4627 bytes, fixed | **4729–4731 bytes, variable** |
| Response size | 6297 bytes | 6402 bytes (+105, +1.7%) |
| Handshake median | 5.989 ms | 9.119 ms (+3.13 ms) |
| Third-party dependency | none | **none** |

### 2.2 What is not claimed

1. **No post-quantum authentication diversity.** This is the central limitation. **ECDSA-P384 falls to Shor's algorithm.** Against an adversary with a cryptographically relevant quantum computer, the classical half contributes nothing, and CS-19's authentication reduces to ML-DSA-87 — exactly CS-18. The margin CS-19 buys is against a **classical** break of ML-DSA-87: a cryptanalytic advance, or an implementation flaw in one provider. That is a real risk and the reason composite signatures exist, but it is narrower than the second-KEM argument for CS-17, which does survive a quantum adversary.
2. **No added confidentiality.** Key agreement is unchanged from CS-18: ML-KEM-1024 and P-256, one asymmetric foundation. CS-19 does nothing for harvest-now-decrypt-later.
3. **No second foundation against a lattice break overall.** A module-lattice advance still breaks CS-19's confidentiality.
4. **Composite is not a standard yet.** The construction follows the IETF composite ML-DSA drafts as implemented by .NET 10; it is not a published RFC and the .NET API is evaluation-only.
5. **No interoperability with CS-18 or earlier.** Identities are a different OID and a different length; a CS-18 offer is rejected and a bare ML-DSA-87 SPKI is rejected.
6. **No formal analysis**, no certification, no third-party review.
7. **No protection of data already sent under another profile.**

## 3. Components

As CS-18, except:

| Role | Algorithm | Source |
| --- | --- | --- |
| Authentication | **MLDSA87-ECDSA-P384-SHA512** composite | IETF composite ML-DSA drafts; FIPS 204 + FIPS 186-5 |

## 4. Wire format

As CS-18, with marker **19** (`0x13`), magics `AQH19` / `AQR19` / `AQFB` / `AQSCHN19`, and one structural change:

```
Response AQR19 || 0x01 || 0x13 || uint16 len(p256Spki) || uint16 len(ct)
         || p256Spki || ct || uint16 len(signature) || signature
```

**The signature is length-prefixed.** This is required, not cosmetic. The ECDSA half is DER encoded, so a composite signature is 4729, 4730 or 4731 bytes depending on the key and the message; over 400 freshly generated keys the observed split was 90 / 214 / 96. The fixed-size profiles derive the signature length by subtraction, which for CS-19 would reject roughly three handshakes in four. A receiver MUST read the length and MUST reject a response whose declared length does not match the remaining bytes, is below 64, or exceeds `MaxSignatureSizeInBytes` (4731).

## 5. Key schedule

Identical to CS-18 with `AQS-CS-19` in every domain and customization string, so no CS-18 and CS-19 derivation can collide. IKM remains 128 bytes. The transcript binds the two composite SPKIs, which is what ties a session to both halves of each identity.

## 6. Test vectors

[`vectors/aqs-cs19-v1.0.json`](vectors/aqs-cs19-v1.0.json), generated by `tools/aqs_cs11_reference.py --cs19`. Coverage matches CS-18. Identity inputs are 2710-byte synthetic patterns, the composite SPKI length. Signatures are not in the vectors: ML-DSA and ECDSA are both randomized, so a signature is not a reproducible test value. The signature *path* is covered by the handshake test instead, including rejection of a truncated response and of bare ML-DSA-87 identities.

## 7. Known limits

1. **ECDSA-P384 is not post-quantum.** See 2.2 item 1. This is the limit that decides whether CS-19 is worth it for a given deployment.
2. **One asymmetric foundation for confidentiality.** As CS-18.
3. **Evaluation-only API.** `CompositeMLDsa` carries `SYSLIB5006`: it may change or be removed in a future .NET. `AqsCs19.cs` suppresses the diagnostic file-wide, which is recorded here rather than hidden.
4. **Cost.** +105 bytes on the response and +3.13 ms per handshake against CS-18, measured. The time is mostly composite SPKI import — about five per handshake at +0.34 ms each — not signing. A micro-benchmark of sign and verify alone predicts +0.44 ms and is misleading; the full handshake figure is the one to use.
5. **No review.**

## 8. Conformance

An implementation conforms if it reproduces every value in the CS-19 vector file and rejects: a marker other than 19, a bare ML-DSA-87 SPKI at either end, a composite SPKI of any algorithm other than MLDSA87-ECDSA-P384-SHA512, a response whose signature length field disagrees with the payload, a truncated response, a chain binder that does not verify, a replayed context, and a record whose commitment tag does not match.

## 9. Relationship to the other profiles

| | CS-16 | CS-17 | CS-18 | CS-19 |
| --- | --- | --- | --- | --- |
| Keccak schedule | no | yes | yes | **yes** |
| Second KEM (survives a quantum adversary) | no | **yes** | no | no |
| Second signature (classical margin only) | no | no | no | **yes** |
| Montgomery curve | no | **yes** | no | no |
| Third-party dependency | none | BouncyCastle | none | **none** |
| Wire format stability | stable | will change | stable | **drafts may change** |

CS-19 strictly contains CS-18: anything CS-18 offers, CS-19 offers too, at +1.7% bytes and +3.13 ms. CS-17 and CS-19 do **not** contain each other — they strengthen different halves of the protocol against different adversaries. See Section 29 of the technical guide.
