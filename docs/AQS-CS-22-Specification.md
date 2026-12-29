# AQS-CS-22 Profile Specification

**Document ID:** AQS-SPEC-CS22-001  
**Version:** 1.0 (2026-12-26); implementation revision 2026-12-28 (Section 13), wire format and vectors unchanged  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. **Like CS-17, CS-22 depends on a non-FIPS-validated third-party library (BouncyCastle, for HQC-256 and X448) and on HQC, which is not yet a published NIST standard.** It is **not** the default profile; `AqsSessionBootstrap.DefaultNewSessionProfile` remains `AQS-CS-17`. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS17-001 v1.0](AQS-CS-17-Specification.md). Its primitives, combiner, key-update, ratchet, continuity-chain and usage-limit rules apply with CS-22 identifiers, except where this document says otherwise.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs22*` types, [`AqsCs22.cs`](../src/System.Aqs.Cipher/AqsCs22.cs)), .NET 10 with BouncyCastle.Cryptography 2.7.0  
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states what is **not** claimed.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

The re-assessment in Section 34 of the [technical guide](AQS-Tech-Guide.md) scored every profile against seven criteria taken from FIPS 203/204/205, SP 800-227 and the CIRG statement. CS-17, the default, fails one: **authentication diversity across mathematical foundations**. Its key agreement rests on module lattices (ML-KEM-1024), codes (HQC-256) and an elliptic curve (X448), but its authentication is ML-DSA-87 alone. One advance against module lattices would therefore let an attacker impersonate peers in new sessions. CS-20 and CS-21 close the gap with SLH-DSA, at up to 50–55× CS-17's handshake cost (Windows, no platform SLH-DSA backend).

CS-22 closes it with primitives CS-17 already carries. Each peer gets two more long-term keys, a static ML-KEM-1024 key and a static HQC-256 key, and each side encapsulates to the other's static keys. Both ML-DSA-87 signatures are kept. CS-22 also adds a **resumed mode**. A peer pair that already shares a continuity chain may skip every public-key authentication operation, so a resumed handshake is faster than CS-17's.

| | CS-17 | CS-22 full | CS-22 resumed |
| --- | --- | --- | --- |
| Confidentiality foundations | lattices, codes, curve | lattices, codes, curve | lattices, codes, curve |
| Authentication foundations | lattices | **lattices and codes** | the continuity chain (and PSK, if configured) |
| Signatures per handshake | 2 × ML-DSA-87 | 2 × ML-DSA-87 | **none** |
| Static-KEM operations | none | 4 encapsulations, 4 decapsulations | none |

## 2. Targeted properties

In addition to CS-17's P1–P25:

- **P26 Authentication diversity (full mode).** A party MUST NOT be able to complete a full handshake while impersonating a peer, unless it forges ML-DSA-87 for that peer's key **and** recovers the secret encapsulated to the peer's static ML-KEM-1024 key **and** recovers the secret encapsulated to the peer's static HQC-256 key. An attack on module lattices alone gives the first two but not the third.
- **P27 Gated static decapsulation.** A party MUST NOT decapsulate any ciphertext under its static keys until it has verified the peer's ML-DSA-87 signature over the transcript. The client checks the server's signature before decapsulating the share's static ciphertexts. The server checks the client's signature, in `Accept`, before decapsulating the offer's static ciphertexts.
- **P28 Resumption without weaker confidentiality.** A resumed handshake MUST use fresh ephemeral ML-KEM-1024, HQC-256 and X448 exactly as a full one does. Session keys and forward secrecy MUST be as strong as in full mode. Only the authentication changes.
- **P29 Mode binding.** The mode MUST be carried in the offer, the share, the chain binder and the transcript. A message whose mode differs from the offer's MUST be refused. A resumed offer MUST name a chain.
- **P30 Bounded resumption.** A server MUST refuse a resumed offer once the chain has completed `maximumResumptions` resumed handshakes in a row (default 32), which forces a full, public-key-authenticated handshake at a bounded interval.
- **P31 Conformant KMAC record layer.** CS-22 sessions MUST seal records under profile marker 22 with the KMAC256 record construction of Section 7, and that construction MUST be pinned by an independently generated record vector.

### 2.1 What CS-22 provides over CS-17

1. **It meets criterion 6 of the re-assessment (authentication diversity) without SLH-DSA.** The second foundation in authentication is the code-based HQC-256 key. In the comparison of Section 34, CS-22 full mode scores 6/7 like CS-20 and CS-21, at about 1.6× CS-17's handshake time where CS-20 and CS-21 cost up to 50–55× on Windows.
2. **It keeps FIPS 204 entity authentication.** ML-DSA-87 is kept, not replaced, so a reviewer who accepts only signature-based authentication still has it, over the same transcript as CS-17.
3. **It removes the chosen-ciphertext oracle from long-lived keys.** Published timing attacks on HQC decoding (Guo et al. 2022 and successors) need many decapsulations of chosen ciphertexts under one key. A static key that only decapsulates after ML-DSA-87 authentication gives an unauthenticated attacker no such oracle. This is defense in depth, not a proof (Section 2.2 item 4).
4. **Resumed handshakes are faster than CS-17's** (0.56–0.68× its median time, Section 9), because they make no signatures and no SPKI imports.

### 2.2 What is **not** claimed

1. **No proof.** KEM-based authentication follows a published design (KEMTLS, Schwabe, Stebila and Wiggers, CCS 2020), but this composition, which keeps the signatures, adds a second static KEM and gates the decapsulations, has had no game-based analysis.
2. **Resumed mode has no public-key authentication.** Its authentication rests on the secrecy of the continuity chain value, plus the PSK if one is configured. An attacker who steals a peer's chain state can impersonate that peer in resumed handshakes until the next full one. In CS-17 a stolen chain alone is not enough, because both signatures are always required. Deployments MUST store chain state encrypted (as for CS-17) and SHOULD set `maximumResumptions` as low as their latency budget allows. Deployments that cannot protect chain state at rest SHOULD use full mode only.
3. **Static-key compromise.** A peer whose ML-DSA-87 key **and** static KEM keys are all stolen can be impersonated in full mode. Past sessions stay confidential: the ephemeral KEM and X448 secrets remain in the IKM, so stealing static keys alone does not reveal recorded traffic.
4. **The gating in P27 is not constant-time decapsulation.** BouncyCastle's HQC decapsulation has not been verified to be constant-time. P27 means an unauthenticated attacker cannot query static keys, but an attacker who can forge ML-DSA-87 can, and so can a malicious authenticated peer, which can make the other side decapsulate one ciphertext per handshake.
5. **Server work before client authentication grows.** As in CS-17, the server encapsulates, agrees and signs before it knows who the client is. CS-22 adds two static encapsulations to that unauthenticated work (about 0.5 ms). Static decapsulations stay after client authentication.
6. **HQC-256 is the round-4 submission**, not a FIPS standard, so CS-22 inherits CS-17's expectation of a breaking revision when HQC is standardized.

## 3. Wire format

All integers are big-endian. `L(x)` is a 4-byte length prefix.

**Identity** (11,431 bytes; pin it whole):

```
identity = L(spki) ML-DSA-87 SPKI (2,614) || L(ek) static ML-KEM-1024 encapsulation key (1,568) ||
           L(pk) static HQC-256 public key (7,237)
```

**Offer** (28-byte header):

```
"AQH22" || 0x01 || 0x16 || uint8 mode || uint16 len(x448) || uint16 len(ek) || uint16 len(hqcPk) ||
uint16 len(authKemCt) || uint16 len(authHqcCt) || uint8 len(pskId) || uint8 chainFlag || uint64 chainIndex ||
x448 || ek || hqcPk || authKemCt || authHqcCt || pskId || binder
```

`mode` is 0 (full) or 1 (resumed). In full mode, `authKemCt` (1,568 B) and `authHqcCt` (14,421 B) are the client's encapsulations to the **server's** static keys. In resumed mode both MUST be empty and `chainFlag` MUST be 1. `binder` is present (32 B) exactly when `chainFlag` is 1, and `chainIndex` MUST be non-zero exactly when it is.

**Server share** (18-byte header):

```
"AQR22" || 0x01 || 0x16 || uint8 mode || uint16 len(x448) || uint16 len(kemCt) || uint16 len(hqcCt) ||
uint16 len(authKemCt) || uint16 len(authHqcCt) || x448 || kemCt || hqcCt || authKemCt || authHqcCt
```

In full mode the two auth ciphertexts are the server's encapsulations to the **client's** static keys. In resumed mode they are empty. `mode` MUST equal the offer's.

**Response** = share || ML-DSA-87 signature (4,627 B) in full mode, or share alone in resumed mode.

**Client proof** = issued context, ML-DSA-87 signature (empty in resumed mode, and a server MUST refuse a resumed proof that carries one), and 32-byte key confirmation.

## 4. Key schedule

```
chainId = SHA-256("AQS-CS-22 chain id v1" || L(serverIdentity) serverIdentity || L(clientIdentity) clientIdentity)[0..16]

binder  = KMAC256(chain, chainId || uint64 index || uint8 mode || L(ek) ek || L(x448) x448 || L(hqcPk) hqcPk ||
                  L(authKemCt) authKemCt || L(authHqcCt) authHqcCt || uint8 pskMode || L(pskId) pskId,
                  32, "AQS-CS-22 chain binder v1")

TH      = SHA3-512("AQS-CS-22 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 static-KEM-auth resumption PSK
                    continuity dual-extract KMAC v1" ||
                   L(ctx) ctx || L(serverIdentity) serverIdentity || L(clientIdentity) clientIdentity ||
                   L(offer) offer || L(share) share)

IKM     = ss_mlkem (32) || ss_hqc (32) || ss_x448 (56) || psk (32) || chain (32) ||
          ss_auth_server_mlkem (32) || ss_auth_server_hqc (32) || ss_auth_client_mlkem (32) || ss_auth_client_hqc (32)
                                                                                                   = 312 bytes
PRK     = KMAC256(TH, IKM, 64, "AQS-CS-22 extract v1") XOR KMAC256(IKM, TH, 64, "AQS-CS-22 dual extract v1")
key_X   = KMAC256(PRK, uint64 epoch, len, "AQS-CS-22 " || X)
```

The first 184 bytes of the IKM are CS-17's layout. Absent PSK and chain values are 0^32, as in CS-17. In resumed mode the four auth secrets are 0^32, and the mode is already bound through TH. The derived keys (`client-to-server`, `server-to-client`, `client-confirm`, `server-confirm`, `continuity` at 32 bytes; `root`, `exporter` at 64) are CS-17's with the CS-22 prefix.

```
signature message = "AQS-CS-22 {server|client} authentication ML-DSA-87 v1" || TH      (full mode only)
confirmation      = KMAC256(confirmKey, TH, 32, "AQS-CS-22 {client|server} key confirmation v1")
```

## 5. Handshake procedure

**Client `Start`.** Generate ephemeral ML-KEM-1024, HQC-256 and X448 keys. In full mode, encapsulate to the pinned server identity's static ML-KEM-1024 and HQC-256 keys. If a chain is held, compute the binder. Send the offer.

**Server `Respond`.** Check the context's freshness, the PSK identity and the chain (as CS-17, with the binder of Section 4). Refuse a resumed offer if the chain has reached its resumption limit. Encapsulate to the client's ephemeral keys and agree on X448. In full mode, also encapsulate to the client's pinned static keys and sign TH. **Do not touch the server's static decapsulation keys.** The server's private identity MUST stay alive until `Accept`.

**Client `VerifyServerAndCreateClientProof`.** Refuse a share whose mode differs from the offer's. In full mode: require the client's private identity, check that it matches the identity bound into TH, **verify the server's signature, and only then** decapsulate the share's static ciphertexts. Decapsulate the ephemeral ciphertexts, agree X448, derive keys, sign TH (full mode only) and send the proof.

**Server `Accept`.** In full mode, **verify the client's signature, and only then** decapsulate the offer's static ciphertexts. In resumed mode, refuse a proof that carries a signature. Derive keys, check the client's confirmation, recheck freshness, consume the challenge and send the server confirmation. A failure leaves the challenge unconsumed.

**Client `Complete`.** Check the server confirmation and advance the chain.

In resumed mode the server is authenticated by its confirmation, which needs the chain value, and the client by the binder and its confirmation. This is the TLS 1.3 PSK-DHE pattern with the continuity chain as the PSK.

## 6. Continuity chain and resumption

Chain state is CS-17's plus a resumption counter:

```
"AQSCHN22" || 0x01 || uint8 flags || chainId (16) || uint64 index || uint32 resumptionsSinceFull ||
current (32) || previous (32)                                                              = 102 bytes
```

A full handshake resets `resumptionsSinceFull` to 0 and a resumed one increments it. The server checks `resumptionsSinceFull < maximumResumptions` before accepting a resumed offer. After a one-step recovery through the previous value, the server may count one more resumption than the client. That error is in the conservative direction. A client whose resumed offer is refused MUST start again in full mode. Chain state holds live secrets and MUST be stored encrypted at rest.

**Commit rule.** Each side MUST record the chain's state when its handshake reads the chain (the client in `Start`, the server in `Respond`) and MUST commit the next value only if no other handshake has committed since. A handshake whose commit is refused MUST fail, and the server MUST NOT send its confirmation. The server therefore confirms at most one of several overlapping handshakes for a peer pair, and the client can complete only that one. Without this rule, two overlapping handshakes that finish in different orders on the two sides leave the sides holding different chain values, and every later handshake for the pair is refused.

## 7. Record layer

Sessions are CS-17's with CS-22 identifiers: frame magic `AQFE`, control key id `aqs-cs22-key-update`, and **profile marker 22** inside the record, so records use the KMAC256 construction:

```
PRK_record    = KMAC256(TH, trafficKey, 64, "AQS-CS-22 record extract v1")
aeadKey       = KMAC256(PRK_record, uint64 epoch, 32, "AQS-CS-22 record key AES-256-GCM-SIV")
commitKey     = KMAC256(PRK_record, uint64 epoch, 32, "AQS-CS-22 envelope commitment KMAC256")
commitmentTag = KMAC256(commitKey, nonce || uint64 L(aad) aad || uint64 L(body) body, 32, "AQS-CS-22 envelope commitment v1")
```

**Finding recorded with this profile.** The CS-17 specification makes this construction normative for CS-17, but CS-17 to CS-21 sessions construct their record layer with profile marker 16. Their records therefore use CS-16's HMAC-SHA-2 extract, expansion and commitment. Nothing caught it because no record vector existed for those profiles and C#-to-C# tests are self-consistent. This is not a confidentiality break (CS-16's record layer is itself sound), but it is a non-conformance with the CS-17 specification and with its "no SHA-2 above the AEAD" property. Changing it would break CS-17's wire compatibility, so it is recorded here and in the technical guide and left for a decision. CS-22 is the first session profile whose record layer is pinned by an independent vector (`full_chainpsk_frame_phase0_seq0`, sealed by the Python reference and opened by a C# session).

## 8. Static identity keys

`AqsCs22PrivateIdentity` owns the static ML-KEM-1024 and HQC-256 keys and borrows the ML-DSA-87 signing key, which the caller keeps managing as for CS-17. `ExportKemPrivateKeys` writes:

```
"AQSKEM22" || 0x01 || ML-KEM-1024 seed (64) || L(hqcSk) HQC private key || L(hqcPk) HQC public key
```

This is secret key material and MUST be stored encrypted. `Import` checks that the HQC private and public keys form a pair by encapsulating to the public key and decapsulating with the private key, and refuses a mismatch. The ML-KEM key is rebuilt from its seed, so it cannot be mismatched.

## 9. Sizes and measured cost

Same build, `DOTNET_TieredCompilation=0`, CS-17 and both CS-22 modes interleaved in one loop, n = 60 per run after one warm-up, three runs per platform. Windows x64 (CNG) and Linux (WSL2 Ubuntu 24.04, OpenSSL 3.5.3).

| Measure | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Offer | 8,916 B | 24,910 B | 8,921 B |
| Server response | 20,685 B | 36,679 B | 16,063 B |
| **Total on the wire** | **29,601 B** | **61,589 B** (2.08×) | **24,984 B** (0.84×) |
| Windows median, three runs | 4.122 / 4.162 / 4.181 ms | 6.243 / 6.448 / 6.848 ms | 2.704 / 2.813 / 2.825 ms |
| Windows ratio to CS-17 | 1 | 1.51 / 1.55 / 1.64 | 0.66 / 0.68 / 0.68 |
| Linux median, three runs | 3.854 / 4.009 / 4.179 ms | 6.488 / 6.611 / 6.617 ms | 2.176 / 2.324 / 2.376 ms |
| Linux ratio to CS-17 | 1 | 1.68 / 1.65 / 1.58 | 0.56 / 0.58 / 0.57 |

Full mode costs **about 1.5–1.7× CS-17** and doubles the bytes. Most of the extra time is the two HQC-256 static encapsulations and decapsulations, and most of the extra bytes are the two 14,421-byte HQC ciphertexts. Resumed mode costs **about 0.56–0.68× CS-17**, and it is smaller too, because it drops both signatures and both SPKI imports. Before implementation the projections were about 5.9 ms for full mode and 2.4 ms for resumed mode, with +31,978 B. The measured byte overhead is +31,988 B; the 10 extra bytes are the two auth-ciphertext length fields in each header.

A deployment that runs one full handshake per 32 resumed ones spends on average (6.5 + 32 × 2.5) / 33 ≈ 2.6 ms per handshake on these hosts, about 0.65× CS-17, while getting P26 on every full handshake.

## 10. Known limits and default recommendation

1. **CS-22 is not the default and SHOULD NOT become it yet.** It meets one more compliance criterion than CS-17, and its resumed mode is faster. But it is a new composition with no external review. Its resumed mode weakens authentication to chain secrecy (Section 2.2 item 2), and full mode is 1.5–1.7× slower and twice the size. The default should change only after an external review of Sections 4–6 and after a deployment decision on resumption policy. Until then, CS-22 is opt-in for deployments that want authentication diversity.
2. **Dependency.** CS-22 has CS-17's BouncyCastle dependency (HQC-256, X448) and adds none. It is not dependency-free; no profile that uses HQC can be while .NET has no HQC.
3. **Trust on first use, certificates and revocation** are unchanged from CS-17: identities are pinned out of band, and there is no lifecycle for the static KEM keys beyond what the caller builds. Rotating a static key changes the identity encoding and therefore the chain identifier, so it re-enrols the peer.
4. **HQC timing.** P27 limits who can query a static key. It does not make decapsulation constant-time (Section 2.2 item 4).

The component assurance score remains **AAMS 5/10**. CS-22 removes the last single-foundation dependency in full-mode authentication, which is worth having, but level 6 needs an independent analysis that repository work cannot supply.

## 11. Test vectors

[`docs/vectors/aqs-cs22-v1.0.json`](vectors/aqs-cs22-v1.0.json), produced by [`tools/aqs_cs11_reference.py`](../tools/aqs_cs11_reference.py) (`--cs22`) and checked byte for byte by `AqsCs22Checks.ReferenceVectors`. Four cases: full bootstrap, full with chain and PSK, resumed with chain, resumed with chain and PSK. Each pins the binder, the offer and share encodings, TH, all seven derived keys, both confirmations and an exporter output. The full cases also pin the signature message. The full chain-and-PSK case adds a KMAC256 record frame sealed by the reference and a phase-1 key update. All key, ciphertext and shared-secret inputs are synthetic. The four static-KEM secrets are given rather than computed: the vectors pin the encodings and the schedule, not the KEMs. The CS-11 to CS-21 vector files regenerate unchanged.

## 12. Validation evidence

74 groups pass on Windows x64 (.NET 10) and 74 on Linux (WSL2 Ubuntu 24.04, OpenSSL 3.5.3). It was 72 when version 1.0 was frozen; the revision of Section 13 added the CS-17 and CS-18 overlap groups. Seven groups are CS-22's:

| Group | What it shows |
| --- | --- |
| `ReferenceVectors` | The C# encodings, schedule and record layer agree with the independent Python reference. Each of the four static-KEM secrets changes the traffic key. |
| `Handshake` | Full, resumed, resumed, full, resumed with real keys: records both ways, replay refusal, exporters, an ML-KEM healing key update, chain index and resumption counter, and chain export/import bound to its identity pair. Message sizes match Section 3. |
| `Refusals` | Mode flips in the offer and the share, a wrong suite byte, a missing or mismatched client private identity, a modified static ciphertext in either direction, a resumed offer to a server without a chain, a resumed proof carrying a signature, an offer that drops a held chain, the resumption limit (and its reset by a full handshake), and a CS-17 offer or record presented to CS-22. It also runs the P26 test below. |
| `StaticKeys` | Export/import round trip followed by a handshake. An HQC private key spliced onto another identity's public key, a truncated export, a wrong magic and an ML-DSA-65 key are all refused. |
| `Robustness` | Mutation fuzzing of responses, proofs, records, offers, chain state, static-key exports and identities, plus 4 GiB length fields. Mutated inputs must be refused with `CryptographicException` or `ArgumentException`, must never be accepted, and must not disturb the session. The seed and round count are set with `AQS_CS22_FUZZ_SEED` and `AQS_CS22_FUZZ_ROUNDS`; five seeds × 2,000 rounds (about 61,000 inputs) pass. |
| `Concurrency` | 16 parallel clients against one shared server identity, each running a full handshake and then two resumed ones. |
| `SamePeerOverlap` | Overlapping handshakes for one peer pair in both completion orders, and a failover case with two server chain copies. The pair remains usable afterwards. Removing the commit rule makes this group fail. |

**The P26 test.** The test plays an impostor that has the server's real ML-DSA-87 signing key, modeling a lattice break, but its own static KEM keys. It builds a response over the client's real transcript with the pinned server identity. **The forged signature verifies, and the client still refuses at key confirmation.** A control run gives the same flow the real static secrets, and its confirmation matches. That shows the refusal comes from the static-KEM layer alone. A mutation that drops the four static secrets from the IKM is caught by the reference vectors.

## 13. Implementation revision 2026-12-28

There are no wire, schedule or vector changes; `aqs-cs22-v1.0.json` is unchanged.

1. **The commit rule of Section 6** was added after a reliability test showed that overlapping handshakes could permanently lock a peer pair out. The same race existed in CS-15 to CS-21, the default CS-17 included; the guard was ported to them the same day.
2. **`AqsCs22PrivateIdentity.Import`** now refuses an oversized length field with `CryptographicException`; before, it threw `OverflowException`.
3. **`AqsCs22Session.Decrypt`** now refuses a frame whose unauthenticated type byte is a control type with `CryptographicException`; before, it threw `InvalidOperationException`. CS-13 to CS-21 were changed the same way the same day.
4. **Record cost.** The KMAC256 record layer costs 1.19–1.25× CS-17's (HMAC) record layer per record at 64 bytes and 1.75–1.77× at 16 KB, because the commitment hashes the whole ciphertext with SHA-3 ([benchmark results](AQS-Benchmark-Results.md)).
