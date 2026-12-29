# AQS-CS-11 Profile Specification

**Document ID:** AQS-SPEC-CS11-001  
**Version:** 1.1 (2026-12-23)  
**Status:** Normative research profile for the repository implementation; frozen at the current wire and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile/version and test vectors.  
**Change from 1.0:** Editorial completion only; the wire format and algorithms are unchanged. Version 1.0 omitted the per-record key derivation (now Section 6.1), the challenge acceptance window and issuance contract (Section 3), the handshake state machine (Section 5.1), and usage limits (Section 6.2). It also cross-referenced the wrong section. Version 1.1 adds known-answer vectors from an independent implementation (Section 9).  
**Target implementation:** `System.Aqs.Cipher`, .NET 10 API surface  
**Security claims:** No formal end-to-end security proof, proven key commitment, AI-resistance guarantee, or superiority claim is made.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Scope

AQS-CS-11 defines one authenticated session profile and its framed record format. It combines ML-KEM-1024, P-256 ECDH, ML-DSA-87 mutual signatures, transcript-bound key derivation, role-specific key confirmation, and the existing AES-256-GCM-SIV record construction with an additional truncated HMAC-SHA-512 commitment tag.

The profile is a research composition of standardized components. It is not itself standardized or proven. P-256 is quantum-vulnerable and supplies a classical transition hedge; it does not provide a second post-quantum mathematical foundation. Key-to-identity authorization, certificate validation, key revocation, durable challenge storage, policy, network framing, and application data retention are external responsibilities.

## 2. Fixed algorithms and parameters

| Purpose | Required choice |
| --- | --- |
| KEM | ML-KEM-1024, FIPS 203 |
| Classical agreement | ECDH over NIST P-256; client key is ephemeral, server key is provided by the service |
| Peer signatures | ML-DSA-87, FIPS 204; both roles sign the same transcript with role-separated messages |
| Transcript hash | SHA-512, 64-byte result |
| CS-11 key combiner | The exact HMAC-SHA-512 extract/expand procedure in Section 5; research composition, not represented as proven RFC 5869 HKDF conformance |
| Record AEAD | AES-256-GCM-SIV, RFC 8452, 32-byte key, 12-byte nonce, 16-byte tag |
| Outer record commitment | HMAC-SHA-512 truncated to 32 bytes; key derivation in Section 6.1 and exact encoding in Section 6; commitment security is unproved |
| Integers | Unsigned fields are big-endian unless stated otherwise |
| Text | UTF-8; identity text MUST be Unicode NFC and 1–512 encoded bytes |

The .NET 10 ML-KEM/ML-DSA surface is evaluation-purpose in the target source and is not a FIPS-validated module. Implementations MUST fail closed if the required algorithm/provider is unavailable and MUST NOT downgrade within CS-11.

## 3. Canonical challenge context

The server creates a context with `AqsCs7HandshakeContext.Create(clientIdentity, serverIdentity, epoch, lifetime)` and MUST register it with `IAqsCs7ReplayStore.TryIssue` before sending it. Epoch MUST be nonzero. Lifetime MUST be positive and at most 300 seconds; the implementation default is 120 seconds, and a fractional lifetime is rounded up to whole seconds. The challenge is exactly 32 bytes from the platform CSPRNG. Identity strings MUST each encode to 1–512 UTF-8 bytes in NFC form.

The encoded context is exactly the byte string in the table below. Implementations MUST expose or otherwise provide these exact canonical bytes to the remote peer; `AqsCs7HandshakeContext.Export()` returns the canonical byte representation in this implementation.

| Field | Size | Encoding |
| --- | ---: | --- |
| Magic | 4 | ASCII `AQS7` |
| Context version | 1 | `0x01` |
| Epoch | 8 | uint64 big-endian, nonzero |
| Issued-at Unix seconds | 8 | int64 big-endian |
| Expires-at Unix seconds | 8 | int64 big-endian; after issue and no more than 300 seconds later |
| Challenge | 32 | Fresh random bytes |
| Client identity byte length | 2 | uint16 big-endian |
| Server identity byte length | 2 | uint16 big-endian |
| Client identity | variable | NFC UTF-8, 1–512 bytes |
| Server identity | variable | NFC UTF-8, 1–512 bytes |

Parsers MUST reject unknown versions, invalid UTF-8, non-NFC identity strings, invalid time/epoch/lengths, noncanonical encodings, and trailing bytes. Server acceptance MUST enforce expiry, exact expected context equality, and atomic one-time challenge consumption in a durable shared store. The acceptance window, in server Unix seconds `now`, is `issuedAt − 30 ≤ now < expiresAt`. The 30-second lower slack tolerates bounded clock skew between issuing and accepting replicas; it does not extend expiry. `TryConsume` MUST atomically confirm that the exact context was issued, is unexpired and unconsumed, and then mark its challenge consumed. A challenge is globally one-use, even when it is presented with altered context fields. The repository only supplies the `IAqsCs7ReplayStore` interface and an in-memory test double.

## 4. Client offer and transcript

The CS-11 client offer is:

`ASCII("AQH11") || 0x01 || 0x0B || uint16_be(p256SpkiLength) || uint16_be(kemCiphertextLength) || clientP256Spki || mlKem1024Ciphertext`

The server ML-KEM-1024 and ML-DSA-87 SubjectPublicKeyInfo encodings MUST each be 64–8192 bytes. The server P-256 SPKI and the offered client P-256 SPKI MUST each be 32–512 bytes and parse as P-256 public keys. The ciphertext length MUST equal the FIPS 203 ML-KEM-1024 ciphertext length. Total length MUST equal the header plus both fields; suite identifiers other than `0x0B` MUST be rejected.

The transcript is SHA-512 of the following byte sequence:

`ASCII("AQS-CS-11 transcript ML-KEM-1024 P-256 ML-DSA-87 v1") || L(context) || context || L(serverKemSpki) || serverKemSpki || L(serverP256Spki) || serverP256Spki || L(offer) || offer`

where each `L(x)` is `uint32_be(byte_length(x))`. The server key SPKIs MUST be the exact public keys corresponding to the private keys used for decapsulation, ECDH, and server authentication. The whole offer and canonical context are transcript-bound.

## 5. Key derivation and confirmation

Let `SS_KEM` be the 32-byte ML-KEM-1024 shared secret and `SS_ECDH` the 32-byte P-256 shared secret. Build:

`IKM = DOMAIN || uint32_be(32) || SS_KEM || uint32_be(32) || SS_ECDH`

where `DOMAIN` is the transcript domain string in Section 4. Derive `PRK = HMAC-SHA-512(key=transcriptHash, data=IKM)`. For each label below, derive a 32-byte key as the first 32 bytes of:

`HMAC-SHA-512(PRK, ASCII("AQS-CS-11 " || label) || uint64_be(epoch) || 0x01)`

Labels are `client-to-server`, `server-to-client`, `client-confirm`, and `server-confirm`. Implementations MUST clear temporary IKM, PRK, component shared-secret buffers, and temporary expansion output where the runtime permits.

The server signs `ASCII("AQS-CS-11 server authentication ML-DSA-87 v1") || transcriptHash`. After verifying that signature under the externally trusted server ML-DSA-87 key, the client signs `ASCII("AQS-CS-11 client authentication ML-DSA-87 v1") || transcriptHash`. Client and server confirmations are the first 32 bytes of HMAC-SHA-512 under their respective confirmation key over the corresponding role-specific signature message. Each peer MUST verify the other role's confirmation before using the session.

Trust binding from identity strings to signature and KEM keys is not implemented here; the caller MUST perform that authorization through its PKI or equivalent trust service.

### 5.1 Handshake state machine and failure behavior

| Step | Actor | Precondition | Action | On any failure |
| --- | --- | --- | --- | --- |
| 1 | Server | — | Create context; `TryIssue`; send context bytes and server SPKIs | Do not send the context |
| 2 | Client | Trusted server ML-DSA-87 SPKI pinned out of band | `StartClient`: validate ML-KEM-1024/P-256/ML-DSA-87 encodings, encapsulate, run ECDH, build offer and transcript, derive keys; send offer | Throw; no offer |
| 3 | Server | Offer received | `CreateServerSignature` over the transcript; send signature | Throw; no signature |
| 4 | Client | State *started*; server not yet authenticated | Verify server signature; mark *server-authenticated*; send `ProtocolContext`, client signature, and client confirmation | Throw; remain unauthenticated; a second call throws |
| 5 | Server | Context acceptable at `now` | Validate all keys and the offer; compare SPKIs and context in constant time; verify client signature; decapsulate; run ECDH; derive; verify client confirmation in constant time; **then** `TryConsume`; send server confirmation | Throw; no session and no server confirmation. A failed signature or confirmation check does not consume the challenge |
| 6 | Client | *server-authenticated* | `Complete`: verify server confirmation in constant time; return session; dispose handshake secrets | Throw; no session |

Transitions are one-way. No step offers a lower suite, a retry with different parameters, or a fallback profile. Failure messages are local exceptions and are not a wire format. Callers MUST NOT transmit distinguishing error detail to the peer.

## 6. Record envelope and ordered frame

The inner record header is:

`ASCII("AQSC") || 0x01 || 0x00 || 0x0B || uint64_be(epoch) || uint16_be(keyIdLength) || keyIdUtf8 || nonce12 || transcriptHash64`

`keyIdUtf8` MUST be valid UTF-8 and 1–128 bytes. The nonce is 12 random bytes. The exact transcript hash MUST match the completed session. The inner body is:

`AES-256-GCM-SIV ciphertext || 16-byte AEAD tag || 32-byte commitment tag`

The implementation constructs the AES-256-GCM-SIV associated data in three layers. First, `frameAad = ASCII("AQF4") || uint64_be(sequence) || uint32_be(userAadLength) || userAad`. Second, `envelopeAad = innerHeader || uint64_be(frameAadLength) || frameAad`. Third, `recordAad = ASCII("AQS-CS-11") || transcriptHash64 || uint64_be(epoch) || uint64_be(envelopeAadLength) || envelopeAad`. AES-256-GCM-SIV uses `recordAad`; the commitment tag below covers the same `recordAad`. For this implementation, plaintext MUST be at most 16,777,216 bytes (16 MiB) and user application AAD MUST be at most 65,520 bytes. The maximum framed record length is 16 MiB + 281 bytes. Implementations MUST reject larger values before allocating record-sized buffers.

The commitment tag is the first 32 bytes of HMAC-SHA-512 under the commitment key from Section 6.1 over:

`ASCII("AQS-CS-11 envelope commitment v1") || nonce12 || uint64_be(aadLength) || aad || uint64_be(aeadBodyLength) || aeadBody`

where `aad` is exactly `recordAad` defined above; `aeadBody` is ciphertext plus the 16-byte AEAD tag. This added tag is not a proven CMT-4 guarantee.

The session frame is `ASCII("AQF4") || uint64_be(sequence) || innerRecord`. Sequence begins at zero independently in each direction, is authenticated through AAD, advances only after a successful record operation, and MUST NOT wrap. Replays, gaps, wrong direction, altered sequence, wrong profile/key ID/epoch/transcript, or authentication failure MUST fail closed and MUST NOT release plaintext. The receiver checks the commitment tag before AES-256-GCM-SIV decryption, and a failed open zeroes the destination buffer.

### 6.1 Record key derivation

The sender uses its directional traffic key: `client-to-server` for the client and `server-to-client` for the server. The receiver uses the opposite one. For a traffic key `TK` (32 bytes), the transcript hash `TH` (64 bytes), and the session epoch:

`PRK_rec = HMAC-SHA-512(key = TH, data = TK)`

`AEAD_KEY = first32( HMAC-SHA-512(PRK_rec, ASCII("AQS-CS-11 record key AES-256-GCM-SIV") || uint64_be(epoch) || 0x01) )`

`COMMIT_KEY = first32( HMAC-SHA-512(PRK_rec, ASCII("AQS-CS-11 envelope commitment HMAC-SHA-512") || uint64_be(epoch) || 0x01) )`

The same `AEAD_KEY` and `COMMIT_KEY` protect every record in one direction of a session. Per-record uniqueness comes from the random 96-bit nonce and the authenticated sequence number, not from per-record keys. Implementations MUST clear `PRK_rec`, both keys, and temporary AAD buffers after each record operation where the runtime permits.

### 6.2 Usage limits

- Sequence numbers MUST NOT wrap. After record 2^64 − 1 the direction is exhausted, and a new handshake is REQUIRED.
- Each record is at most 16 MiB of plaintext, with at most 65,520 bytes of user AAD.
- This version enforces no per-key record-count or byte-count cap below the sequence limit. Random-nonce AES-256-GCM-SIV has finite usage bounds (RFC 8452, Section 9 and its cited analysis). Deployments MUST re-handshake well inside the bound selected by their own analysis. AQS-CS-12 ([AQS-CS-12-Specification.md](AQS-CS-12-Specification.md)) closes this item with a 2^16-record ratchet per key.

## 7. Migration and compatibility

New sessions SHOULD use the `AqsSessionBootstrap` default. It was CS-15 when this paragraph was written; since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`. CS-11 remains available only through its explicit four-argument entry point. CS-11 offers and records MUST NOT be silently downgraded or upgraded. Historical records MUST be processed only by their identified legacy profile and authorized historical key/session context, then re-encrypted inside a current-profile session. This library does not automatically migrate stored data, issue enterprise certificates, inventory customer systems, or enforce customer retention/deadline policy.

## 8. Known limits and adoption gates

This profile has no independent proof for the combiner, handshake composition, record commitment, multi-user bounds, or side-channel behavior. It has no broad platform/provider qualification. The Section 9 vectors come from an independent implementation of this specification, but they were produced by the same research effort; they are not third-party interoperability results.

**Parameter rationale.** CS-11 selects ML-KEM-1024 and ML-DSA-87, the highest FIPS 203/204 parameter sets, following CIRG's November 30, 2026 recommendation that adopters of the NIST standards "choose the highest security level each application can support." CIRG reports that the newly found quantum attack on module lattices is asymptotic in the ring degree *n*. ML-KEM and ML-DSA keep *n* = 256 fixed and raise security through the module rank *k*. CIRG estimates the attack's cost against even the smallest parameter sets as far beyond 2^1000 quantum operations. NIST IR 8547 names ML-KEM-768 as its default balance and permits higher parameter sets. Selecting 1024 therefore conforms to both documents; it is not a deviation that needs special justification. The costs are measured, not assumed. The ML-KEM-1024 ciphertext is 1,568 bytes (768: 1,088), the ML-DSA-87 signature is 4,627 bytes, and the full mutual handshake took about 5 ms on the reference host ([AQS-Benchmark-Results.md](AQS-Benchmark-Results.md)). An adopter still has to confirm that its packet, latency, and device constraints can carry these sizes. That is what "can support" means.

**Foundation diversity gap.** Both post-quantum components rest on module lattices. P-256 hedges only against a classical failure of ML-KEM. CIRG also encourages hybrids across different mathematical foundations. CS-11 does not meet that recommendation for its KEM or its signatures; [AQS-CS-12-Specification.md](AQS-CS-12-Specification.md) Section 8 records the candidates and why they are not yet shipped.

Before production adoption, obtain independent cryptographic review; complete exact SP 800-56C/SP 800-227 analysis; produce independently reproduced vectors; qualify target platforms/providers; implement durable replay storage and identity trust; assess firmware/root-of-trust and deployment inventory; and meet applicable NIST/NSA/customer requirements. No score or profile name substitutes for those gates.

## 9. Test vectors

[vectors/aqs-cs11-v1.1.json](vectors/aqs-cs11-v1.1.json) was generated by [tools/aqs_cs11_reference.py](../tools/aqs_cs11_reference.py), a Python implementation that uses only the standard library. It was written from this specification and RFC 8452, without calling or porting AQS code. Its AES-256 S-box is computed, not tabulated, and its AES-256-GCM-SIV passes the RFC 8452 POLYVAL example and the RFC 8452 AES-256-GCM-SIV known-answer vector before it emits anything. Regenerate the file with `python -I tools/aqs_cs11_reference.py --out docs/vectors/aqs-cs11-v1.1.json`.

The vectors fix the outputs of the randomized or non-stdlib operations (ML-KEM-1024 ciphertext and shared secret, P-256 shared secret, SPKI bytes) as synthetic inputs. Every byte derived from them is checked: canonical context, offer, transcript, all four handshake keys, both confirmations, the server signature message digest, both record keys, the record AAD, the AEAD body, the commitment tag, and a complete sequence-0 client-to-server frame.

The validation group "AQS-CS-11 implementation matches independent spec-derived reference vectors" asserts every value against the .NET implementation. A real CS-11 receiving session must open the reference frame and reject replay, nine single-byte mutations spread across the frame, the wrong application AAD, and the wrong key ID. On each rejection the output buffer must be all zero. The vectors matched on their first run, which is evidence that Sections 3–6 specify the implemented wire format exactly.

## References

- [CIRG lattice assessment](https://cirg.org/statements/1/)
- [NSA December 2026 transition guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
- [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452)
