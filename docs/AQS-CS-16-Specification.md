# AQS-CS-16 Profile Specification

**Document ID:** AQS-SPEC-CS16-001  
**Version:** 1.0 (2026-12-25)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS15-001 v1.0](AQS-CS-15-Specification.md). Its ephemeral handshake, continuity chain, session, record, key-update, ratchet and exporter rules apply with CS-16 identifiers. CS-16 changes the extract step, states the record layer's commitment property normatively, and adds usage caps.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs16*` types; `AqsSessionBootstrap.StartClient`), .NET 10   `AqsSessionBootstrap.DefaultNewSessionProfile` was `"AQS-CS-16"` when this version was frozen. Since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`, and CS-16 handshakes start through `AqsCs16ClientHandshake.Start` (same arguments, wire format unchanged). **CS-16 remains the profile to use when CS-17's third-party dependency is unacceptable:** it uses only the .NET base class library.
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.2 states exactly what is **not** claimed, including relative to AES-256 and ChaCha20-Poly1305.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-15 diversified the combiner's *inputs*. CS-16 reduces what the construction *assumes*, and supplies two properties a bare KEM never provides. Three mechanisms, no new primitive:

| | Gap | Mechanism |
| --- | --- | --- |
| **M1** | HKDF-Extract keys HMAC with the public salt and puts the secret in the message, so the schedule relies on HMAC being a *dual*-PRF — assumed by the TLS 1.3 proofs, never proven | Dual-PRF extract: XOR a salt-keyed and a secret-keyed term, so either position suffices |
| **M2** | ML-KEM's shared secret does not commit to the ciphertext (FIPS 203 dropped Kyber's final hash), and AES-256-GCM-SIV and ChaCha20-Poly1305 are not key-committing | Key-committing record layer, stated normatively and tested: commitment under a key-derived MAC key, verified before decryption |
| **M3** | A KEM hands over 32 bytes and says nothing about how much may be encrypted under them | Enforced per-phase record and byte caps, failing closed |

## 2. Targeted properties

In addition to CS-15's P1–P18:

- **P19 Extract without the dual-PRF assumption.** The handshake PRK MUST remain pseudorandom if HMAC-SHA-512 is a PRF in *either* its key or its message argument.
- **P20 Key commitment.** A record MUST bind to exactly one record key and context. Producing one envelope that opens under two distinct keys MUST require a collision in the commitment MAC.
- **P21 Commitment before decryption.** The commitment tag MUST be verified before any AEAD decryption is attempted, so a wrong key yields no decryption-oracle signal.
- **P22 Bounded key usage.** A direction MUST NOT seal more than a stated number of application records, or application plaintext bytes, under one key phase, and MUST fail closed at the cap.

### 2.1 Relation to ML-KEM-1024, AES-256 and ChaCha20-Poly1305

| Property | ML-KEM-1024 | AES-256-GCM | ChaCha20-Poly1305 | AQS-CS-16 |
| --- | --- | --- | --- | --- |
| Key commitment | not applicable | **no** | **no** | yes (M2) |
| Shared secret binds the ciphertext | **no** (FIPS 203) | n/a | n/a | yes, via the transcript |
| Stated usage limits | **no** | per RFC/BCP, not enforced by the primitive | same | enforced (M3) |
| Forward secrecy | n/a (bare KEM) | n/a | n/a | yes (CS-14) |
| Secrecy accumulates across sessions | **no** (stateless) | n/a | n/a | yes (CS-15) |
| Extract free of the dual-PRF assumption | n/a | n/a | n/a | yes (M1) |

### 2.2 What is **not** claimed

This section is normative for how the profile may be described.

1. **No strength advantage over AES-256 or ChaCha20-Poly1305.** CS-16's record layer *is* AES-256-GCM-SIV. It cannot be stronger than what it is built from. The table above lists properties those AEADs do not offer; it is not a strength comparison, and none of it means AQS encrypts "more securely".
2. **No new cipher mathematics.** M1, M2 and M3 are compositions of HMAC-SHA-512, HMAC-SHA-256, SHA-512 and AES-256-GCM-SIV. Nothing here invents a primitive. A newly invented primitive would have no cryptanalytic history and would *lower* assurance, not raise it; that is why this program refuses to write one.
3. **No AGI or superintelligence resistance.** No construction can be shown to resist an unspecified future adversary. What is true and much weaker: CS-16's symmetric layer rests on AES-256 and SHA-2/HMAC, whose best known quantum speedups are generic, and CS-16 is designed so no single assumption failure is fatal.
4. **M1's combiner argument is heuristic.** XOR is the textbook OR-combiner for PRFs, but the two terms here read the same transcript hash and the same IKM, so they are not independent. An adversary controls neither, because the transcript commits to both peers' ephemeral keys. This is an open review gate, not a theorem.
5. **M2 is tested as a binding property, not as a broken exploit.** The tests show a record binds its key and context; they do not construct an invisible-salamanders multi-key collision.
6. **Lattice monoculture is unresolved.** See Section 7.

## 3. Wire format

Unchanged from CS-15 except the identifiers: `AQH16`/`AQR16` messages with suite byte `0x10`, profile marker 16, `AQF8` frames, control key ID `aqs-cs16-key-update`, chain state magic `AQSCHN16`. The offer, server share, frame header, record envelope and chain binder keep CS-15's layouts and field order. M1, M2 and M3 change no bytes on the wire.

Transcript domain:

```
TH = SHA-512("AQS-CS-16 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract v1"
             || L(ctx) ctx || L(serverMldsaSpki) serverMldsaSpki || L(clientMldsaSpki) clientMldsaSpki
             || L(offer) offer || L(share) share)
```

## 4. M1: dual-PRF extract

```
IKM        = ss_kem || ss_ecdh || psk || chain                                    // 4 x 32 = 128 bytes
PRK_salt   = HMAC-SHA-512(key = TH,  msg = IKM)                                   // RFC 5869 / SP 800-56C
PRK_secret = HMAC-SHA-512(key = IKM, msg = "AQS-CS-16 dual extract v1" || TH)      // secret in the key slot
PRK        = PRK_salt XOR PRK_secret                                              // 64 bytes
```

`psk` is `0^32` when no PSK is configured and `chain` is `0^32` before first contact; both modes, the PSK identity and the chain index are bound in TH. Expansion is unchanged: `HKDF-Expand(PRK, "AQS-CS-16 " || label || uint64 epoch, len)` for `client-to-server`, `server-to-client`, `client-confirm`, `server-confirm` (32 bytes each), `continuity` (32), `root` (64) and `exporter` (64).

`PRK_salt` is retained unchanged so the SP 800-56C term remains present for conformance review. `PRK_secret` needs only the ordinary PRF assumption. An implementation MUST NOT substitute either term alone.

**The record layer's own extract is unchanged** and still single-term (`HMAC(TH, trafficKey)`): M1 is a handshake mechanism. Record keys are already derived from a secret traffic key rather than from a public salt, so the dual-PRF question does not arise there.

## 5. M2: key commitment

The record envelope carries a 32-byte commitment tag after the AEAD body:

```
commitKey = HKDF-Expand(HMAC(TH, trafficKey), "AQS-CS-16 envelope commitment HMAC-SHA-256" || epoch, 32)
tag       = HMAC-SHA-256(commitKey, "AQS-CS-16 envelope commitment v1" || nonce
                                     || uint64 L(recordAad) || recordAad || uint64 L(body) || body)
```

Every variable-length field is length-prefixed, so no two distinct inputs share an encoding. A receiver MUST verify `tag` in constant time **before** calling AEAD decryption, and MUST NOT release plaintext or distinguish failure causes when it does not match.

Because `commitKey` is a deterministic function of the record key, the transcript and the epoch, a record binds all three. This is the construction shape of draft-sullivan-cfrg-raae (a commitment derived from key plus payload context, independent of whether the AEAD itself commits); RFC 9771 supplies the vocabulary. As of this writing no shipping standard mandates a committing AEAD, and neither AES-256-GCM-SIV nor ChaCha20-Poly1305 provides key commitment.

## 6. M3: usage limits

Per direction, per key phase, for **application records only**:

| Cap | Default |
| --- | --- |
| Records | 2^32 |
| Application plaintext bytes | 2^40 (1 TiB) |

A sender MUST check both caps **before** consuming a sequence number, and MUST refuse the record when either would be exceeded. A refusal leaves the session usable: the caller runs a key update, which begins a new phase with fresh budgets. Entering or adopting a phase MUST reset both counters.

**Control records are not capped.** A key-update request or response is the only way out of a spent phase, so capping it would make the session fail *stuck* instead of fail *closed*. Control records are bounded independently, since at most one update may be outstanding, and their bytes are still counted because the phase ends immediately afterwards.

A peer enforces its own sending budget and does not police its peer's. The caps bound this side's key usage; they are not an authentication mechanism.

Rationale: the record cap bounds how many (key, nonce) pairs exist under one phase, and the byte cap keeps a phase far below the 128-bit-block birthday regime of AES-256-GCM-SIV, which is the only sub-256-bit quantity in the profile. The per-generation ratchet (every 2^16 records) already bounds exposure under a single record key; the caps bound the phase. See draft-irtf-cfrg-aead-limits for the general treatment.

## 7. Known limits and next gates

1. **Lattice monoculture is NOT fixed, and is the largest remaining gap.** ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so one advance against MLWE threatens key agreement and authentication together. Anthropic's lattice papers of 2026-11-30 give a quasi-polynomial quantum algorithm for search Module-LWE at fixed rank, with Lean 4 formalizations; it is galactic at standardized parameters (reported to need more than 2^1000 operations there), Cloudflare disputes the quasi-polynomial framing as exponential once the parameters scale as the standards intend, and a reproducibility study reports the quantum route incomplete. It breaks nothing today. It is the right reason to want a second foundation. **SLH-DSA remains unavailable** on the reference host (`SlhDsa.IsSupported` = False) and there is no validated HQC, FrodoKEM or Classic McEliece provider, so public-key diversity stays blocked. An in-house implementation is refused as new primitive math. From handshake 2 onward a continuity chain or a PSK already means a lattice break alone does not yield session keys or let an attacker complete a handshake; **first contact without a PSK remains lattice-only**.
2. **M1 is unproven** (Section 2.2 item 4).
3. **M2 is not a standard.** No shipping standard mandates committing AEAD; this construction follows current CFRG direction but is not a validated one.
4. **M3's defaults are engineering judgment**, not a derived bound from a proof for this exact composition.
5. **Carried over from CS-15 and earlier:** no independent proof or review of the combiner, first contact is trust on first use, the chain is durable state with its storage and backup obligations, compromise is outgrown rather than detected, no durable distributed replay store, no certificate or trust lifecycle, ML-KEM and ML-DSA need OpenSSL 3.5 or later on Linux, and no FIPS/CNSA/PCI validation.

The component assurance score remains **AAMS 5/10**. None of M1, M2 or M3 raises it: level 6 needs an independent game-based analysis with concrete bounds, which repository work cannot supply.

## 8. Measured cost (reference host, Windows x64, `DOTNET_TieredCompilation=0`)

| Measure | CS-15 | CS-16 |
| --- | ---: | ---: |
| Extract step (n = 200,000) | 1.027 µs | 2.054 µs |
| Full handshake, median (n = 40) | 6.383 ms | 6.248 ms |
| Full handshake, minimum | 4.402 ms | 4.238 ms |
| Offer bytes | 1,712 | 1,712 |
| Server message bytes | 6,297 | 6,297 |

M1 exactly doubles the extract, because it is one extra HMAC-SHA-512 and a 64-byte XOR. At about 1 µs absolute, it is invisible against a 6 ms handshake; the two medians differ by less than run-to-run noise. M2 and M3 cost nothing measurable: the commitment tag already existed, and the caps are two integer comparisons per record. The wire format is unchanged.

## 9. Test vectors

[`docs/vectors/aqs-cs16-v1.0.json`](vectors/aqs-cs16-v1.0.json), produced by the independent implementation in [`tools/aqs_cs11_reference.py`](../tools/aqs_cs11_reference.py) (`--cs16`) and checked byte for byte by `AqsCs16Checks`. Covers the three combiner modes (`bootstrap`, `chain`, `chainpsk`), and for M1 publishes **both extract terms separately** as well as the XOR, so a reviewer can verify the composition rather than only its output. The CS-11 through CS-15 vector files are unchanged by this profile.
