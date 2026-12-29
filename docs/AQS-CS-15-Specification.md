# AQS-CS-15 Profile Specification

**Document ID:** AQS-SPEC-CS15-001  
**Version:** 1.0 (2026-12-24)  
**Status:** Normative research profile for the repository implementation, frozen at the current wire format and algorithm definition. This is not an RFC, NIST standard, FIPS validation, CNSA 2.0 approval, or production certification. Any wire or algorithm change requires a new profile version and new test vectors.  
**Base:** [AQS-SPEC-CS14-001 v1.0](AQS-CS-14-Specification.md). Its ephemeral handshake, session, record, key-update, ratchet, exporter, and commitment rules apply with CS-15 identifiers. CS-15 adds a continuity chain as a fourth combiner input and the offer fields that carry it.  
**Target implementation:** `System.Aqs.Cipher` (`AqsCs15*` types; `AqsSessionBootstrap.StartClient`), .NET 10   `AqsSessionBootstrap.DefaultNewSessionProfile` was `"AQS-CS-15"` when this version was frozen. Since [CS-17](AQS-CS-17-Specification.md) it is `"AQS-CS-17"`, and CS-15 handshakes start through `AqsCs15ClientHandshake.Start` (same arguments, wire format unchanged).
**Security claims:** none beyond the targeted properties in Section 2. There is no formal proof, no certification, and no AI/AGI-resistance guarantee. Section 2.1 states exactly what is and is not claimed relative to ML-KEM-1024.

The key words MUST, MUST NOT, REQUIRED, SHOULD, and MAY are normative.

## 1. Purpose

CS-14 reached construction-level parity with ML-KEM-1024 for key agreement: ephemeral hybrid key exchange, a standard HKDF-SHA-512 combiner, and forward secrecy. It was stronger than ML-KEM-1024 alone only where an operator could provision and manage an external PSK.

CS-15 targets the one structural property a KEM cannot have. **ML-KEM is stateless by construction.** Each encapsulation is an independent, memoryless event whose secrecy rests entirely on Module-LWE at that moment; no parameter set changes this, because a KEM has nowhere to keep anything between calls. A protocol above the KEM can be stateful. CS-15 therefore keeps a 32-byte **continuity chain** per identity pair and mixes it into the combiner, so that secrecy accumulates across handshakes instead of being re-established from scratch each time.

The effect is the assumption independence that a second, structurally different KEM would provide, obtained instead from a symmetric secret the pair already generated. CS-15 introduces no new primitive and no new mathematics: the chain is produced and consumed by HKDF-SHA-512 and HMAC-SHA-512, both already in the profile.

## 2. Targeted properties

In addition to CS-14's properties (P1-P13), CS-15 targets:

- **P14 Cross-session entropy accumulation.** For handshake n >= 2 between a pair, the session keys depend on a secret derived from handshake n-1, which depends on n-2, and so on back to first contact. An attacker must defeat every link, not any single one.
- **P15 Chain forward secrecy.** Each side erases a chain value when it advances past it (one previous value is retained only for the recovery in Section 5.4). Reading a current chain value MUST NOT expose the keys of sessions already closed.
- **P16 Cross-session self-healing.** The next chain value is derived from the handshake PRK, which depends on that handshake's ephemeral ML-KEM and ECDH secrets. An attacker who learns a chain value but does not observe the ephemeral secrets of a later handshake permanently loses the chain. A static external PSK, once stolen, never recovers; a chain does.
- **P17 Continuity is fail-closed.** Continuity MUST NOT be silently dropped. A peer holding a chain for an identity pair MUST reject an offer for that pair that carries none, and a peer holding none MUST reject an offer that claims one.
- **P18 Chain possession proof.** An offer that names a chain MUST carry a binder that proves the sender holds the chain secret and that is bound to that offer's ephemeral keys and PSK mode, so it cannot be replayed onto another offer.

### 2.1 Relation to ML-KEM-1024 alone

For handshake n >= 2 on an established chain, CS-15 keys are secure if **any one** of these holds:

| Attacker capability | ML-KEM-1024 alone | CS-14 | CS-15 (chain established) |
| --- | --- | --- | --- |
| Quantum, ML-KEM unbroken | secure | secure | secure |
| Classical, ML-KEM broken | broken | secure (P-256) | secure (P-256, and the chain) |
| Quantum, ML-KEM broken, no endpoint access | broken | broken (no PSK) | **secure** |
| Quantum, ML-KEM broken, chain state read from an endpoint | broken | broken | broken for sessions while the attacker holds it; recovers at the first unobserved handshake (P16) |
| Long-term key theft after the fact | n/a | secure | secure |

The third row is the advantage this profile exists for, and it is available without provisioning anything: the chain self-bootstraps on first contact. The cost is that it is only as good as the protection of the stored chain, and that first contact itself is exactly CS-14 (trust on first use).

**What is not claimed.** The third row rests on the standard argument that a concatenation combiner is secure if any input is, instantiated here with HMAC-SHA-512 as a PRF. That argument has not been proved or independently reviewed for this construction. ML-KEM-1024's years of public analysis, standard status, and validated implementations remain unmatched, and no code change can supply them. The assurance score stays AAMS 5/10.

## 3. Continuity chain

### 3.1 State

Each side stores, per identity pair:

| Field | Size | Meaning |
| --- | --- | --- |
| `chainId` | 16 bytes | Identifier of the pair's chain (Section 3.2) |
| `index` | uint64 | Number of handshakes that have contributed; 0 before first contact |
| `current` | 32 bytes | Chain secret at `index`; all-zero before first contact |
| `previous` | 32 bytes | The value consumed at `index - 1`, retained for Section 5.4 |

The stored secrets MUST be protected like a private key: they are the input that survives a break of ML-KEM and P-256. The serialized form is `"AQSCHN15" || 0x01 || uint8 flags || chainId || uint64 index || current || previous` (98 bytes), and it MUST be stored encrypted at rest. Import MUST reject state whose `chainId` does not match the identity pair it is loaded for, and whose `flags` and `index` disagree about whether a chain exists.

### 3.2 Chain identifier

```
chainId = SHA-256("AQS-CS-15 chain id v1" || L(serverMldsaSpki) || serverMldsaSpki
                                           || L(clientMldsaSpki) || clientMldsaSpki)[0..16]
```

`L(x)` is the 4-byte big-endian length of `x`. The identifier is derived, not negotiated, so the two sides agree without exchanging it.

### 3.3 Binder

An offer naming a chain MUST carry:

```
binder = HMAC-SHA-512(chain, "AQS-CS-15 chain binder v1" || chainId || uint64 index
                             || L(ek) || ek || L(p256) || p256
                             || uint8 pskMode || L(pskId) || pskId)[0..32]
```

`pskMode` is 0 when no PSK is used and 1 otherwise. Because the binder covers this offer's ephemeral public keys, a captured binder is useless with any other offer.

## 4. Handshake

### 4.1 Messages

Identical to CS-14 except for the offer, which gains a chain flag, a chain index, and the binder:

```
offer  = "AQH15" || 0x01 || 0x0F || uint16 L(p256) || uint16 L(ek) || uint8 L(pskId)
                 || uint8 chainFlag || uint64 chainIndex
                 || p256 || ek || pskId || binder
share  = "AQR15" || 0x01 || 0x0F || uint16 L(p256) || uint16 L(ct) || p256 || ct
```

`binder` is present (32 bytes) if and only if `chainFlag` is 1. A parser MUST reject an offer where `chainFlag` is neither 0 nor 1, where `chainFlag` and a non-zero `chainIndex` disagree, or whose total length does not match the declared fields. The server response is `share || ML-DSA-87 signature`. Frames are `AQF7`, the profile marker is 15, and the control key identifier is `aqs-cs15-key-update`.

### 4.2 Transcript

```
TH = SHA-512("AQS-CS-15 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity v1"
             || L(ctx) ctx || L(serverMldsaSpki) serverMldsaSpki || L(clientMldsaSpki) clientMldsaSpki
             || L(offer) offer || L(share) share)
```

Because the offer is covered whole, the chain flag, chain index and binder are all bound into every derived key and both signatures.

### 4.3 Chain selection (server)

On receiving an offer, the server MUST resolve the chain input as follows, and MUST abort on any other case:

1. `chainIndex == 0` and no stored chain: the chain input is `0^32` (first contact).
2. `chainIndex == 0` and a stored chain exists: **abort** (P17; stripping attempt).
3. `chainIndex != 0` and no stored chain: **abort** (P17).
4. `chainIndex == stored.index`: candidate is `stored.current`.
5. `chainIndex == stored.index - 1` and a previous value is retained: candidate is `stored.previous` (Section 5.4).
6. Any other index: **abort**.

In cases 4 and 5 the server MUST recompute the binder over the candidate and compare it in constant time, and MUST abort on mismatch. No other candidate may be tried, and a mismatch MUST NOT fall back to case 1.

## 5. Key schedule

### 5.1 Combiner

```
PRK = HMAC-SHA-512(salt = TH, IKM = ss_kem || ss_ecdh || psk || chain)     // 128-byte IKM
```

Each input is 32 bytes. `psk` is `0^32` when no PSK is configured and `chain` is `0^32` at first contact; both modes, the PSK identity and the chain index are bound in TH, so the all-zero placeholders are not ambiguous. This is HKDF-Extract (RFC 5869) in the SP 800-56C two-step form, with concatenation as the combiner.

### 5.2 Expansion

```
key(label, len) = HKDF-Expand(PRK, "AQS-CS-15 " || label || uint64 epoch, len)
```

| Label | Length | Use |
| --- | --- | --- |
| `client-to-server`, `server-to-client` | 32 | Phase-0 traffic keys |
| `client-confirm`, `server-confirm` | 32 | Key confirmation |
| `root` | 64 | RK_0 for key updates |
| `exporter` | 64 | Exporter secret |
| `continuity` | 32 | The next chain value |

### 5.3 Advancing

On a completed handshake each side sets `previous <- the chain value it used`, `current <- continuity`, and `index <- usedIndex + 1`, erasing the value `previous` held before. The new index follows the value consumed rather than each side's own counter; this is what makes the recovery in Section 5.4 converge.

The server advances on `Accept` (client authenticated and key-confirmed) and the client on `Complete` (server confirmation verified). The server therefore never advances after the client.

### 5.4 Desynchronization

Because the server advances first, the only reachable disagreement is the **server one ahead**, when the client never processed the server confirmation. The next offer then names `stored.index - 1`, the server resolves it through case 5, and both sides advance to the same index with the same secret: one handshake restores the pair. A peer MUST NOT accept any larger gap; recovery past that requires re-enrollment under operator control.

## 6. PSK and exporter

Unchanged from CS-14 Sections 5 and 6, with CS-15 labels. The PSK and the chain are independent inputs and may be used together; the chain does not replace a PSK, and a PSK does not remove the need for the chain's fail-closed rules.

## 7. Measured cost (reference host, Windows x64, `DOTNET_TieredCompilation=0`, n = 40)

| Measure | CS-14 | CS-15, no chain | CS-15 with chain |
| --- | --- | --- | --- |
| Full handshake, median | 5.932 ms | 5.605 ms | 5.940 ms |
| Full handshake, minimum | 4.417 ms | - | 4.138 ms |
| Offer bytes | 1671 | 1680 | 1712 |
| Server message bytes | 6297 | 6297 | 6297 |
| Chain state at rest | - | - | 98 bytes |

The chain costs one HMAC-SHA-512 binder, one 32-byte HKDF-Expand, and 41 offer bytes (9 header, 32 binder). The handshake medians differ by less than run-to-run noise; ML-KEM, ECDH and ML-DSA dominate. Record encryption and key updates are unchanged from CS-13.

## 8. Test vectors

[`docs/vectors/aqs-cs15-v1.0.json`](vectors/aqs-cs15-v1.0.json), produced by the independent implementation in [`tools/aqs_cs11_reference.py`](../tools/aqs_cs11_reference.py) (`--cs15`) and checked byte for byte by `AqsCs15Checks.ReferenceVectors`. Three combiner modes are covered: `bootstrap` (no chain, no PSK), `chain`, and `chainpsk`. Each gives the transcript, all expanded keys including `continuity`, both confirmations, the exporter output, and for `chainpsk` a sealed phase-0 frame and a phase-1 key update. The chain identifier and both binders are included. Inputs are fixed synthetic bytes, not real key material.

The CS-11, CS-12, CS-13 and CS-14 vector files are unchanged by this profile.

## 9. Known limits and next gates

1. **No proof.** The combiner argument of Section 2.1 is not proved or independently reviewed for this construction. This is the gate that holds AAMS at 5/10.
2. **First contact is trust on first use.** Handshake 1 has exactly CS-14's security. A pair that never completes a second handshake gains nothing. Operators wanting strength from the first message MUST provision a PSK as well.
3. **The chain is state, with the costs of state.** It must be stored encrypted, backed up in step with the peer, and erased on decommission. Losing it means re-enrollment, which fails closed (Section 4.3) rather than downgrading silently. Stateless clients gain nothing from this profile.
4. **Shared-identity fleets.** The chain is keyed by the identity pair. Replicas sharing one client identity must share the chain store, or each replica must hold a distinct identity. A shared store is a new concurrency and confidentiality surface, and the required locking is not specified here.
5. **Compromise is not detected, only outgrown.** P16 makes an attacker lose the chain, but neither side learns that the chain was read. There is no alarm.
6. **Unchanged open gates from CS-14 and earlier:** durable distributed replay store, certificate and trust lifecycle, cross-platform provider validation (ML-KEM and ML-DSA need OpenSSL 3.5 or later on Linux), FIPS/CNSA/PCI validation, and production approval.
