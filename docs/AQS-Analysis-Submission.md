# AQS: Submission for Independent Cryptographic Analysis

**Document ID:** AQS-SUB-001  
**Version:** 1.0 (2026-12-25)  
**Submitted for:** AAMS level 6 and above — independent game-based analysis with concrete bounds, and independent protocol analysis.  
**Artifact set:** pinned by [`analysis/aqs-analysis-manifest-v1.0.json`](analysis/aqs-analysis-manifest-v1.0.json). Verify with `python tools/aqs_submission_manifest.py --verify docs/analysis/aqs-analysis-manifest-v1.0.json` before relying on anything here.  
**Status of the subject:** a research library at AAMS 5/10. It holds **no** formal proof, **no** independent review and **no** certification. This document requests the first of those; it is not evidence of any of them.

---

## 0. What is being asked

This repository implements a family of hybrid post-quantum key-establishment and record-protection profiles (AQS-CS-11 through AQS-CS-20). The primitives are standardized; **the composition around them is not**, and no part of it has been analyzed by anyone who did not write it.

The request is specific. Not "is this secure?", but: **do the claims in Section 3 hold, with what concrete bounds, under what assumptions, and where do they fail?** A result showing a claim is false is at least as valuable as one showing it holds, and more welcome than silence.

Four questions matter most, in order:

1. **Does the dual-PRF extract (Section 3.1) do what it is claimed to do?** This is the only place where the construction departs from well-trodden ground, and it is the most likely place for the argument to be wrong.
2. **Is the combiner argument sound for this exact composition** (Section 3.2), in the multi-user setting, with the transcript binding as implemented rather than as idealized?
3. **Does key commitment (Section 3.3) actually give the committing property claimed**, given it is a separate tag rather than a committing AEAD?
4. **Does the continuity chain (Section 3.5) provide the property claimed for it**, or does it merely appear to?

## 1. Scope and non-scope

**In scope:** the key schedule, the combiner, transcript and identity binding, the record layer's key commitment and usage limits, the key-update ratchet, the continuity chain, downgrade resistance across profiles, and the composition of all of these into a session.

**Out of scope, and not claimed:** the security of ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256f, HQC-256, X448, P-256, AES-256-GCM-SIV, SHA-2, SHA-3 or KMAC as primitives. Those are taken as assumptions (Section 4), not as things this work establishes. Side-channel and fault behavior, binary correspondence, and deployment concerns are level 8 and level 10 concerns, listed in Section 7 but not the subject of this request.

**The implementation is not the claim.** The specifications are. Where `src/System.Aqs.Cipher` and a frozen specification disagree, the implementation has a defect; findings of that kind are useful and should be reported, but they are not findings about the construction.

## 2. The construction, in brief

Full byte-level definitions are in the per-profile specifications, which the manifest pins. This section exists so an analyst can orient before reading them.

A handshake establishes a session from several independent secrets, combines them, and derives traffic keys:

```
IKM   = ss_1 ‖ ss_2 ‖ … ‖ psk ‖ chain            (concatenation; see the table below)
TH    = H(domain ‖ len32(ctx) ‖ ctx ‖ len32(srvId) ‖ srvId ‖ len32(cliId) ‖ cliId
            ‖ len32(offer) ‖ offer ‖ len32(share) ‖ share)
PRK   = F(key = TH,  data = IKM,        64, label_a)
    XOR F(key = IKM, data = TH,         64, label_b)                       ← M1, Section 3.1
k_x   = F(key = PRK, data = uint64(epoch), len, "AQS-CS-NN " ‖ x)
```

| Profile family | `H`, `F` | IKM components | IKM bytes |
| --- | --- | --- | ---: |
| CS-11 … CS-15 | SHA-512, HMAC-SHA-512 | ML-KEM-1024, P-256, PSK, chain | 128 |
| CS-16 | SHA-512, HMAC-SHA-512 | as above, with M1 | 128 |
| CS-17, **CS-20** | SHA3-512, KMAC256 | ML-KEM-1024, **HQC-256**, X448, PSK, chain | 184 |
| CS-18, CS-19 | SHA3-512, KMAC256 | ML-KEM-1024, P-256, PSK, chain | 128 |

Authentication is mutual signatures over `SignatureMessage(role, TH)`: ML-DSA-87 alone in CS-11 … CS-18; ML-DSA-87 with ECDSA-P384 as a composite in CS-19; ML-DSA-87 **and** SLH-DSA-SHAKE-256f, both required, in CS-20.

Records use AES-256-GCM-SIV under a fresh random 96-bit nonce, with a separate key-commitment tag, a traffic-key ratchet every 2¹⁶ records, and per-phase usage caps of 2³² records and 2⁴⁰ bytes.

**CS-20 is the profile to analyze if only one can be.** It is the only one in which both key agreement and authentication rest on two unrelated post-quantum problems, so it carries every mechanism the family has.

## 3. The claims

Each claim is stated as the property, the mechanism, and — honestly — the current basis for believing it. Where the basis is "the standard argument, instantiated", that is precisely what needs checking.

### 3.1 Claim M1: the dual-PRF extract

**Property.** `PRK` is pseudorandom if **either** the transcript `TH` **or** the input keying material `IKM` is unpredictable to the adversary, without assuming the underlying function is a dual-PRF.

**Mechanism.** `PRK = F(TH, IKM, 64, label_a) XOR F(IKM, TH, 64, label_b)`, with distinct customization/label strings in the two terms so the XOR cannot collapse when `TH = IKM`.

**Basis.** A heuristic argument: whichever of the two inputs is unpredictable, one term has it in key position. **This is the weakest link in the submission and the first thing to attack.** Specific questions:

- Is "unpredictable in key position in one of two XORed PRF outputs" sufficient, and under what formalization of `F`? HMAC-SHA-512 and KMAC256 are the two instantiations.
- Does the XOR introduce any relation an adversary can exploit — related-key, or cancellation when `TH` and `IKM` are adversarially correlated?
- The labels differ but the *inputs* are swapped, not independent. Is label separation enough?
- Does M1 actually improve on plain `F(TH, IKM)` under standard assumptions, or is it security theater with a cost of one extra PRF call? **A finding that it adds nothing would be valuable and should be reported as such.**

### 3.2 Claim: the combiner

**Property.** Session keys remain secret unless the adversary breaks **every** asymmetric component. For CS-17 and CS-20: Module-LWE (ML-KEM-1024) **and** decoding of random quasi-cyclic codes (HQC-256) **and** X448.

**Mechanism.** Concatenation of shared secrets into `IKM`, extracted under a transcript that binds the encapsulation key, every ciphertext, both identities and the full handshake messages.

**Basis.** The standard argument for concatenation combiners: the extract output stays pseudorandom while any one input secret is unknown. That argument is published for such combiners and SP 800-227 (initial public draft) reflects it. **It has not been instantiated and proved for this construction.** Questions:

- Is the transcript binding sufficient for a *robust* combiner in the sense of the literature, given `ek` and every ciphertext are bound but the KEM public keys enter only through the offer?
- Does the multi-user setting degrade the bound, and by how much?
- CS-20 mixes a standardized KEM with a round-4 candidate (HQC-256). Does any cross-component interaction arise, or is the concatenation genuinely modular?
- The PSK and the continuity chain are IKM components that may be *adversary-influenced* in some flows. Does that break the argument?

### 3.3 Claim M2: key commitment

**Property.** A record cannot be opened under two different keys. There is no key for which a given ciphertext decrypts to a different valid plaintext.

**Mechanism.** Each record generation derives *two* independent 32-byte keys from the traffic key: an AEAD key and a commitment key. The commitment tag is

```
tag = F(key = k_commit, nonce ‖ uint64(|aad|) ‖ aad ‖ uint64(|body|) ‖ body)   truncated to 32 bytes
```

where `body` is the AES-256-GCM-SIV output **including its own 16-byte tag**, and `aad` binds the transcript hash, the key epoch and the application AAD. The tag is compared in constant time and **the AEAD is not invoked at all unless it matches**.

**Basis.** Construction-level reasoning only. Questions:

- Does a separate MAC-style commitment tag give full key commitment (CMT-4), or only a weaker variant, and is the tag computed over enough of the context?
- AES-GCM-SIV is not a committing AEAD. Does bolting commitment alongside it compose, or does the pairing admit an attack that neither has alone?
- Is "verify the tag first" sufficient, or does the ordering leak?

### 3.4 Claim M3: usage limits

**Property.** Per key phase, no more than 2³² records and 2⁴⁰ plaintext bytes, enforced fail-closed, bounding the number of (key, nonce) pairs per phase.

**Mechanism.** Counters checked before the sequence number is consumed. **Application records only** — key-update control records are deliberately uncapped, because capping the record that ends a spent phase would make a session fail *stuck* rather than fail *closed*.

**The nonce is random, and this is the detail that matters here.** Each record draws a fresh 96-bit nonce from the system CSPRNG; it is *not* derived from the sequence number. So the caps bound a birthday problem, not a counter. Two mechanisms interact with it:

- The traffic key ratchets every `RatchetIntervalRecords = 2¹⁶` records, so a phase of 2³² records spans up to 2¹⁶ generations and **no single AEAD key sees more than 2¹⁶ random nonces**, not 2³².
- AES-256-GCM-SIV is nonce-misuse-resistant, so a repeat leaks only equality of plaintexts under that key, not the key.

**Basis.** The caps follow draft-irtf-cfrg-aead-limits reasoning for AES-GCM-SIV. Questions:

- Given random nonces and a per-key count of 2¹⁶, what is the actual concrete advantage, and are the caps therefore conservative, right, or beside the point?
- Is a random 96-bit nonce the right choice at all here, versus a sequence-derived one that would make repeats impossible within a key? The random choice was made so that nonce construction need not be trusted across implementations — is that trade justified?
- Are these the right numbers for GCM-SIV specifically, given its nonce-misuse-resistant structure, and with the ratchet interacting?
- Does exempting control records from the cap create an exploitable asymmetry? The argument that only one update may be outstanding bounds them — is that bound actually enforced?

### 3.5 Claim: the continuity chain

**Property.** An adversary must record and break an *uninterrupted sequence* of handshakes, in order, rather than any single one. A gap in the recording makes later sessions unrecoverable.

**Mechanism.** Each completed handshake derives `chain_next` from the key schedule; the next handshake binds it through a binder `F(chain, chainId ‖ index ‖ ek ‖ classicalPk ‖ pskId)` and feeds `chain` into `IKM`. The chain advances only on a *completed* handshake.

**Basis.** Construction-level reasoning. This mechanism received independent external support — item 9 of the Ericsson submission to the NIST KEM-guidance workshop describes exactly this — but **support for the idea is not analysis of this instantiation.** Questions:

- Does the chain actually deliver the sequential property, or can an adversary who compromises one chain value at any point recover forward and backward?
- What is the recovery behavior after state loss, and does the "advance only on completion" rule hold under concurrency?
- Is the binder binding the right things? It covers the chain identifier, the index, every ephemeral public key the profile uses (including HQC's, in the profiles that have one) and the PSK identity — but not the full offer, and necessarily not the transcript, since the binder is *inside* the offer that the transcript commits to. Is that ordering sound?
- The binder is sent in the clear and verified by the server. What does an adversary who observes a sequence of binders learn about the chain, and can one be forged or replayed at a different index?

### 3.6 Claim: authentication and binding

**Property.** Mutual authentication; a session binds to both peers' complete identities; no profile downgrade is possible; key confirmation is sound; replay is prevented within the issued-context window.

**Mechanism.** Signatures over the transcript; profile markers refused across profiles in both directions; identities bound into `TH`; for CS-20, an identity is a *pair* of public keys and a single-signature identity does not parse. CS-19 and CS-20 require **both** signatures to verify.

**Questions.** Is the transcript binding complete — is there any handshake field an adversary can vary without changing `TH`? Is the signature message domain-separated adequately between roles? For CS-20, is requiring two signatures over the *same* message sound, or does signing identical content under two schemes create an issue?

### 3.7 Claim: key update and ratchet

**Property.** A key update heals a compromised phase: a fresh ML-KEM encapsulation enters the new root, so an adversary who learned phase *n* keys does not get phase *n+1*.

**Mechanism.** `root' = F(UT, root ‖ ss)` where `UT = H(label ‖ TH ‖ phase ‖ ek ‖ ct)`, plus a per-generation traffic-key ratchet within a phase.

**Questions.** Is the healing property real given `root` is an input to its own successor? Does the within-phase ratchet provide forward secrecy at the granularity claimed? Is the phase transition atomic against an adversary who replays across the boundary?

## 4. Assumptions granted

An analysis may assume, without re-establishing: ML-KEM-1024 is IND-CCA2 secure (FIPS 203); ML-DSA-87 is EUF-CMA secure (FIPS 204); SLH-DSA-SHAKE-256f is EUF-CMA secure (FIPS 205); HQC-256 is IND-CCA2 secure as submitted to NIST round 4; X448 satisfies the gap Diffie-Hellman assumption (RFC 7748); AES-256-GCM-SIV is a nonce-misuse-resistant AEAD (RFC 8452); SHA-512, SHA3-512, HMAC-SHA-512 and KMAC256 behave as collision-resistant hashes and PRFs as appropriate (FIPS 180-4, FIPS 202, SP 800-185).

**Note the shared dependence.** Keccak appears inside SLH-DSA, inside the CS-17/18/19/20 key schedules, and inside ML-KEM and ML-DSA. The claimed independence between the signature schemes in CS-20 is at the level of *hard problems*, not *primitives*. If this materially affects a bound, that is a finding worth stating.

## 5. What has already been established, and by what means

So that effort is not duplicated:

- **Levels 1–5 of the internal AAMS rubric.** Documented scope and claims; a 55-group validation suite; frozen per-profile specifications; recorded component standards and parameter rationale; a component inventory and migration map. See the technical guide.
- **Byte-exact agreement with a second implementation.** Every profile's vectors come from `tools/aqs_cs11_reference.py`, written only from the specifications, with its own Keccak, cSHAKE and KMAC checked against FIPS 202 and SP 800-185 sample 4. The .NET implementation reproduces them byte for byte.
- **Algorithm self-tests.** `AqsCertificationService` runs FIPS 140-3 style known-answer and pairwise-consistency tests. **This is not a validation and the service says so.**
- **Negative behavior under test.** Downgrade refusal across every profile pair, replay refusal, key-substitution refusal, corrupted-signature refusal for each half of CS-19's and CS-20's dual signatures, truncated-response refusal, ratchet boundary, usage-limit fail-closed, and fail-closed behavior when a provider is absent.

None of this is a proof of anything in Section 3.

## 6. Reproducing the artifact set

```
python tools/aqs_submission_manifest.py --verify docs/analysis/aqs-analysis-manifest-v1.0.json
dotnet run --project tests/System.Aqs.Cipher.Tests -c Release          # 55 groups
python tools/aqs_cs11_reference.py --cs20 --out /tmp/cs20.json         # regenerate a vector set
```

On Linux, `tools/Setup-LinuxOpenSsl35.sh` then `tools/Run-LinuxValidation.sh` runs all 55 groups including SLH-DSA; without OpenSSL 3.5 the provider-dependent groups skip.

## 7. Known open gaps, declared up front

| Gate | State |
| ---: | --- |
| 6 — game-based analysis, concrete bounds | **Open. This document requests it.** |
| 7 — independent protocol analysis | **Open. Also requested.** |
| 8 — binary correspondence, constant-time, side channels, fault handling | Open; no independent assessment. Not requested here, but findings are welcome. |
| 9 — independent cryptanalysis with an effort ledger | Open; no campaign has been run. |
| 10 — external scrutiny, interoperability, certification | Open; no CMVP validation, no CNSA 2.0 approval, no second independent implementation of any profile, so interoperability is untested by construction. |

Further limits the submitter is aware of and is not asking to have rediscovered: CS-17 and CS-20 depend on BouncyCastle, which is not FIPS-validated, and on HQC, which is pre-standard, so their wire formats will change; CS-19 depends on an evaluation-only .NET API; CS-20 costs roughly 203 ms and 100 KB per handshake and needs a platform SLH-DSA backend most hosts lack; no profile makes any claim of superiority over AES-256 or ChaCha20-Poly1305 on primitive strength; and no resistance to future AI or AGI capability is claimed anywhere.

## 8. Disclosure

Findings may be published without restriction, including before the submitter has responded. There is no embargo request, no NDA and no vendor approval step. If a finding invalidates a claim in Section 3, the preferred outcome is that the claim is withdrawn from the specifications and the technical guide, and the finding is cited there — not that it is softened.

The submitter's own prior self-assessment, including every "what is not claimed" section, should be treated as the subject of analysis rather than as a constraint on it.
