# AQS local benchmark record

**Run date:** 2026-12-23; rounds 13 and 14 on 2026-12-24  
**Scope:** AQS-CS-8 GHASH/POLYVAL kernel; AQS-CS-9 AES-GCM-SIV CTR kernel; AQS-CS-11 end-to-end handshake and records; optimization round 12 (PCLMULQDQ POLYVAL); CS-11 vs CS-12 handshake and record comparison; optimization round 13 (HMAC-SHA-256 commitment, vectorized CTR XOR) and CS-12 vs CS-13 records and key update  
**Use:** Preliminary local implementation measurements; not release benchmarks, security evidence, or production throughput claims

## Host and build

| Item | Recorded value |
| --- | --- |
| CPU | Intel Core Ultra 7 265KF |
| Logical processors | 20 |
| OS | Windows 10.0.26300, x64 |
| .NET project target | `net10.0` |
| .NET SDK selected by `dotnet` | 11.0.101 |
| Configuration | Release |
| GPU | Not used by these benchmarks |
| Test project | `tests/System.Aqs.Cipher.Tests/System.Aqs.Cipher.Tests.csproj` |

WMI inventory access was denied in this session; CPU model was read from the local processor-name registry value. No CPU power policy, effective frequency, thermal state, or benchmark binary hash was captured.

## Results

### AQS-CS-8 GHASH/POLYVAL scalar kernel

The test code ran 50,000 field-block operations through the new two-`ulong` scalar kernel and the retained byte-wise reference routine.

| Implementation | Elapsed time |
| --- | ---: |
| Scalar kernel | 22.19 ms |
| Byte-wise reference | 62.92 ms |
| Observed ratio | 2.84× lower elapsed time for scalar in this run |

Both routines were warmed by the preceding 1,024-case deterministic differential test in the same process. The benchmark uses fixed H and block values while the chaining state is mutated by each iteration. It measures only this field-block routine, not full POLYVAL over messages, AES-GCM-SIV, record framing, or handshake throughput.

### AQS-CS-9 AES-GCM-SIV CTR kernel

Each row processed 16 MiB: 16 calls over a 1 MiB input. The code performs one warmup call for each batch size, then times the 16 calls. Repeated AES key assignment, counter construction, provider encryption, XOR, and scratch-buffer cleanup are included.

| Counter batch (blocks) | Elapsed time for 16 MiB |
| ---: | ---: |
| 1 | 352.82 ms |
| 8 | 43.76 ms |
| 32 | 17.64 ms |
| 64 | 15.97 ms |
| 128 | 12.43 ms |
| 256 | 13.25 ms |

Batch 128 was fastest in this run. It is the current default; 256 was slightly slower. The result is specific to this host/runtime and payload and does not establish the optimal setting on other processors or providers.

## Reproduction

Run the full suite with the CTR benchmark enabled:

```powershell
$env:AQS_RUN_CTR_BENCHMARK = '1'
try {
    dotnet run --project tests/System.Aqs.Cipher.Tests/System.Aqs.Cipher.Tests.csproj --configuration Release
}
finally {
    Remove-Item Env:AQS_RUN_CTR_BENCHMARK -ErrorAction SilentlyContinue
}
```

To run the GHASH comparison instead, set `AQS_RUN_KERNEL_BENCHMARK` to `1`. Both variables may be set together. The current full validation executable passes 22 groups.

## Interpretation and next measurement gates

These were single-run microbenchmarks with no randomized order or statistical repetitions. The batch sizes were tested in ascending order, so cache and thermal drift may affect the result. The scalar/reference test compares two implementations in this repository; it is not independent cryptanalysis. Functional confidence also comes from the RFC 8452 known-answer test and CTR batch-equivalence tests over lengths from 0 through 1,048,579 bytes.

Before publishing a performance claim, repeat runs with randomized batch order, multiple warmup/measurement rounds, multiple message sizes, GC/allocation measurements, CPU/power/temperature telemetry, exact runtime/provider/build hashes, and other supported architectures. Add full AEAD and end-to-end session measurements. None of these timings measure cryptographic strength, post-quantum security, side-channel resistance, or AI/AGI resistance.
### AQS-CS-11 end-to-end local handshake and record check

The test executable ran its 18 normal validation groups first, then an opt-in CS-11 measurement (`AQS_RUN_CS11_BENCHMARK=1`). The benchmark used the same local Windows x64 host recorded above (Intel Core Ultra 7 265KF, .NET SDK 11.0.101 selecting target `net10.0`, installed .NET runtime 10.0.16). The ML-KEM, ML-DSA, ECDH, transcript, and replay-store work is CPU/runtime/provider work; the GPU was not used.

| Measurement | Procedure | Capture A | Capture B |
| --- | --- | ---: | ---: |
| Full CS-11 handshake | 2 warmups, then 10 handshakes; includes KEM encapsulation, ephemeral P-256 ECDH, both ML-DSA-87 signatures, transcript derivation, confirmations, and in-memory challenge consumption | 5.619 ms mean/handshake | 4.831 ms mean/handshake |
| Framed record encrypt+decrypt, 128-byte payload | 20 sequential records in one established session, 28-byte AAD | 1.028 ms total; 0.051 ms mean/round trip | 0.885 ms total; 0.044 ms mean/round trip |
| Framed record encrypt+decrypt, 4-KiB payload | 20 sequential records in one established session, 28-byte AAD | 5.683 ms total; 0.284 ms mean/round trip | 5.880 ms total; 0.294 ms mean/round trip |
| Framed record encrypt+decrypt, 64-KiB payload | 20 sequential records in one established session, 28-byte AAD | 46.097 ms total; 2.305 ms mean/round trip | 46.757 ms total; 2.338 ms mean/round trip |

Capture A was recorded before the final context-export and plaintext-comparison test additions; Capture B was rerun afterward. Both are local runs with low sample counts, no randomized order, and no cross-platform or competing-load study. They are scoped capacity observations, not release SLOs or comparative cipher claims. The replay store is an in-memory test double. The run does not measure HSM/KMS, network/PKI, durable replay, allocations/GC, power/thermal variation, concurrency, cache timing, or production configuration. Do not extrapolate to other CPUs/providers.

The captures above predate optimization round 12. After round 12, the same 20-record procedure measured 0.023 / 0.063 / 0.636 ms (128 B / 4 KiB / 64 KiB) in one run and 0.022 / 0.056 / 1.155 ms in another. The 64 KiB spread between those runs shows the 20-record procedure is too noisy for fine comparisons; use the median-of-rounds results below.

Reproduce on the current host with PowerShell:

```powershell
$env:AQS_RUN_CS11_BENCHMARK = '1'
try {
    dotnet run --project tests/System.Aqs.Cipher.Tests/System.Aqs.Cipher.Tests.csproj -c Release
}
finally {
    Remove-Item Env:AQS_RUN_CS11_BENCHMARK -ErrorAction SilentlyContinue
}
```

## Optimization round 12 and AQS-CS-12 comparison (2026-12-23)

**Host:** as above (Intel Core Ultra 7 265KF, Windows 10.0.26300 x64). .NET runtime 10.0.16, SDK 11.0.101, Release build. `Pclmulqdq.IsSupported` = True. GPU not used.

### PCLMULQDQ POLYVAL (applies to every profile; wire unchanged)

The CS-11 20-record procedure was run immediately before and after enabling the carry-less-multiply kernel.

| CS-11 encrypt+decrypt round trip | Scalar POLYVAL | PCLMULQDQ POLYVAL |
| --- | ---: | ---: |
| 128 B | 0.047 ms | 0.023 ms |
| 4 KiB | 0.280 ms | 0.063 ms |
| 64 KiB | 2.363 ms | 0.636 ms |

Correctness evidence for the new kernel:

- the RFC 8452 POLYVAL example;
- the RFC 8452 AES-256-GCM-SIV known-answer vector;
- a 2,048-case random-length differential against the scalar kernel;
- the independent CS-11 and CS-12 reference frames.

All pass.

### CS-11 vs CS-12 (`AQS_RUN_CS12_BENCHMARK=1`)

Procedure: both profiles were measured with identical random traffic keys and transcript. For each payload size, one warm-up round was followed by 5 measured rounds of 200 sequential encrypt+decrypt round trips. CS-11 and CS-12 rounds alternated, and the per-record median and minimum are reported. Handshakes alternated CS-11/CS-12 with 2 warm-ups and 20 measured each, using the in-memory replay store. Two separate runs are shown.

| Measurement | Run 1 median CS-11 / CS-12 | Run 2 median CS-11 / CS-12 |
| --- | ---: | ---: |
| 128 B record round trip | 0.0170 / 0.0118 ms | 0.0208 / 0.0132 ms |
| 4 KiB record round trip | 0.0453 / 0.0358 ms | 0.0400 / 0.0376 ms |
| 64 KiB record round trip | 0.3883 / 0.3876 ms | 0.4038 / 0.4022 ms |
| Full mutual handshake | not run | 5.188 / 5.251 ms |

Interpretation:

- Deriving record keys once per ratchet generation removes about 5 µs of HMAC work per record. That matters for small records (31–37% at 128 B) and is negligible at 64 KiB, where AES-CTR, POLYVAL, and the full-record HMAC commitment dominate.
- Binding the two ML-DSA-87 SPKIs adds about 5 KB of transcript hashing; the cost is within run-to-run noise.

Limits:

- These are single-host, single-thread measurements.
- No allocation/GC, concurrency, power, or thermal data was captured.
- The binary hash was not recorded.
- They are not release SLOs and say nothing about cryptographic strength.

Reproduce:

```powershell
$env:AQS_RUN_CS12_BENCHMARK = '1'
try { dotnet run --project tests/System.Aqs.Cipher.Tests/System.Aqs.Cipher.Tests.csproj -c Release }
finally { Remove-Item Env:AQS_RUN_CS12_BENCHMARK -ErrorAction SilentlyContinue }
```

## Optimization round 13 and AQS-CS-13 comparison (2026-12-24)

Same host and runtime as above. All runs used `DOTNET_TieredCompilation=0`, because JIT tiering skewed earlier microbenchmarks.

### Record-path profile (`AQS_RUN_PROFILE=1`, 64 KiB, one direction, before round 13)

| Component | µs |
| --- | ---: |
| AES-CTR keystream + bytewise XOR (batch 128) | ≈ 54 |
| POLYVAL (PCLMULQDQ) | ≈ 38 |
| HMAC-SHA-512 commitment | ≈ 88–125 |

Hash candidates on 64 KiB (scratch benchmark): HMAC-SHA-512 125 µs, HMAC-SHA-384 125, **HMAC-SHA-256 22**, HMAC-SHA3-256 144, KMAC256 134. XOR of 64 KiB: bytewise 53 µs, `Vector<byte>` 8 µs. A heap-allocated CTR batch larger than 256 blocks was slower, so it was reverted. After vectorization, CTR is about 19–35 µs at batch 128–256.

### CS-12 vs CS-13 (`AQS_RUN_CS13_BENCHMARK=1`)

Alternating sessions, 21 rounds × 200 round trips, two runs. The vectorized XOR applies to both columns.

| Payload | CS-12 median (ms) | CS-13 median (ms) | CS-12 min | CS-13 min |
| --- | ---: | ---: | ---: | ---: |
| 128 B | 0.0132 / 0.0140 / 0.0135 | 0.0103 / 0.0109 / 0.0108 | 0.0122 | 0.0100 |
| 4 KiB | 0.0333 / 0.0339 / 0.0340 | 0.0224 / 0.0228 / 0.0245 | 0.0298 | 0.0196 |
| 64 KiB | 0.3404 / 0.3454 / 0.3615 | 0.1971 / 0.1975 / 0.2007 | 0.3179 | 0.1789 |

The third value in each cell is from the final run after the wire-size fix. One CS-13 key update (request, response, and the first record each way) has a median of 0.199–0.207 ms (minimum 0.186 ms, n = 40), and the request and response frames total 3,490 bytes.

Reproduce: `DOTNET_TieredCompilation=0 AQS_RUN_CS13_BENCHMARK=1 dotnet run -c Release` in `tests/System.Aqs.Cipher.Tests`. The HMAC-SHA-256 gain depends on SHA extensions. On a host without them, measure before relying on it.

## AQS-CS-14 handshake (`AQS_RUN_CS14_BENCHMARK=1`, 2026-12-24)

Full handshakes in one process (both peers), alternating CS-13, CS-14, and CS-14 with a PSK; n = 40 after one warm-up; `DOTNET_TieredCompilation=0`; two runs.

| | CS-13 | CS-14 | CS-14 + PSK |
| --- | ---: | ---: | ---: |
| Median (ms), run 1 / run 2 | 5.594 / 5.611 | 5.774 / 5.664 | 5.735 / 5.691 |
| Minimum (ms), run 1 / run 2 | 4.423 / 4.317 | 4.632 / 4.645 | |
| Offer (bytes) | 1,670 | 1,676 + len(PSK id) | |
| Server message (bytes) | 4,627 | 6,297 | |

CS-14's ephemeral key generation and encapsulation add about 1–3% to the handshake, and the ciphertext plus server P-256 key add 1,670 bytes. Record and key-update costs equal CS-13's (table above).

## AQS-CS-15 continuity chain (`AQS_RUN_CS15_BENCHMARK=1`, 2026-12-24)

Full handshakes in one process (both peers), alternating CS-14, CS-15 without a chain, and CS-15 carrying a chain; n = 40 after one warm-up; `DOTNET_TieredCompilation=0`.

| | CS-14 | CS-15, no chain | CS-15 + chain |
| --- | ---: | ---: | ---: |
| Median (ms) | 5.932 | 5.605 | 5.940 |
| Minimum (ms) | 4.417 | | 4.138 |
| Offer (bytes) | 1,671 | 1,680 | 1,712 |
| Server message (bytes) | 6,297 | 6,297 | 6,297 |
| Chain state at rest (bytes) | | | 98 |

The chain adds one HMAC-SHA-512 binder, one 32-byte HKDF-Expand, and 41 offer bytes (9 header, 32 binder). The three medians differ by less than run-to-run variation on this host, and the chainless CS-15 median came out below CS-14's, which is noise rather than a speedup: ML-KEM, ECDH and ML-DSA dominate the handshake. Record and key-update costs are CS-13's, unchanged.


## AQS-CS-16 mechanism costs (`AQS_RUN_CS16_BENCHMARK=1`, 2026-12-25)

Reference host, Windows x64, .NET 10, Release, `DOTNET_TieredCompilation=0`.

| Measure | CS-15 | CS-16 |
| --- | ---: | ---: |
| Extract step, mean over n = 200,000 | 1.027 µs | 2.054 µs |
| Full handshake, median of n = 40 | 6.383 ms | 6.248 ms |
| Full handshake, minimum | 4.402 ms | 4.238 ms |
| Offer bytes | 1,712 | 1,712 |
| Server message bytes | 6,297 | 6,297 |

M1 exactly doubles the extract, which is what one extra HMAC-SHA-512 over 128 bytes plus a 64-byte XOR should cost. At about 1 µs absolute it is invisible against a handshake dominated by ML-KEM, ECDH and ML-DSA: the two handshake medians differ by less than run-to-run noise, and CS-16 measuring marginally faster than CS-15 is noise, not an improvement. M2 costs nothing new, because the commitment tag already existed in the record layer and only its specification changed. M3 is two integer comparisons per record. The wire format is unchanged.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_CS16_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`. Single-host, single-run figures; not a competitive benchmark.

## AQS-CS-17 against CS-16 (`AQS_RUN_CS17_BENCHMARK=1`, 2026-12-25)

Reference host, Windows x64, .NET 10, Release, `DOTNET_TieredCompilation=0`, n = 40.

| Measure | CS-16 | CS-17 |
| --- | ---: | ---: |
| Handshake median | 7.407 ms | 4.301 ms |
| Handshake minimum | 5.776 ms | 3.248 ms |
| Offer bytes | 1,712 | 8,916 |
| Server response bytes | 6,297 | 20,685 |

**CS-17 is faster, and that is a platform artifact rather than a property of the profile.** A profile that adds a whole second KEM should not be quicker, so the components were measured before this was published (all medians, warm, same settings):

| Operation | Median |
| --- | ---: |
| P-256 key generation + SPKI export | 1.118 ms |
| P-256 SPKI import + agree | 1.500 ms |
| **CS-16 classical total (4 operations)** | **~5.24 ms** |
| X448 key generation | 0.139 ms |
| X448 agree | 0.307 ms |
| **CS-17 classical total (4 operations)** | **~0.89 ms** |
| HQC-256 key generation | 0.212 ms |
| HQC-256 encapsulation | 0.430 ms |
| HQC-256 decapsulation | 0.645 ms |
| **HQC-256 total added** | **~1.29 ms** |

Predicted net change: −3.055 ms. Measured: −3.106 ms. The saving comes from .NET's P-256 on Windows CNG being slow, not from CS-17 being cheap; on a platform with fast P-256 it would shrink or reverse. It was not measured on Linux because the WSL2 host runs OpenSSL 3.0.13 and has no ML-KEM provider.

A first component pass gave HQC figures around 8 ms in total and was discarded: with only three warm-up iterations it measured cold JIT, not the primitive. The table above uses 60 warm-up cycles.

The 5.2× wire growth is dominated by HQC-256's 7,237-byte public key and 14,421-byte ciphertext, and is the honest price of a second KEM.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_CS17_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`. Single-host, single-run figures; not a competitive benchmark.

## AQS-CS-17 against CS-18 and CS-19 (2026-12-25)

Windows x64, .NET 10.0.16, `DOTNET_TieredCompilation=0`, 41 alternating handshakes per profile with the first discarded, medians over n=40.

| | CS-17 | CS-18 | CS-19 |
| --- | --- | --- | --- |
| Handshake median | 3.757 ms | 5.989 ms | 9.119 ms |
| Offer bytes | 8916 | 1712 | 1712 |
| Response bytes | 20685 | 6297 | 6402 |

CS-19 costs **+105 bytes and +3.13 ms** over CS-18. Component costs, 300 warm iterations each:

| Operation | Bare ML-DSA-87 | Composite MLDSA87-ECDSA-P384 | Delta |
| --- | --- | --- | --- |
| SPKI import | 0.161 ms | 0.503 ms | +0.342 ms |
| Sign | 0.361 ms | 0.671 ms | +0.310 ms |
| Verify | 0.059 ms | 0.256 ms | +0.197 ms |
| Key generation | — | 1.602 ms | — |

A handshake performs about five composite SPKI imports, two signatures and two verifications, which accounts for roughly +2.7 ms of the measured +3.13 ms; the remainder is SPKI export.

**A superseded estimate, recorded rather than removed.** Before CS-19 was built, a sign-and-verify micro-benchmark gave +0.44 ms per handshake and that figure was used to judge the feature cheap. It omitted key import, which dominates. The correct figure is +3.13 ms.

Response length over 40 handshakes ranged 6401–6403 bytes, because composite signatures are 4729–4731 bytes. A separate run over 400 freshly generated keys gave 4729 / 4730 / 4731 in 90 / 214 / 96 cases. This is why CS-19 length-prefixes the signature.

CS-17 is fastest despite the most asymmetric work: X448 keygen plus agreement costs ~0.45 ms against ~2.6 ms for P-256 on this platform, which more than pays for HQC-256's ~1.29 ms.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_CS19_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`. Single-host, single-run figures; not a competitive benchmark.

## AQS-CS-20: the cost of a second post-quantum signature (2026-12-25)

Windows x64, .NET 10.0.14, `DOTNET_TieredCompilation=0`, 21 alternating handshakes per profile with the first discarded, medians over n=20. The SLH-DSA engine is the BouncyCastle adapter, because this host has no backend for `System.Security.Cryptography.SlhDsa`.

| | CS-17 | CS-20 | Delta |
| --- | --- | --- | --- |
| Handshake median | 4.978 ms | **208.212 ms** | +203.2 ms (42×) |
| Offer bytes | 8916 | 8916 | — |
| Response bytes | 20,685 | **70,541** | +49,856 (3.4×) |

SLH-DSA-SHAKE-256f, warm: keygen 4.5 ms, sign 102.4 ms, verify 2.30 ms, signature 49,856 B, public key 64 B. A handshake performs two signatures and two verifications, which accounts for essentially all of the +203 ms.

FIPS 205 parameter-set comparison, measured, both matching Table 2 exactly:

| Parameter set | Public key | Signature | Keygen | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHAKE-256s | 64 B | 29,792 B | 81.3 ms | 897.6 ms | 2.94 ms |
| SLH-DSA-SHAKE-256f | 64 B | 49,856 B | 4.0 ms | 87.6 ms | 3.40 ms |

CS-20 uses `256f`: two signatures per handshake would otherwise cost about 1.8 seconds.

Both ends sign, so roughly 100 KB of SLH-DSA signature crosses the wire per handshake. Because AQS rekeys a session through the continuity chain and ratcheting key updates rather than a new handshake, this is a once-per-session cost. It is still the wrong trade for a workload of many short sessions.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_CS20_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`. Single-host, single-run figures; not a competitive benchmark.

### SLH-DSA-SHAKE-256f: platform engine against the test adapter (2026-12-25)

WSL2 Ubuntu 24.04, .NET 10.0.14, with OpenSSL 3.5.3 side-loaded per `tools/Setup-LinuxOpenSsl35.sh`.

| Engine | Public key | Signature | Keygen | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| `System.Security.Cryptography.SlhDsa` (OpenSSL 3.5.3) | 64 B | 49,856 B | 5.4 ms | **79.4 ms** | 1.94 ms |
| BouncyCastle 2.7.0 adapter (Windows, no backend) | 64 B | 49,856 B | 4.5 ms | 102.4 ms | 2.30 ms |

Both match FIPS 205 Table 2. The platform engine signs about 22% faster, so the CS-20 handshake figures recorded above — measured with the adapter — are a conservative upper bound rather than an understatement.

With OpenSSL 3.5.3 present the Linux suite runs **50 groups with no skips**, against 35 pass / 16 skip on stock Ubuntu 24.04.

## AQS-CS-21 against CS-20: the FIPS 205 parameter-set choice (`AQS_RUN_CS21_BENCHMARK=1`, 2026-12-25)

CS-21 changes two things against CS-20: the identity becomes composite, and SLH-DSA moves from SHAKE-256f to SHA2-256f. FIPS 205 Table 2 gives both parameter sets a 64-byte public key, a 49,856-byte signature and security category 5, so the swap costs nothing in size or strength.

**The result depends entirely on the engine, and both were measured.**

Linux x64, WSL2, .NET 10, `DOTNET_TieredCompilation=0`, OpenSSL 3.5.3 platform backend, 11 alternating handshakes per profile with the first discarded, medians over n = 10:

| | CS-20 | CS-21 | Ratio |
| --- | ---: | ---: | --- |
| SLH-DSA sign, isolated | 85.51 ms | **37.34 ms** | 2.29× faster |
| Handshake median | 174.217 ms | **77.444 ms** | **2.25× faster** |
| Response bytes | 70,541 | 70,645 | +104 |
| Identity bytes | 2,686 | 2,782 | +96 |

Windows x64, same settings, BouncyCastle fallback adapter (this host has no platform SLH-DSA backend):

| | CS-20 | CS-21 | Ratio |
| --- | ---: | ---: | --- |
| SLH-DSA sign, isolated | 93.00 ms | 98.16 ms | **0.95× — slower** |
| Handshake median | 189.245 ms | 208.580 ms | 0.91× |
| Response bytes | 70,541 | 70,646 | +105 |

So CS-21 is 2.25× faster than CS-20 where a platform backend exists and about 10% slower where it does not. The cause is x86 SHA-NI: OpenSSL's SHA-256 uses it, BouncyCastle's managed SHA-256 does not, and nothing accelerates Keccak on this hardware. **The speedup is a property of the backend, not of the profile**, and CS-21 is doing strictly more work than CS-20 in both cases because it adds a composite signature.

All 12 FIPS 205 parameter sets were checked on the platform backend before choosing (medians, warm, n = 8):

| Parameter set | pk | sig | keygen | sign | verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| SLH-DSA-SHAKE-256f | 64 | 49,856 | 3.99 ms | 78.81 ms | 1.94 ms |
| **SLH-DSA-SHA2-256f** | 64 | 49,856 | **1.38 ms** | **32.38 ms** | **0.93 ms** |
| SLH-DSA-SHAKE-256s | 64 | 29,792 | 61.38 ms | 749.04 ms | 1.05 ms |
| SLH-DSA-SHA2-256s | 64 | 29,792 | 24.71 ms | 359.23 ms | 0.46 ms |

The `s` variants cut the signature by 40% but cost 10–20× to sign, which is the wrong trade for a handshake. The isolated 32.38 ms here against 37.34 ms in the comparison run is run-to-run variation on the same host, not a regression.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_CS21_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`. Single-host, single-run figures; not a competitive benchmark.

## AQS-CS-18's classical DH: where the P-256 time goes (`AQS_RUN_P256_PROFILE=1`, 2026-12-26)

CS-18 is the BCL-only profile, so it cannot use X448 and falls back to P-256. The CS-17/18/19 run above
attributed CS-18's slower handshake to that substitution. This profile asks the next question: is the P-256
cost object churn in the `ECDiffieHellman` wrappers, which a caller can fix, or the curve arithmetic, which
it cannot?

**A hypothesis was tested and refuted.** Before measuring, the cost was expected to be mostly handle churn:
CS-18 constructs four `ECDiffieHellman` instances per handshake, two of which exist only to turn an SPKI blob
into an `ECDiffieHellmanPublicKey`. Variant B is exactly that fix — reuse long-lived importer instances,
wire format untouched. It recovers nothing.

Windows x64, .NET 10.0.14, `DOTNET_TieredCompilation=0`, medians over n = 200, one handshake's worth of
classical DH (2 keygen, 2 SPKI import, 2 SPKI export, 2 agreement), five runs:

| Variant | run 1 | run 2 | run 3 | run 4 | run 5 | ratio to A |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **A** current: 4 objects, SPKI per peer key | 2.936 | 2.883 | 4.126 | 4.153 | 2.173 | 1.00 |
| **B** reuse importer instances, wire unchanged | 2.948 | 2.562 | 4.145 | 4.157 | 2.377 | **1.00** |
| **C** raw point + `ImportParameters`, wire *changes* | 2.517 | 2.746 | 4.077 | 4.175 | 2.158 | 0.96 |
| **D** floor: 2 keygen + 2 derive, no marshalling | 1.547 | 1.812 | 2.733 | 2.760 | 1.461 | **0.63** |

All figures in milliseconds. **Read the ratios, not the absolute values.** This host's CNG timings swing
about 2× run to run (A ranges 2.173–4.153 ms) from thermal and scheduling noise; the within-run ratios are
stable to a few percent across all five runs, so only they are load-bearing. Notably the BouncyCastle X448
figures below did *not* move across the same runs, which points at the OS provider rather than the harness
as the source of that variance.

What the ratios say:

- **Marshalling is ~37% of the classical-DH cost** (A against D), consistently.
- **Reusing importer instances recovers 0% of it** (B/A = 1.00). The hypothesis was wrong: the time is in
  CNG's per-call work, not in object allocation. Per-primitive medians bear this out — keygen 0.414 ms and
  `DeriveRawSecretAgreement` 0.347 ms dominate, against 0.245 ms for `Create() + ImportSPKI`, 0.081 ms for
  `ExportSPKI` and 0.067 ms for the `.PublicKey` property.
- **Raw point encoding recovers ~4%** (C/A = 0.96), which is inside the noise, and it would cost the SPKI
  algorithm identifier that the transcript binds. Not worth taking.

So of CS-18's ~2.9 ms classical-DH cost, roughly 1.1 ms is marshalling that no tested strategy reliably
recovers, and the remaining ~1.8 ms is irreducible from managed code. The practical saving available to
CS-18 is about 0.4 ms against a 5.989 ms handshake, and only by changing the wire format.

### No curve swap is available either

Every `ECCurve.NamedCurves` member was enumerated and probed, keygen+export, n = 60:

| Curve | keygen+export | | Curve | keygen+export |
| --- | ---: | --- | --- | ---: |
| **nistP256** | **0.578 ms** | | brainpoolP256r1 | 0.859 ms |
| nistP384 | 0.779 ms | | brainpoolP320t1 | 0.900 ms |
| nistP521 | 2.027 ms | | brainpoolP384r1 | 1.149 ms |
| brainpoolP160t1 | 0.431 ms | | brainpoolP512r1 | 1.306 ms |

The sub-P-256 brainpool curves are all below 256-bit strength and so are not candidates. Of the curves that
qualify, **nistP256 is the fastest the BCL offers.** A reflection scan over every loaded crypto assembly for
types matching `25519`, `448`, `Montgomery` or `Edwards` returned **nothing**: .NET 10 ships no Montgomery or
Edwards curve at all, in `ECDiffieHellman` or anywhere else.

### What CS-17 pays for the same role

| | per handshake |
| --- | ---: |
| CS-17, BouncyCastle X448 (keygen 0.081 ms, agreement 0.191 ms, both sides) | **0.550 ms** |
| CS-18, CNG P-256 (variant A) | ~2.9 ms |

About **5.3× apart**, and P-256 is roughly half of CS-18's entire 5.989 ms handshake. This is not BouncyCastle
being fast at elliptic curves generally — its own P-256 agreement measured 1.048 ms, 3.0× slower than CNG's
0.347 ms. It is X448 being a better primitive for the job: a Montgomery ladder with no point validation and
no ASN.1 parse on the hot path.

**The conclusion runs against the intuition that a third-party dependency is a cost.** Here the BouncyCastle
reference buys a second KEM (HQC-256) and a 5.3× faster classical DH at the same time. Removing it costs both
latency and KEM diversity, which is why CS-17 is simultaneously the fastest profile in the family and the
best hedged, and why it remains the default. CS-18 stays the right answer only where dependency-freedom is a
hard external requirement; the ~1.6× latency and the single KEM are then the irreducible price.

**Reconciliation with the CS-17 specification.** [AQS-CS-17-Specification.md](AQS-CS-17-Specification.md) records, from an earlier run on the same host, 5.24 ms for CNG P-256's four handshake operations against 0.89 ms for BouncyCastle X448, a ratio of 5.9×. This profile gives ~2.9 ms against 0.550 ms, a ratio of 5.3×. The absolute figures differ by about the 2× host noise described above, but the ratio barely moves, which is why the ratio is the result.

Reproduce with `DOTNET_TieredCompilation=0 AQS_RUN_P256_PROFILE=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release`.
Single-host figures whose absolute values are noisy by about 2×; the ratios are the result. Not a competitive benchmark.

## Managed FIPS 205 SLH-DSA-SHA2-256f engine (`AqsFips205Sha2`, 2026-12-26)

`src/System.Aqs.Cipher/AqsFips205Sha2.cs` is a managed implementation of SLH-DSA-SHA2-256f over BCL `SHA256`/`SHA512`/`HMACSHA512`. It was built to test whether a profile could be dependency-free, fast and post-quantum hedged all at once. It is correct, and it is the slowest of the three engines measured. No profile uses it.

**Correctness first, because it nearly shipped wrong.** From identical seeds, PK.root and the deterministic signature are byte-identical to BouncyCastle 2.7.0. Signatures verify in both directions against BouncyCastle (Windows) and OpenSSL 3.5.3 (Linux). The first version computed the `idx_tree` mask as `(1UL << (h - h/d)) - 1`, with `h - h/d` = 64. C# masks a 64-bit shift count to six bits, so the mask came out as 0 and every signature used hypertree leaf 0. Signing and verification shared the defect, so **all 17 internal assertions passed, self-verification included.** Only the cross-implementation check failed, and bisecting against BouncyCastle put the first differing byte at signature offset 32. `AqsFips205Checks` now requires agreement with an independent engine and must not be weakened to self-checks.

Sign cost, warm medians:

| Engine | Windows x64 | Linux x64 (WSL2) |
| --- | ---: | ---: |
| OpenSSL 3.5.3 platform backend (`SlhDsa`) | not available | **32.72 ms** |
| BouncyCastle 2.7.0 | 96.16 ms | 100.44 ms |
| Managed `AqsFips205Sha2` | 132.07 ms | 148.10 ms |

On Windows, managed keygen is 5.90 ms and verify 3.23 ms (BouncyCastle: 4.67 and 2.62 ms). The managed engine runs at 0.73× BouncyCastle's speed on Windows, and its Linux sign costs 4.53× the platform backend's.

**A superseded estimate, recorded rather than removed.** Before building it, the engine was projected at about 48 ms per signature. One signature needs ~309,420 hash calls, and `SHA256.HashData` measured 136 ns per call (SHA-512 284 ns, SHAKE-256 331 ns), giving ~42 ms of hashing. The projection left out per-call overhead: buffer marshalling and a managed-to-native transition on every call, which cost more than the compression itself. The first build used an `IncrementalHash` per call and signed in 269 ms. Switching to one-shot `HashData` over stack buffers brought that to 132 ms. `SkipLocalsInit` and stack-allocated WOTS/FORS buffers measured as noise, and `SkipLocalsInit` needs `/unsafe`, so it was not kept. .NET exposes no x86 SHA-NI intrinsic, so OpenSSL's advantage cannot be closed from managed code.

Consequence: a "CS-18 plus managed SLH-DSA" profile would cost about 276 ms per handshake on Windows. That is slower than every existing profile, and it would still carry a single KEM. It was not built.

Figures come from a scratch harness, not from a repository benchmark switch, so they reproduce only approximately. Single host, single run. Not a competitive benchmark.

## AQS-CS-22 against CS-17: full and resumed handshakes (`AQS_RUN_CS22_BENCHMARK=1`, 2026-12-26)

`AqsCs22Checks.Benchmark` ([AqsCs22Checks.cs](../tests/System.Aqs.Cipher.Tests/AqsCs22Checks.cs)). Each iteration runs one CS-17 handshake, one CS-22 full handshake and one CS-22 resumed handshake, each complete from `Start` to `Complete`, so the three share thermal and scheduler conditions. The first iteration is dropped, then n = 60, with `DOTNET_TieredCompilation=0`. The resumed handshakes run on a chain bootstrapped once in full mode, with the limit lifted for the benchmark. Three runs on each platform. Linux is WSL2 Ubuntu 24.04 with OpenSSL 3.5.3, on the same host.

| Run | CS-17 median | CS-22 full median | CS-22 resumed median | full / CS-17 | resumed / CS-17 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Windows 1 | 4.122 ms | 6.243 ms | 2.704 ms | 1.51 | 0.66 |
| Windows 2 | 4.162 ms | 6.448 ms | 2.813 ms | 1.55 | 0.68 |
| Windows 3 | 4.181 ms | 6.848 ms | 2.825 ms | 1.64 | 0.68 |
| Linux 1 | 3.854 ms | 6.488 ms | 2.176 ms | 1.68 | 0.56 |
| Linux 2 | 4.009 ms | 6.611 ms | 2.324 ms | 1.65 | 0.58 |
| Linux 3 | 4.179 ms | 6.617 ms | 2.376 ms | 1.58 | 0.57 |

Minimums: Windows 3.138 / 5.336 / 2.478 ms (best of the three runs for each column); Linux 2.833 / 5.039 / 2.026 ms.

| Bytes | CS-17 | CS-22 full | CS-22 resumed |
| --- | ---: | ---: | ---: |
| Offer | 8,916 | 24,910 | 8,921 |
| Response | 20,685 | 36,679 | 16,063 |
| Total | 29,601 | 61,589 | 24,984 |

**Reading.**

- **Full mode costs 1.5–1.7× CS-17.** It adds two static ML-KEM-1024 and two static HQC-256 encapsulate/decapsulate pairs. The HQC pairs dominate, at about 1.1 ms per pair from CS-17's component costs.
- **Resumed mode costs 0.56–0.68× CS-17**, because it drops two ML-DSA-87 signatures, two verifications and two SPKI imports. It is also 4,617 B smaller than CS-17: the response loses the 4,627-byte signature, and the offer and share headers gain 5 bytes each.
- **Projections against measurements.** Before implementation the projections were ~5.9 ms full, ~2.4 ms resumed and +31,978 B. The measured full mode is slightly slower than projected, resumed mode is within the projected range, and the bytes were off by 10 (two more length fields per header).
- **CS-17's median here is 3.85–4.18 ms**, above the 3.757 ms recorded earlier. These runs interleave three handshakes per iteration, so compare ratios within a run, not absolute times across sections.
- **Policy average.** At one full handshake per 32 resumed ones (the default limit), the mean cost is about (6.5 + 32 × 2.5) / 33 ≈ 2.6 ms, roughly 0.65× CS-17.

### CS-22 re-run after the chain commit guard, and record cost (2026-12-28)

The handshake comparison was re-run after the chain commit guard of spec Section 6 was added. Ratios to CS-17: on Linux, full 1.65 / 1.63 / 1.72 and resumed 0.57 / 0.57 / 0.59; on Windows, full 1.70 / 1.68 / 1.61 and resumed 0.69 / 0.69 / 0.66. That is the same range as before, so the lock has no measurable cost.

The benchmark now also measures record cost: one seal plus one open, on fixed keys, after a 200-record warm-up, with 10,000 records (2,000 at 16 KB). CS-17 sessions run CS-16's HMAC-SHA-256 record layer (marker 16, guide §35.4), and CS-22 sessions run the KMAC256 layer (marker 22). Windows, three runs:

| Payload | CS-17 (HMAC layer) | CS-22 (KMAC layer) | Ratio |
| ---: | ---: | ---: | ---: |
| 64 B | 11.33 / 11.66 / 11.53 µs | 13.53 / 14.27 / 14.45 µs | 1.19 / 1.22 / 1.25 |
| 1,024 B | 13.89 / 14.03 / 14.20 µs | 18.61 / 18.51 / 18.90 µs | 1.34 / 1.32 / 1.33 |
| 16,384 B | 57.70 / 59.02 / 59.21 µs | 101.62 / 104.52 / 103.66 µs | 1.76 / 1.77 / 1.75 |

The gap grows with record size because the commitment tag is a KMAC256 over the whole ciphertext. SHA-3 has no hardware support on this host, while the HMAC layer's SHA-256 uses SHA-NI. At 16 KB that is about 158 MB/s against about 280 MB/s. A commitment of constant size, such as a CTX-style tag over the key, nonce, AAD and AEAD tag, would remove most of the gap for both layers. That needs a new profile and its own analysis.

Linux (WSL2, OpenSSL 3.5.3), three runs, same benchmark: 64 B 1.31 / 1.16 / 1.17×, 1,024 B 1.34 / 1.23 / 1.29×, 16,384 B 1.47 / 1.53 / 1.50×. CS-17's HMAC layer is slower on Linux than on Windows (69–71 µs at 16 KB, against 58–59 µs), while CS-22's is about the same (104–106 µs), so the gap is narrower there. The handshake ratios in these runs were full 1.59–1.61× and resumed 0.57–0.59×.
