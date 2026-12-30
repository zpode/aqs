# Advanced Quantum-Safe Cryptography (AQS)

**A research family of hybrid post-quantum handshake and record protocols for .NET 10, built so that no single mathematical breakthrough breaks a session.**

> **Status: research. Not production-ready. No independent security review yet.** Do not use AQS to protect real data. We are publishing it to be reviewed and attacked. See [SECURITY.md](SECURITY.md) and the [readiness assessment](docs/AQS-Tech-Guide.md) (§36).

## What it is, and what it is not

AQS is **not a new cipher**. It composes standardized primitives into mutually authenticated session protocols:

- ML-KEM-1024 (FIPS 203)
- ML-DSA-87 (FIPS 204)
- SLH-DSA (FIPS 205)
- HQC-256 (NIST-selected, pre-standard)
- X448 (RFC 7748)
- SHA3-512 and KMAC256 (FIPS 202, SP 800-185)
- AES-256-GCM-SIV (RFC 8452)

The design idea is **assumption diversity**. The session keys combine module lattices, quasi-cyclic codes and an elliptic curve, so an attacker must break all three. That holds whether the breakthrough comes from a quantum computer, new mathematics, or AI-assisted cryptanalysis. In the newest profile, authentication spans two foundations as well.

AQS makes **no claim** beyond those hardness assumptions. In particular, it makes no claim against an adversary who breaks every foundation it uses.

## Profiles

| Profile | Key establishment | Authentication | Notes |
| --- | --- | --- | --- |
| **AQS-CS-17** (default) | ML-KEM-1024 + HQC-256 + X448 | ML-DSA-87 | fastest profile with KEM diversity |
| AQS-CS-18 | ML-KEM-1024 + P-256 | ML-DSA-87 | no third-party dependency |
| AQS-CS-20 / CS-21 | as CS-17 | ML-DSA-87 (composite in CS-21) + SLH-DSA | authentication diversity; about 15× (CS-21 with a platform SLH-DSA backend) to 55× (Windows, no backend) CS-17's handshake time |
| **AQS-CS-22** | as CS-17 | ML-DSA-87 **and** static ML-KEM-1024 + HQC-256 keys | authentication diversity at ~1.6× CS-17; resumed mode ~0.6× |

Earlier profiles (CS-2 to CS-16) are kept for reference. Specifications: `docs/AQS-CS-*-Specification.md`.

## Evidence so far

All of it comes from within the project:

- An **independent Python reference**, with Keccak, KMAC256 and AES-GCM-SIV written from the standards, produces the test vectors in `docs/vectors/`. The .NET code reproduces them byte for byte.
- **74 test groups**, passing on Windows and Linux. They cover negative and downgrade cases and mutation-checked tests. A mutation fuzzer (200 rounds by default; a recorded campaign ran about 61,000 inputs across five seeds) and concurrency tests, including overlapping handshakes, are part of the suite.
- **Measured costs** in [docs/AQS-Benchmark-Results.md](docs/AQS-Benchmark-Results.md).
- **Known weaknesses published alongside the design**: [docs/AQS-Threat-Model.md](docs/AQS-Threat-Model.md) and the technical guide, §35 and §36.

## Build and test

Requirements:

- the .NET 10 SDK;
- ML-KEM and ML-DSA support from the platform: Windows CNG, or OpenSSL 3.5 or later on Linux (see `tools/Setup-LinuxOpenSsl35.sh`);
- Python 3.11 or later, only for the reference.

```sh
dotnet build tests/System.Aqs.Cipher.Tests -c Release
dotnet run --project tests/System.Aqs.Cipher.Tests -c Release --no-build

python -I tools/aqs_cs11_reference.py --cs22 --out /tmp/aqs-cs22.json   # regenerate a vector file
AQS_RUN_CS22_BENCHMARK=1 dotnet run --project tests/System.Aqs.Cipher.Tests -c Release --no-build
```

Groups that need ML-KEM or ML-DSA are skipped when the platform lacks them. Set `AQS_MIN_GROUPS=74` to make a shortened run fail instead; CI does this on Linux.

The [technical guide](docs/AQS-Tech-Guide.md) has usage examples: §18 for the default profile and §35.2 for CS-22.

AQS is the first project published under the [zpode-labs](https://github.com/zpode) GitHub organization. The canonical repository is <https://github.com/zpode/aqs>.

## Try it: AQS tester

[`aqs-tester/`](aqs-tester/README.md) is a Windows app that encrypts and decrypts values with the AQS record layer, issues signed tokens and compares key sources. It does **not** run the AQS handshake. It is research software like the rest of this repository, and reports against it are welcome ([SECURITY.md](SECURITY.md)). Build it from source; no signed release is published.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/System.Aqs.Cipher/` | the .NET implementation |
| `tests/System.Aqs.Cipher.Tests/` | the validation suite and benchmarks |
| `tools/aqs_cs11_reference.py` | the independent reference and vector generator |
| `aqs-tester/` | a Windows app for trying out and attacking the record layer, with its own tests |
| `docs/` | specifications, technical guide, research plan, threat model, benchmarks |
| `docs/vectors/` | test vectors |
| `docs/analysis/` | a manifest pinning the exact bytes submitted for analysis |
| `.github/` | CI, Dependabot, issue templates; [docs/PUBLISHING.md](docs/PUBLISHING.md) lists the publication protections |

## Help wanted

The most useful contribution is an independent review. The open questions are in the technical guide, §36.5. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately ([SECURITY.md](SECURITY.md)).

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution. The license grants no rights to the "AQS" name or the AQS-CS profile identifiers: see [TRADEMARKS.md](TRADEMARKS.md).

## Citing

If you use, review or build on AQS, please cite it. GitHub's "Cite this repository" button uses [CITATION.cff](CITATION.cff).

The .NET namespaces still use the `System.Aqs.*` prefix and will be renamed before any package release, because the `System.` prefix is reserved on nuget.org.
