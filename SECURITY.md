# Security policy

AQS is **research software. It is not production-ready and has had no independent security review.** Do not use it to protect real data. Reports of weaknesses are wanted. Finding them is the reason the project is public.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.** Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. The report reaches the maintainers only.

If you cannot use GitHub, email **security@zpode.com** instead. Email is not end-to-end encrypted, so for a serious flaw send a short first message without the technical details and ask for a private channel. The same acknowledgement and disclosure targets below apply to both routes.

Please include:

- the profile and version affected (for example `AQS-CS-22`, commit hash), and the component (handshake, key schedule, record layer, Python reference, test vectors or documentation);
- what an attacker can achieve, and under which threat-model assumptions ([docs/AQS-Threat-Model.md](docs/AQS-Threat-Model.md));
- a proof of concept or a failing test if you have one. A test in the style of `tests/System.Aqs.Cipher.Tests` is ideal;
- whether you want to be credited, and how.

## What to expect

| Step | Target |
| --- | --- |
| Acknowledgement | within 7 days |
| Initial assessment (valid / not valid, severity) | within 30 days |
| Fix or published mitigation | as soon as practical; profile-level design flaws are fixed by a new profile version |
| Public disclosure | coordinated with the reporter; by default 90 days after the report, or sooner once a fix is released |

Fixed issues are recorded in the research plan and the technical guide with the reporter's credit (if wanted), and a GitHub security advisory is published for implementation flaws.

## Scope

**In scope:**
- the protocol designs (`docs/AQS-CS-*-Specification.md`);
- the C# implementation (`src/`);
- the Python reference and the test vectors (`tools/`, `docs/vectors/`);
- the AQS tester app (`aqs-tester/`): key handling, value formats, token verification and cloud key use;
- any claim in the documentation that overstates what the code provides. A documentation over-claim is treated as a vulnerability.

**Report upstream, and tell us:** flaws in BouncyCastle, .NET or OpenSSL. AQS depends on them and will pin, patch or route around a fixed version.

**Already known, so not new findings** (reports that extend or exploit these are welcome):
- no proof of the protocol compositions;
- HQC-256 is a pre-standard round-4 submission;
- no FIPS 140-3 validated module path;
- CS-17 to CS-21 run the CS-16 HMAC record layer rather than the KMAC256 layer their specifications describe;
- in CS-22's resumed mode, authentication rests on the secrecy of the continuity chain;
- HQC decapsulation has not been assessed for constant-time behavior;
- no production replay store;
- the weaknesses listed under *Known weaknesses* in [aqs-tester/README.md](aqs-tester/README.md).

See the technical guide, sections 35 and 36.

## Safe harbor

Good-faith research is welcome: testing your own deployments, reading and fuzzing the code, and attempting cryptanalysis of the designs. The maintainers will not pursue action against researchers who report privately and give reasonable time for a fix. Do not test against systems you do not own.

## Verifying a copy

Copies of AQS circulate outside this repository. Before trusting or reviewing one:

- **Source.** Get it from this repository, not from a fork, mirror or package with a similar name. Only
  `github.com/zpode/aqs` and its releases are AQS (see [TRADEMARKS.md](TRADEMARKS.md)).
- **Tags.** Releases are signed tags. `git tag -v <tag>` checks the signature; GitHub shows them as
  *Verified*.
- **Analyzed bytes.** `python -I tools/aqs_submission_manifest.py --verify docs/analysis/aqs-analysis-manifest-v1.0.json`
  confirms that the specifications, code, vectors and documents match the analyzed version exactly.
- **Conformance.** An implementation that calls itself AQS-CS-n must reproduce `docs/vectors/` for that
  profile. One that does not is not that profile, whatever it is named.

## Supported versions

There are no supported production releases. Fixes are made on the main branch for profiles CS-17 to CS-22. Older profiles (CS-2 to CS-16) are kept for reference and receive fixes only where the same code is shared.
