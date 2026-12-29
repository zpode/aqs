# AQS Tester (AQS Console)

A Windows app for trying out, and attacking, the record layer of
[Advanced Quantum-Safe Cryptography (AQS)](../README.md). Encrypt and decrypt text, issue and verify tokens, and
compare key sources.

> **Status: research. No independent security review yet.** Do not use it to protect real data or live tokens. It is
> published so that it can be reviewed and broken.

## Introduction: the enemy has the source code

In 1883 Auguste Kerckhoffs set out, in *La cryptographie militaire*, a principle that still governs sound
cryptography: a system must not depend on secrecy of its design, and it must be able to fall into enemy hands
without harm. Claude Shannon put the same philosophy in one line:

> **"The enemy knows the system."**

Design as though your opponent has read every line, and keep the secrecy where it can be measured and replaced:
**in the key.** That is why this app's source, formats and parameters are all public.

**What this means for users.** The protection of a value rests on your passphrase, key file, private key or cloud
key permission, not on anyone's ignorance of the code. You can check what the app does rather than take our word
for it. It also means the responsibility is real: if your key is weak or exposed, good algorithms will not save you.

**A word to would-be attackers.** Reading this code hands you no key. Guessing a random 256-bit key is not a
plan, on classical or quantum hardware. If you believe you have a better way in (a flaw in the construction, the
format or the code), we want to hear it: report it privately as described in [SECURITY.md](../SECURITY.md). Test
only your own data and systems. Attacking other people's is unlawful in most places, and publishing this code
gives nobody permission to do it.

This is not a promise that the app cannot be broken. Kerckhoffs's principle means openness should not weaken a
sound design; it does not show that a design is sound. See [Known weaknesses](#known-weaknesses).

## What it runs

- It **runs** the record layer of the chosen AQS-CS profile: key derivation, AES-256-GCM-SIV and a commitment tag.
- It **does not run** the AQS handshake (ML-KEM, HQC, X448, ML-DSA key establishment and authentication).
- It reaches the library's per-profile constructors by reflection. Its value formats are its own, so it cannot open
  data from a live AQS session.

## Build, run, test

From the repository root, on 64-bit Windows with the .NET 10 SDK:

    dotnet run --project aqs-tester/src -c Release      # run the app
    dotnet run --project aqs-tester/tests -c Release    # run the checks
    .\aqs-tester\publish.ps1                            # build aqs-tester\publish\AqsConsole.exe

- AQS-CS-17 to 22, ML-KEM and ML-DSA need Windows 11 24H2 or Server 2025. So do the tests.
- AQS-CS-2, 3 and 11 to 16 are for older Windows that .NET 10 supports (default there: CS-16). Not yet tested.
- The checks use temporary files and stand-in cloud services. They never touch your keys, sign in or call a cloud.
- The build is strong-named only if you place your own `AqsConsole.snk` in `src/`. A strong name is not code
  signing.

### Signing a build

No signed build is published, so build from source. An exe you build has no Authenticode signature and Windows may
warn about it. If you hold a code-signing certificate from a trusted authority:

    .\aqs-tester\publish.ps1 -CertificateThumbprint <thumbprint>

The script fails unless Windows trusts the signature. It also writes `publish\SHA256SUMS`. A checksum shows that a
file arrived unchanged, not who built it. Do not use a self-signed certificate for builds you hand to others.

## Key source combinations

### Encrypt and decrypt

| Key source | What it combines | Needed to decrypt | Format |
| --- | --- | --- | --- |
| Passphrase (PBKDF2) | Passphrase + random salt, 600,000 rounds of HMAC-SHA-512 | Passphrase | `AQC1` |
| Passphrase (Argon2id) | Passphrase + salt; 64 MiB, 3 passes, 4 lanes | Passphrase | `AQC3` |
| Passphrase (scrypt) | Passphrase + salt; N=2^17, r=8, p=1 | Passphrase | `AQC3` |
| Key file (random 256-bit) | File key + salt, HKDF-SHA-512 | Key file | `AQC3` |
| Key file + passphrase | Argon2id(passphrase) **and** file key, HKDF-SHA-512 | **Both** | `AQC3` |
| ML-KEM-1024 recipient key | Encapsulation to a public key, HKDF-SHA-512 | Recipient's private key | `AQC3` |
| Google Cloud KMS | Random data key per value, wrapped by KMS | Permission on the cloud key | `AQC2` |
| Azure Managed HSM | Random data key, wrapped with AES-256 | Permission on the cloud key | `AQC2` |
| Azure Key Vault (RSA) | Random data key, wrapped with RSA-OAEP-256 | Permission on the cloud key | `AQC2` |
| AWS KMS | Random data key, wrapped by KMS | Permission on the cloud key | `AQC2` |

Only **Key file + passphrase** combines two secrets. The other sources are alternatives: each value uses one.

### Signed tokens (JWT)

| Key source | "Encrypt the token" | Result | A verifier needs |
| --- | --- | --- | --- |
| JWT: HS512 (passphrase) | off | Signed JWT; anyone can read its claims | Passphrase |
| JWT: HS512 (passphrase) | on | Signed JWT inside an `AQC1` value (not a JWE) | Passphrase and this app |
| JWT: ML-DSA-87 | off | Signed JWT; anyone can read its claims | Issuer's public key |
| JWT: ML-DSA-87 | on | Signed JWT inside a JWE | Public key, passphrase and this app |

- Verification checks the signature, `exp` and `nbf`. It does **not** check `iss` or `aud`.
- The JWE uses `alg` `AQS-PBKDF2-HS512` and `enc` `AQS-CS-n`. These are not registered JOSE values.

### Profiles

Every key source works with every profile: 2, 3 and 11 to 22. Profile numbers are version labels, **not security
rankings**. Here they differ only in record key derivation and labels: HMAC-SHA-512/256 up to CS-16, KMAC256 from
CS-17. The value records its profile, so decryption selects it for you.

## Passphrase combinations

Strength comes from **random choice**, not from looking complicated. A figure in bits means an attacker must search
about 2^bits possibilities. Against Grover's quantum search, count roughly half.

| Passphrase, chosen at random | Bits | Quantum estimate | Verdict |
| --- | --- | --- | --- |
| 12 lowercase letters | about 56 | 28 | Weak |
| 12 characters: upper, lower, digits, symbols | about 78 | 39 | Fair |
| 6 words from a 7,776-word list | about 77 | 39 | Fair |
| 8 words from that list | about 103 | 51 | Good |
| A version 4 GUID | 122 | 61 | Good, just under the mark |
| 10 words from that list | about 129 | 64 | Meets the mark |
| 28 lowercase letters | about 131 | 65 | Meets the mark |
| 22 letters and digits | about 131 | 65 | Meets the mark |
| 20 characters: upper, lower, digits, symbols | about 131 | 65 | Meets the mark |
| **Generate** button (32 random bytes) | 256 | 128 | Best |

- The mark is **128 bits**. It is this app's convention, not a standard. Below it, the app asks you to change the
  passphrase or continue.
- The app's estimate assumes each character is random. It **overrates** words, names, dates, keyboard patterns,
  substitutions such as `P@ssw0rd` and GUIDs. A passing result does not prove a passphrase is strong.
- A new value needs at least 12 characters.
- Do not reuse a passphrase, and never use an example from any document, including this one and the tests.
- **Generate** shows the result but does not store it. Save it in a password manager, or you lose the value.
- For scale only: at an assumed billion guesses a second, searching all of 51 bits takes about 26 days, 77 bits
  about 4.8 million years. Real rates depend on hardware and on the slow key derivation.

## Why the design is quantum safe

"Quantum safe" here means **designed to resist the known quantum attacks**. It is not a proof, and no review has yet
confirmed it.

### The two quantum threats

- **Shor's algorithm** breaks RSA and elliptic-curve cryptography outright on a large enough quantum computer.
- **Grover's algorithm** speeds up brute-force search by about a square root. It roughly halves the effective bits
  of a symmetric key, and long keys absorb that.

### Values encrypted by this app

| Layer | Choice | Why it holds up |
| --- | --- | --- |
| Encryption | AES-256-GCM-SIV | Symmetric, so Shor does not apply; 256-bit key leaves about 128 bits against Grover |
| Key derivation | KMAC256 or HMAC-SHA-512 | Hash-based; no number-theory assumption |
| Commitment tag | 256 bits (KMAC256 or HMAC) | Binds a value to one key |
| Passphrase stretching | PBKDF2, Argon2id, scrypt | Symmetric; raises the cost of each guess |
| Recipient keys | ML-KEM-1024 (FIPS 203) | Module-lattice problem with no known efficient quantum attack; NIST category 5 |
| Token signatures | ML-DSA-87 (FIPS 204) or HMAC-SHA-512 | Lattice or symmetric; neither falls to Shor |

No RSA or elliptic curve protects a value, **except** when you choose Azure Key Vault (RSA).

### The AQS protocol family

The full AQS sessions, which this app does **not** run, are built so that one mathematical breakthrough does not
break a session ([details](../README.md)):

- **Key establishment (CS-17, default):** ML-KEM-1024 (lattices) + HQC-256 (error-correcting codes) + X448
  (elliptic curve). The secrets are combined, so an attacker must break all of them. X448 alone would fall to Shor;
  it is there as cover against a classical break of the newer schemes.
- **Authentication:** ML-DSA-87; CS-20 and CS-21 add hash-based SLH-DSA (FIPS 205), and CS-22 adds static
  ML-KEM and HQC keys.

AQS is not a new cipher: it composes established primitives. The composition is the part that needs review.

### Where the quantum-safe claim stops

- A **weak passphrase** can be guessed, with or without a quantum computer.
- **Azure Key Vault (RSA)** is not quantum safe. The app warns before using it.
- With **any cloud service**, the data key crosses the provider's TLS connection. Unless that uses post-quantum key
  exchange, traffic recorded now could expose it later.
- Lattice and code problems are believed hard, not proven hard. HQC-256 is not yet a published standard.
- CS-17 to CS-21 sessions use the CS-16 record layer, not the KMAC256 layer their specifications describe (a known
  item in [SECURITY.md](../SECURITY.md)).

## Known weaknesses

| Weakness | What it means |
| --- | --- |
| Offline guessing | Anyone holding a value can try passphrases; the app lets you continue past its warning |
| Memory and clipboard | Passphrases and text cannot be reliably wiped; copies may reach clipboard history |
| Private keys on disk | ML-DSA and ML-KEM keys are DPAPI-protected, so malware running as you can read them |
| Key files | Not encrypted; whoever copies one can use it |
| ML-KEM values | Anyone with the public key can create one, so it does not show who sent it |
| JWT claims | `iss` and `aud` are not checked |
| Unsigned exe | A tampered copy could be passed around; build from source |
| Library internals | Uses reflection; a library change can break it |

A compromised PC defeats all of the above. Reports that show a way past these, or anything not listed, are welcome.

## Verification status

| Area | Status |
| --- | --- |
| `tests/` | Encryption, tokens, window behaviour; in CI on Windows, and they need Windows 11 24H2 or Server 2025 |
| Cloud providers | Stand-ins only; **never run against a real cloud key** |
| Windows 10, moving values between PCs | Not tested |
| Argon2id, scrypt, JWT against other tools | Not tested |
| Independent security review | **None** |

For setup, cloud permissions, stored files and formats, see [system.guide.md](system.guide.md).
