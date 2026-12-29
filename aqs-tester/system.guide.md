# AQS Console: System Guide

AQS Console is a Windows desktop app (.NET 10, WinForms) that encrypts, decrypts and issues tokens using the
AQS-CS record layer from the AQS library.

> **Research only.** AQS has had no independent security review. Do not use this app to protect real data.

## 1. What it is, and is not

- It **runs** the record layer of the selected profile: key derivation, AES-256-GCM-SIV and a commitment tag.
- It **does not run** the AQS handshake (ML-KEM, HQC, X448, ML-DSA key exchange and authentication).
- Its output formats are its own. It cannot open data from a live AQS session.

## 2. Requirements

| Need | Requirement |
| --- | --- |
| Run `AqsConsole.exe` | 64-bit Windows; .NET is bundled |
| AQS-CS-17 to 22, ML-KEM, ML-DSA | Windows 11 24H2 or Server 2025 |
| AQS-CS-2, 3, 11 to 16 | Older Windows editions that .NET 10 supports (default there: CS-16; not yet tested) |
| Build from source | .NET 10 SDK and this repository |

## 3. Everyday use

1. Choose **Encrypt** or **Decrypt**, a profile and a **Key source**.
2. Enter the value and whatever the key source asks for. **Generate** creates a 256-bit random passphrase and
   shows it; save it, because the app does not.
3. Press **GO**, then **Copy output**.

- The default profile is AQS-CS-17. Profile numbers are version labels, not security rankings.
- Pasting an encrypted value switches to Decrypt and selects its profile. Among local key sources it also selects
  the right one. Cloud and JWT sources are never selected for you.
- A value to encrypt can be up to 1,000,000 characters. A passphrase for new values needs at least 12.
- The right-hand panel describes the algorithms in use and recommends a profile by use case.

## 4. Key sources

| Key source | How the key is produced | Needed to decrypt | Works on another PC |
| --- | --- | --- | --- |
| Passphrase (PBKDF2) | PBKDF2-HMAC-SHA-512, 600,000 rounds | Passphrase | Yes |
| Passphrase (Argon2id) | 64 MiB, 3 passes, 4 lanes | Passphrase | Yes |
| Passphrase (scrypt) | N=2^17, r=8, p=1 | Passphrase | Yes |
| Key file | 256 random bits, HKDF-SHA-512 | Key file | Yes, with the file |
| Key file + passphrase | Argon2id output and file key, HKDF-SHA-512 | Both | Yes, with both |
| ML-KEM-1024 recipient key | Encapsulation to a public key | Recipient's private key | No |
| Google Cloud KMS | Random data key, wrapped by KMS | Cloud permission | Yes, after sign-in |
| Azure Managed HSM | Random data key, wrapped with AES-256 | Cloud permission | Yes, after sign-in |
| Azure Key Vault (RSA) | Random data key, wrapped with RSA-OAEP-256 | Cloud permission | Yes, after sign-in |
| AWS KMS | Random data key, wrapped by KMS | Cloud permission | Yes, after sign-in |

For JWT sources, see section 6.

## 5. Cloud setup

The app stores no credentials. Each user signs in with their own identity.

| Provider | Key name to paste | Permission | Sign in |
| --- | --- | --- | --- |
| Google | `projects/…/locations/…/keyRings/…/cryptoKeys/…` | Encrypter/Decrypter on the key | `gcloud auth application-default login` |
| Azure Managed HSM | `https://<hsm>.managedhsm.azure.net/keys/<key>` | *Managed HSM Crypto User* | `az login` |
| Azure Key Vault | `https://<vault>.vault.azure.net/keys/<key>` | get, wrapKey, unwrapKey | `az login` |
| AWS | `arn:aws:kms:<region>:<account>:key/<id>` | `kms:Encrypt`, `kms:Decrypt` | `aws sso login` or `aws configure` |

- The app calls a provider only if the key named in a value matches the one you entered.
- Azure values record the key version, so keep old versions enabled after rotating.
- AWS needs a key ARN, not an alias.
- Azure Managed HSM is billed by the hour, even when idle.

## 6. JWT

| Key source | Signature | With "Encrypt the token" | Verifier needs |
| --- | --- | --- | --- |
| JWT: HS512 | HMAC-SHA-512 from a passphrase | AQS Console value | Passphrase and this app |
| JWT: ML-DSA-87 | FIPS 204 | Compact JWE | Public key (and passphrase for a JWE) |

- **Create:** enter claims as JSON. `iat`, `exp` and `jti` are added if missing. Default lifetime is 60 minutes.
- **Open & verify:** checks the signature, `exp` and `nbf`. It does **not** check `iss` or `aud`.
- The JWE uses `alg` `AQS-PBKDF2-HS512` and `enc` `AQS-CS-n`. Standard JWT libraries cannot open it.

## 7. Quantum safety

| Item | Status |
| --- | --- |
| AES-256, SHA-2, KMAC256, Argon2id, scrypt | No known quantum break beyond Grover's square-root speed-up |
| Passphrase-based sources | Only as strong as the passphrase |
| Key file | 256-bit random key |
| ML-KEM-1024, ML-DSA-87 | Believed safe (module lattices) |
| Google, AWS, Azure Managed HSM | Wrapping is AES-256; the TLS connection may not be post-quantum |
| Azure Key Vault (RSA) | **Not quantum safe** |

When creating a value, the app asks you to change or continue if the passphrase is estimated below **128 bits**, or
if Azure Key Vault (RSA) is selected. The 128-bit mark is this app's convention. The estimate assumes random
characters, so a long phrase of common words can pass and still be weak.

## 8. Files the app keeps

All are under `%APPDATA%\AqsConsole\`, apart from key files, which you place yourself.

| File | Contents | If lost |
| --- | --- | --- |
| `settings.json` | Cloud key names and key file path; no secrets | Enter them again |
| `jwt-signing.key` | ML-DSA private key, DPAPI-protected | New public key; verifiers must update |
| `mlkem-recipient.key` | ML-KEM private key, DPAPI-protected | **Values encrypted to it cannot be recovered** |
| `*.aqskey` | 256-bit key, **not encrypted** | **Values using it cannot be recovered** |

DPAPI files open only for the Windows user who created them.

## 9. Value formats

Each is Base64. The profile number is stored in the clear and is bound into the encryption.

| Marker | Layout after the marker |
| --- | --- |
| `AQC1` | profile, salt (16), envelope |
| `AQC2` | profile, key name, wrapped data key, envelope |
| `AQC3` | profile, method, salt (16), ML-KEM ciphertext if used, envelope |

The JWE is `header...ciphertext.tag`, with an empty encrypted key and IV.

## 10. Code map

| File | Responsibility |
| --- | --- |
| `src/Program.cs`, `src/MainForm.cs` | Startup, window, validation, detection, warnings |
| `AqsCrypto.cs` | Value formats, JWE, calls into the library |
| `KeyMethods.cs` | Argon2id, scrypt, key files, ML-KEM |
| `Jwt.cs` | Signing, verification, signing key storage |
| `KeyWrapping.cs` | Cloud interface and saved settings |
| `GoogleKmsWrapper.cs`, `AzureKeyVaultWrapper.cs`, `AwsKmsWrapper.cs` | Cloud providers |
| `ProfileInfo.cs` | Guide panel text and passphrase estimate |

The app reaches the library's per-profile constructors by **reflection**. If the library changes them, GO will show
an error. To add a cloud provider, implement `IKeyWrapper` and list it in `KeyWrappers.All()`.

## 11. Build, test and release

From the repository root:

    dotnet run --project aqs-tester/src -c Release      # run
    dotnet run --project aqs-tester/tests -c Release    # checks
    .\aqs-tester\publish.ps1                            # build aqs-tester\publish\AqsConsole.exe

- Use `publish.ps1`: a plain `dotnet publish` rewrites the lock files, and the script restores them.
- A strong name is applied only if your own `AqsConsole.snk` is in `src/`. Never commit it.
- The exe has **no Authenticode signature**, so SmartScreen may warn on another PC.

## 12. Verification status

See [README.md](README.md#verification-status).

## 13. Troubleshooting

| Message or symptom | What to do |
| --- | --- |
| Needs KMAC256 | Use CS-16 or lower, or a newer Windows. Existing CS-17+ values need the newer Windows |
| Decryption failed | Check the passphrase or key; copy the whole value again |
| It needs another key source | Select the source named in the message |
| No usable cloud credentials | Run the provider's sign-in command from section 5 |
| Signing or decryption key cannot be opened | Use the Windows user who created it |
| SmartScreen warning | Expected for an exe without Authenticode signing |
