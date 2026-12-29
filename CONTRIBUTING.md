# Contributing

Thank you for looking at AQS. The most valuable contributions right now are **independent review and attempts to break it**. Code comes second.

## Security issues

Do **not** open a public issue. Follow [SECURITY.md](SECURITY.md).

## Review and cryptanalysis

- Open an issue (or a discussion) per finding.
- Name the profile and specification section, for example `AQS-CS-22 §4`, and the threat-model assumption it touches ([docs/AQS-Threat-Model.md](docs/AQS-Threat-Model.md)).
- The open questions we most want answered are in [docs/AQS-Tech-Guide.md §36.5](docs/AQS-Tech-Guide.md).
- A failing test is the most useful form of a finding.

## Code changes

1. Build and run the whole suite before sending a change:

   ```sh
   dotnet build tests/System.Aqs.Cipher.Tests -c Release
   dotnet run --project tests/System.Aqs.Cipher.Tests -c Release --no-build
   ```

2. Any change to a wire format, key schedule or label requires a **new profile version**, a specification, and new vectors from `tools/aqs_cs11_reference.py`. Existing vector files must regenerate unchanged.
3. Regenerate the analysis manifest when you change a file it pins:

   ```sh
   python -I tools/aqs_submission_manifest.py --out docs/analysis/aqs-analysis-manifest-v1.0.json
   ```

4. Keep claims honest. Documentation that overstates what the code does is treated as a defect.

## Sign-off (DCO)

Contributions are accepted under the [Apache License 2.0](LICENSE). Every commit must carry a `Signed-off-by:` line, which certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you have the right to submit the work under the project's license.

```sh
git commit -s -m "Describe the change"
```
