# Names and trademarks

"**AQS**", "**Advanced Quantum-Safe Cryptography**" and the profile identifiers "**AQS-CS-*n***" are the names of this project and its protocol profiles, used by its author, Edzel Buhisan, since December 2026. They are not registered trademarks. The [Apache License 2.0](LICENSE) covers the code and documentation. **It grants no rights to these names** (§6).

This policy exists so that everyone can tell the original project and its published profiles apart from modified versions. It does not limit what the license lets you do with the code.

## Allowed without asking

- **Referring to the project:** "a review of AQS-CS-22", "benchmarks of AQS", "based on AQS", "derived from AQS", "compatible with AQS-CS-17".
- **Redistributing unmodified copies** under their original names.
- **Using the profile identifiers inside protocol messages** (for example the `"AQS-CS-22 …"` derivation labels and the `AQH22`/`AQSC` message tags), in an implementation that follows the published specification exactly and reproduces its test vectors. These strings are functional; interoperable implementations need them.

## Not allowed without written permission

- **Naming a modified version, fork, product or service "AQS"**, "Advanced Quantum-Safe Cryptography", or anything confusingly similar.
- **Using an AQS-CS profile identifier for a protocol that differs from its published specification** in any wire format, key schedule or label. A modified protocol must use its own identifiers, so that no one mistakes it for, or interoperates by accident with, the reviewed profile.
- **Implying endorsement**, review or certification by this project when none was given.

## Attribution

The Apache License 2.0 already requires redistributions to keep the copyright notices and the [NOTICE](NOTICE) file. When you describe work derived from AQS, please also cite it ([CITATION.cff](CITATION.cff)).

To ask for permission, open an issue in this repository (<https://github.com/zpode/aqs>).
