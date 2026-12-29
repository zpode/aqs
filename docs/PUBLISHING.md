# Publication checklist

What protects AQS once the repository is public, what is already in this repository, and what only the
maintainer can do on GitHub. Work through section 2 before the repository is made public or announced.

## 1. Already in the repository

| Protection | Where | Against |
| --- | --- | --- |
| Research-status warning | `README.md`, `SECURITY.md`, technical guide section 36 | premature production use |
| Private vulnerability reporting policy, safe harbor, 90-day disclosure | `SECURITY.md` | a flaw being disclosed publicly before a fix |
| Threat model | `docs/AQS-Threat-Model.md` | reports and reviews against the wrong assumptions |
| Name and identifier policy | `TRADEMARKS.md` | forks or weakened protocols presented as AQS or as an AQS-CS profile |
| License, attribution, citation | `LICENSE`, `NOTICE`, `CITATION.cff`, SPDX headers | loss of attribution |
| Exact-byte manifest of the analyzed files | `docs/analysis/` | altered copies passing as the reviewed version |
| Reference vectors from an independent implementation | `tools/aqs_cs11_reference.py`, `docs/vectors/` | modified implementations claiming conformance |
| NuGet lock files with content hashes, nuget.org-only source mapping | `packages.lock.json`, `NuGet.config` | a swapped or look-alike dependency |
| CI: manifest, vector regeneration, Linux and Windows suites; read-only token; actions pinned by commit hash | `.github/workflows/ci.yml` | regressions, and a changed action tag altering the build |
| Group-count guard | `AQS_MIN_GROUPS` in the test runner | a CI run that passes because provider groups were skipped |
| Dependabot | `.github/dependabot.yml` | stale dependency and action pins |
| Issue templates that route vulnerabilities to private reporting | `.github/ISSUE_TEMPLATE/` | exploitable details posted in public issues |
| Code owners, pull request checklist | `.github/CODEOWNERS`, `.github/pull_request_template.md` | unreviewed changes, once branch protection requires it |

## 1a. Content checks before the first public push

- **History.** Earlier versions of `docs/AQS-Research-Plan.md` described the private product AQS came from, and
  `tools/` held two machine-specific scripts. Removing them from the current files does not remove them from
  git history. Publish from a history that never contained them (a fresh first commit, or a rewritten
  history), and keep the full history as a private archive.
- **Citations.** The research plan (sections 10, 11 and 30) cites 2026 mathematical claims and AI-assisted
  results. Open every link and confirm the source exists and says what the text says before publishing.
  A wrong citation costs credibility with exactly the reviewers the project wants.

## 2. Maintainer actions on GitHub

These need the account owner. Do them in this order.

0. **Organization.** AQS is published under the existing `zpode` GitHub organization (display name "zpode-labs"), which will also hold later projects, one repository each. Before the first public repository: set the organization website to `https://zpode.com`, remove any reference to the private product from its description, avatar and public email, require two-factor authentication for all members (Settings → Authentication security), verify `zpode.com` (Settings → Verified and approved domains), and turn off member creation of public repositories. Private vulnerability reporting, branch rules, signing and Dependabot are per-repository settings, so repeat steps 2 to 7 for every new repository. The repository is `zpode/aqs`.
1. **Account security.** Turn on two-factor authentication (a passkey or security key is strongest).
   Taking over the account is the easiest way to publish a backdoored "official" AQS.
2. **Create the repository as private**, push, and confirm CI passes.
   - From the first Windows run, read the line `Passed N AQS validation groups.` and set
     `AQS_MIN_GROUPS: "N"` on the Windows job in `ci.yml`. If N is well below the Linux count, the
     hosted image lacks ML-KEM/ML-DSA, and the Windows job is only a partial check: say so in the README.
3. **Settings → Code security:**
   - Private vulnerability reporting: **on**. `SECURITY.md` depends on it.
   - Dependabot alerts and security updates: **on**.
   - Secret scanning and push protection: **on**.
   - Code scanning (CodeQL default setup): **on**, if offered for the repository.
4. **Settings → Branches → ruleset for `main`:**
   - require a pull request, with code-owner review;
   - require the `ci` checks to pass;
   - block force pushes and deletion;
   - require signed commits, once signing (step 5) works.
5. **Release signing.** Configure a signing key and add it to the account as a *signing* key:
   ```sh
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/<key>.pub
   git tag -s v0.1.0 -m "AQS v0.1.0: research release"
   git push origin v0.1.0
   ```
   Then create the GitHub release from the tag. State in the release notes that it is a research
   release and give the manifest digest.
6. **Settings → General:** under Features, decide whether Discussions are wanted for review questions.
   Under Actions, allow only actions from GitHub and verified creators, and keep the default token read-only.
7. **Make the repository public**, then announce it. Link to the repository itself, never to a fork or a
   copy, so the link readers follow is the one you control.

## 3. Before any package release

- Rename the `System.Aqs.*` namespaces and assemblies: the `System.` prefix is reserved on nuget.org.
- Reserve the package ID prefix on nuget.org, so no one else can publish `Aqs.*` look-alikes there.
- Sign packages, and publish from CI with a scoped API key, never from a workstation.

## 4. After publication

- Watch the Security tab; acknowledge reports within 7 days (`SECURITY.md`).
- Review Dependabot pull requests; a BouncyCastle update changes the lock file, and CI must pass.
- Fixes to a published profile's wire behavior ship as a new profile version, with new vectors.
