# Code signing policy

This page is the code signing policy for CodeGuardian releases. It states
what is signed, how, and how anyone can verify it.

## What is signed, and how

Only release artifacts built by the public GitHub Actions workflow
[`.github/workflows/release.yml`](../.github/workflows/release.yml) in this
repository, on GitHub-hosted runners, are ever signed. Locally built
binaries are never signed. Every GitHub Action used by the workflows is
pinned to a full commit SHA.

| Platform | Signing | Status |
| --- | --- | --- |
| Linux (`linux-x86_64`) | Sigstore/Cosign keyless signing of the release ZIP and of `SHA256SUMS.txt`; a `.sigstore.json` bundle for each is attached to the release | Active |
| Windows (`windows-x86_64`) | Authenticode signing of `codeguardian.exe` through SignPath, before the ZIP is packaged, so the ZIP and its SHA-256 cover the signed executable | Wired up but **inactive** until the SignPath Foundation application is approved and the `SIGNPATH_*` values below are configured; until then the Windows executable ships unsigned |
| macOS (`macos-arm64`) | — | **Not signed.** No Apple Developer ID / notarization; Gatekeeper will warn. Verify macOS downloads with `SHA256SUMS.txt` (itself Cosign-signed) and the GitHub build provenance attestation |

All three platform ZIPs also carry a GitHub build provenance attestation
(`actions/attest-build-provenance`), verifiable with
`gh attestation verify <file> --repo ajmedinaf/CodeGuardian`.

Free code signing provided by SignPath.io, certificate by SignPath Foundation

(That attribution applies once Windows signing is switched on. The same
sentence is added to the GitHub Release notes automatically whenever
SignPath signing is enabled.)

### Team roles

- Authors (committers): @ajmedinaf
- Reviewers: @ajmedinaf — every change from a non-committer is reviewed
  before merging.
- Approvers (approve each signing request): @ajmedinaf

This is currently a one-maintainer project, so one person holds all roles.
Multi-factor authentication is required on both GitHub and SignPath
accounts. If the team grows, this section must be updated before anyone
else signs.

### Privacy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it. CodeGuardian runs locally; see the README for details.

## Verifying the Linux signature (Cosign)

Each release attaches `CodeGuardian-<version>-linux-x86_64.zip.sigstore.json`
and `SHA256SUMS.txt.sigstore.json`. Signing is keyless: there is no
long-lived key. The certificate in the bundle names the exact workflow and
ref that produced the signature, so verification must pin that identity —
a valid Sigstore signature from any other identity proves nothing.

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
(v3.x), download the ZIP and its bundle from the same release, then run
(replacing `<version>` with the release version, e.g. `2.0.0`):

```bash
cosign verify-blob \
  --bundle CodeGuardian-<version>-linux-x86_64.zip.sigstore.json \
  --certificate-identity "https://github.com/ajmedinaf/CodeGuardian/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  CodeGuardian-<version>-linux-x86_64.zip
```

Expected output: `Verified OK`. The same command verifies the checksums
file, which then vouches for the Windows and macOS ZIPs too:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity "https://github.com/ajmedinaf/CodeGuardian/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt
sha256sum --check SHA256SUMS.txt
```

Note on the identity: it contains the ref the workflow ran on. Releases
cut from a `v<version>` tag have the identity above. If a release was
instead published by manually dispatching the workflow from `main`, the
identity ends in `@refs/heads/main` instead of `@refs/tags/v<version>`;
verify with that exact string in that case. Do not loosen the check to a
regexp over the whole repository.

## Verifying the Windows signature (once enabled)

After unzipping, right-click `codeguardian.exe` → **Properties** →
**Digital Signatures**: the signer must be **SignPath Foundation**. Or in
PowerShell:

```powershell
Get-AuthenticodeSignature .\codeguardian.exe | Format-List Status, SignerCertificate
```

`Status` must be `Valid`. SmartScreen may still warn on early downloads of
a new release; a valid signature proves origin, not reputation.

## Maintainer runbook: enabling Windows signing via SignPath Foundation

The workflow side is already done and gated: the SignPath steps run only
when the repository variable `SIGNPATH_ORGANIZATION_ID` is set. What
remains is the human/administrative part. Do it in this order.

### 1. Check eligibility and prepare the public pages

SignPath Foundation's conditions
(<https://signpath.org/terms.html>) require, among others: an OSI-approved
license without commercial dual-licensing (CodeGuardian is MIT), no
malware/potentially unwanted programs, no proprietary components, an
actively maintained project already released in the form to be signed, and
documented functionality on the download page.

Two clauses need explicit attention for this project:

- **"No hacking tools."** The conditions exclude security diagnosis tools
  that actively scan for exploitable vulnerabilities *in the software's
  execution environment*, but explicitly do not prohibit "scanning
  software artifacts during development or testing". CodeGuardian is a
  development-time code review tool: it scans source code on the
  developer's machine and proposes patches a human approves. Say exactly
  that in the application; do not describe it as a vulnerability scanner
  without that context.
- **Code signing policy on the home/download page.** This file is the
  policy, but SignPath requires the term "Code signing policy" plus the
  attribution sentence, team roles, and privacy statement on the project
  home page and download/release pages. Before applying, add a short
  "Code signing policy" section to `README.md` linking here and containing
  the exact attribution line above. (Release notes already get the
  attribution automatically once signing is on.)

Also enable MFA on the GitHub account (and later on SignPath), and make
sure at least one unsigned Windows release is already published, since the
project must already be released in the form to be signed.

### 2. Apply

Apply at <https://signpath.org/apply.html> as the repository owner.
Provide: project name (CodeGuardian), repository URL
(`https://github.com/ajmedinaf/CodeGuardian`), license (MIT), download /
releases URL, what will be signed (the single Windows executable
`codeguardian.exe`, built by GitHub Actions), and the development-time
scanning clarification above. Approval is at SignPath Foundation's
discretion and takes as long as it takes; there is no entitlement.

### 3. Configure SignPath after approval

In the SignPath dashboard (<https://app.signpath.io>), once the
organization exists:

1. Add the predefined **GitHub.com** Trusted Build System to the
   organization and link it to the project. Install the **SignPath GitHub
   App** and grant it access to this repository (required for audit-log
   evaluation).
2. Create/open the **project** for CodeGuardian and note its
   **project slug**. Set the repository URL to this repo.
3. Create an **artifact configuration** (note its **slug**). The workflow
   uploads `dist/codeguardian.exe` with `actions/upload-artifact`, which
   stores it as a ZIP, so the configuration root must be `<zip-file>`
   containing the PE file:

   ```xml
   <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
     <zip-file>
       <pe-file path="codeguardian.exe">
         <authenticode-sign/>
       </pe-file>
     </zip-file>
   </artifact-configuration>
   ```

   Foundation conditions additionally require file metadata restrictions:
   product name set to the project name and product version set to the
   same value in each build, enforced in the artifact configuration
   (e.g. via a `<pe-file-set product-name="CodeGuardian" ...>` with a
   `version` parameter, per
   <https://docs.signpath.io/artifact-configuration/examples>). That in
   turn requires the Windows executable to carry a PE version resource
   with those attributes — PyInstaller only embeds one if given a version
   file, which the build does not do yet. **Before switching signing on,
   add a PyInstaller version file (product name `CodeGuardian`, product /
   file version = release version) to the Windows build and enforce it in
   the artifact configuration.** Do not enable signing with an
   unrestricted configuration to work around this.
4. Create a **signing policy** (note its **slug**, e.g. `release-signing`)
   bound to the SignPath Foundation certificate, with origin verification
   via the GitHub.com trusted build system and **manual approval required
   for every signing request** (Foundation policy; do not disable it).
   Restrict it to this repository's release workflow / `v*` tags if the
   policy options allow.
5. Create an API token for a user with **submitter** permissions on that
   project/signing policy. The token only submits requests; approval is a
   separate human step.

### 4. Configure GitHub

In this repository: **Settings → Secrets and variables → Actions**.

Secret:

| Name | Value |
| --- | --- |
| `SIGNPATH_API_TOKEN` | The SignPath API token from step 3.5 |

Variables (identifiers, not secrets — variables make misconfiguration
visible in logs):

| Name | Value |
| --- | --- |
| `SIGNPATH_ORGANIZATION_ID` | Organization ID from the SignPath dashboard. **Setting this variable is the on-switch**: the signing steps run only when it is non-empty. Set it last, after the others |
| `SIGNPATH_PROJECT_SLUG` | Project slug from step 3.2 |
| `SIGNPATH_SIGNING_POLICY_SLUG` | Signing policy slug from step 3.4 |
| `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` | Artifact configuration slug from step 3.3 (required by the workflow as configured; do not leave empty) |

### 5. Every release after that

1. Push the `v<version>` tag as usual. The Windows build leg uploads the
   unsigned executable as a workflow artifact and submits a signing
   request, then waits (up to one hour) for completion.
2. **Approve the signing request manually** in SignPath (the action's log
   links the request). Check it is the expected version/commit before
   approving. If nobody approves within the hour, the Windows job times
   out and the release is not published — re-run the workflow and approve
   promptly.
3. The signed executable is packaged into the Windows ZIP; checksums,
   provenance, Cosign bundles, and the release are produced as usual.
4. Sanity-check the published Windows ZIP: signature `Valid`, signer
   SignPath Foundation (see verification above).

To switch signing off again, delete the `SIGNPATH_ORGANIZATION_ID`
variable; releases go back to shipping the unsigned executable.

## References

- SignPath Foundation conditions: <https://signpath.org/terms.html>
- SignPath GitHub integration (action inputs, trusted build system):
  <https://docs.signpath.io/trusted-build-systems/github>
- Artifact configuration syntax/examples:
  <https://docs.signpath.io/artifact-configuration/syntax> and
  <https://docs.signpath.io/artifact-configuration/examples>
- Sigstore/Cosign blob signing and verification:
  <https://docs.sigstore.dev/cosign/signing/signing_with_blobs/>
