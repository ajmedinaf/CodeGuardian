# Applying the release workflow (owner action required)

The new `.github/workflows/release.yml` (Sigstore/Cosign signing of the Linux
archive and `SHA256SUMS.txt`, GitHub build provenance attestations, and
SignPath Authenticode signing for Windows gated on repository variables)
exists locally in commit `e7ffff5` on the `launch/ready` branch:

```bash
git show --stat e7ffff5
# .github/workflows/release.yml | 149 ++++++++++++++++++++++++++++++++++++------
```

It cannot be pushed by the automation that prepared it: the token it uses
has no `workflows` permission, and GitHub rejects pushes that create or
modify workflow files without it ("refusing to allow an OAuth App to create
or update workflow … without `workflow` scope" or similar). The repository
owner has to land that one file. Two ways; pick one.

## Option A — push the branch with your own credentials (preferred)

This lands the workflow together with the rest of `launch/ready` through a
normal pull request.

```bash
cd CodeGuardian
git fetch origin
git checkout launch/ready
git push origin launch/ready
```

Push with credentials that may modify workflows: an SSH key, or an HTTPS
personal access token with the `workflow` scope (classic) / "Workflows:
read and write" (fine-grained). Then open and merge the pull request:

```bash
gh pr create --base main --head launch/ready \
  --title "CodeGuardian 2.0.0: launch readiness" \
  --body "Includes the signed release workflow (e7ffff5)."
gh pr merge --merge   # after CI is green and you have reviewed the diff
```

If `launch/ready` was already merged into `main` except for the workflow,
cherry-pick just that commit instead:

```bash
git checkout main && git pull
git cherry-pick e7ffff5
git push origin main
```

## Option B — paste the file in the GitHub web UI

1. Print the exact file content locally:

   ```bash
   git show e7ffff5:.github/workflows/release.yml
   ```

2. On GitHub, open the repository → `.github/workflows/release.yml` → the
   pencil (Edit) icon. Select all, delete, and paste the printed content.
   (If the file does not exist on `main` yet: **Add file → Create new
   file**, name it `.github/workflows/release.yml`, paste.)
3. Review the diff the web editor shows: it must match
   `git show e7ffff5` — Cosign install/sign steps, attestation step,
   SignPath steps gated on `vars.SIGNPATH_ORGANIZATION_ID`, and
   `id-token: write` + `attestations: write` only on the `publish` job.
4. Commit directly to `main` (or to a branch + PR) with a message such as
   `Sign Linux releases with Sigstore, prepare SignPath for Windows`.

While you are in that file, consider closing the one known gap before the
first signed release: PyInstaller is installed unpinned
(`python -m pip install --upgrade pip pyinstaller`). Pinning it to an exact
version (ideally with `--require-hashes`) makes the signed artifact
reproducible; the SBOM (`docs/sbom.cdx.json`) records it as unpinned until
then.

## Confirm the workflow is live

```bash
gh workflow list --repo ajmedinaf/CodeGuardian
gh workflow view release.yml --repo ajmedinaf/CodeGuardian
```

"Release executables" must be listed and active. Only then tag the release
(see [release-checklist.md](release-checklist.md) — note the existing local
`v2.0.0` tag pointing at an older commit, which must be resolved first).

## Verify the first release

After the tag workflow finishes, download the release assets and verify them
exactly as a user would:

```bash
mkdir cg-verify && cd cg-verify
gh release download v2.0.0 --repo ajmedinaf/CodeGuardian
ls
# CodeGuardian-2.0.0-windows-x86_64.zip
# CodeGuardian-2.0.0-linux-x86_64.zip
# CodeGuardian-2.0.0-linux-x86_64.zip.sigstore.json
# CodeGuardian-2.0.0-macos-arm64.zip
# SHA256SUMS.txt
# SHA256SUMS.txt.sigstore.json

sha256sum --check SHA256SUMS.txt
# CodeGuardian-2.0.0-windows-x86_64.zip: OK
# CodeGuardian-2.0.0-linux-x86_64.zip: OK
# CodeGuardian-2.0.0-macos-arm64.zip: OK
```

Cosign keyless verification. The identity must be pinned to this workflow at
this tag — a valid Sigstore signature from any other identity proves
nothing. Install cosign v3.x first
(<https://docs.sigstore.dev/cosign/system_config/installation/>):

```bash
cosign verify-blob \
  --bundle CodeGuardian-2.0.0-linux-x86_64.zip.sigstore.json \
  --certificate-identity "https://github.com/ajmedinaf/CodeGuardian/.github/workflows/release.yml@refs/tags/v2.0.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  CodeGuardian-2.0.0-linux-x86_64.zip
# Verified OK

cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity "https://github.com/ajmedinaf/CodeGuardian/.github/workflows/release.yml@refs/tags/v2.0.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt
# Verified OK
```

If the release was instead published by manually dispatching the workflow
from `main`, the identity ends in `@refs/heads/main` rather than
`@refs/tags/v2.0.0`; verify with that exact string. Do not loosen the check
to a regexp over the whole repository.

Build provenance attestation (all three ZIPs):

```bash
gh attestation verify CodeGuardian-2.0.0-linux-x86_64.zip \
  --repo ajmedinaf/CodeGuardian \
  --signer-workflow ajmedinaf/CodeGuardian/.github/workflows/release.yml
gh attestation verify CodeGuardian-2.0.0-windows-x86_64.zip \
  --repo ajmedinaf/CodeGuardian \
  --signer-workflow ajmedinaf/CodeGuardian/.github/workflows/release.yml
gh attestation verify CodeGuardian-2.0.0-macos-arm64.zip \
  --repo ajmedinaf/CodeGuardian \
  --signer-workflow ajmedinaf/CodeGuardian/.github/workflows/release.yml
```

Each must report a verified attestation for the digest. This is the same
check `codeguardian update` performs before installing an update.

## What to expect from SignPath

Nothing, on the first release — and that is by design:

- The SignPath steps are gated on the repository variable
  `SIGNPATH_ORGANIZATION_ID`. Until it (and the other `SIGNPATH_*` values)
  are configured, those steps are skipped and the Windows executable ships
  **unsigned**. SmartScreen may warn on download; the ZIP is still covered
  by the Cosign-signed `SHA256SUMS.txt` and the provenance attestation.
- Publishing this first unsigned Windows release is actually a prerequisite:
  SignPath Foundation requires the project to already be released in the
  form to be signed. The full application/configuration runbook is in
  [signing.md](signing.md). The Windows PE version resource SignPath
  requires (product name/version) is already produced by
  `scripts/windows_version.py` in the workflow.
- Once approved and configured, every release needs a **manual approval**
  of the signing request in SignPath (Foundation policy). The Windows job
  waits up to one hour; if nobody approves, it times out and the release is
  not published — re-run the workflow and approve promptly. The signed
  executable is packaged before checksumming, so the ZIP hash covers the
  signed binary, and the release notes automatically gain the attribution
  line "Free code signing provided by SignPath.io, certificate by SignPath
  Foundation".
- Verify a signed Windows build after unzipping:
  `Get-AuthenticodeSignature .\codeguardian.exe` in PowerShell must show
  `Status: Valid` with signer **SignPath Foundation**. A valid signature
  proves origin, not reputation: SmartScreen may still warn until the
  certificate builds download history.
- To switch signing off again, delete the `SIGNPATH_ORGANIZATION_ID`
  variable; releases go back to shipping the unsigned executable. Never set
  that variable before the other `SIGNPATH_*` values and the artifact
  configuration exist — it is the on-switch.
