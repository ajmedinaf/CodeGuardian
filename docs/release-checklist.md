# Release checklist

For cutting a release from `launch/ready`. The release workflow builds
standalone executables for Windows, Linux and macOS, signs the Linux archive
and `SHA256SUMS.txt` with Sigstore/Cosign (keyless), attaches GitHub build
provenance attestations, and publishes a GitHub Release. It refuses to
republish a version that already has a release.

## 0. Decide the version first — the `v2.0.0` tag already exists

`pyproject.toml` and `codeguardian/__init__.py` both say `2.0.0`, **but a
local `v2.0.0` tag already exists and points at the older commit `07daeb7`**
(the first release-workflow commit), not at the current code. Before
anything else, check what is on GitHub:

```bash
git ls-remote --tags origin
gh release view v2.0.0 --repo ajmedinaf/CodeGuardian
```

- **No `v2.0.0` release on GitHub** (tag only, or nothing): proceed with
  2.0.0 below. If the tag exists remotely pointing at `07daeb7`, delete it
  before re-tagging the release commit:
  `git push origin :refs/tags/v2.0.0` (only safe because nothing was ever
  published from it — confirm that first).
- **A `v2.0.0` release is already published:** do not move the tag or replace
  assets; installed copies verify checksums and attestations against them.
  Bump to `2.0.1` (or `2.1.0`) instead: edit `version` in `pyproject.toml`
  and `__version__` in `codeguardian/__init__.py`, regenerate the SBOM
  (`python scripts/sbom.py`), rename
  `docs/release-notes-v2.0.0.md` and update its heading, and use the new
  version everywhere below.

## 1. Version coherence (single source of truth, checked)

The version lives in exactly two places and everything else derives from
them. Verify they agree and nothing else hard-codes a stale version:

```bash
grep -n '^version' pyproject.toml
grep -n '__version__' codeguardian/__init__.py
python scripts/sbom.py --check   # SBOM carries the same version
```

Derived automatically: `codeguardian --version`, the Windows PE version
resource (`scripts/windows_version.py` reads `pyproject.toml`), archive
names and the release tag in `.github/workflows/release.yml` (both read
`pyproject.toml`), SARIF/HTML report version strings.

## 2. Gates on the release commit

```bash
python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
ruff check .
python -m pytest -q
node --check codeguardian/ui/app.js
python -m codeguardian scan . --fail    # CodeGuardian finds nothing in itself
python scripts/sbom.py --check
python -m codeguardian --version        # must print the release version
```

Also smoke-test the demo once (`python -m codeguardian demo`, accept and
undo one fix) — CI covers this in a real browser, but look at it yourself
before a release.

Known supply-chain gap to close or consciously accept before the first
signed release: the workflow installs PyInstaller unpinned
(`pip install --upgrade pip pyinstaller`). Pin it (exact version, ideally
with hashes) in `.github/workflows/release.yml` — see
[apply-release-workflow.md](apply-release-workflow.md); the SBOM records it
as unpinned until then.

## 3. Land the code and the workflow

1. Merge `launch/ready` into `main`. The workflow file itself cannot be
   pushed by the automation token (no `workflows` permission); the owner
   applies it by hand following
   [apply-release-workflow.md](apply-release-workflow.md). Do this **before**
   tagging: a tag pushed while the old workflow is on `main` builds with the
   old workflow.
2. Confirm CI is green on `main` and the new workflow is registered:
   `gh workflow list --repo ajmedinaf/CodeGuardian`.

## 4. Tag and watch

```bash
git checkout main && git pull
git tag v2.0.0
git push origin v2.0.0
gh run watch --repo ajmedinaf/CodeGuardian   # or watch the Actions tab
```

The `publish` job first checks whether the release already exists and does
nothing if so. If SignPath signing has been enabled (see
[signing.md](signing.md)), the Windows leg waits up to one hour for the
manual signing approval — approve it promptly after checking the version and
commit, or the job times out and nothing is published.

## 5. Verify the published release (do not skip)

Download everything and verify, exactly as a user would. Full commands and
expected output are in
[apply-release-workflow.md](apply-release-workflow.md#verify-the-first-release)
and [signing.md](signing.md). The release must contain:

- `CodeGuardian-2.0.0-windows-x86_64.zip`
- `CodeGuardian-2.0.0-linux-x86_64.zip`
- `CodeGuardian-2.0.0-macos-arm64.zip`
- `SHA256SUMS.txt`
- `CodeGuardian-2.0.0-linux-x86_64.zip.sigstore.json`
- `SHA256SUMS.txt.sigstore.json`

Checks: `sha256sum --check SHA256SUMS.txt`; Cosign `verify-blob` on the
Linux ZIP and on `SHA256SUMS.txt` with the identity pinned to
`release.yml@refs/tags/v2.0.0`; `gh attestation verify` on each ZIP. Then
run each platform binary once (`--version`, `scan` on a sample folder, open
the demo) — at minimum the ones you have hardware for, and say in the
release notes if a platform was not smoke-tested.

## 6. Publish the notes

The workflow creates the release with short generated notes. Replace/extend
them with [release-notes-v2.0.0.md](release-notes-v2.0.0.md):

```bash
gh release edit v2.0.0 --repo ajmedinaf/CodeGuardian \
  --notes-file docs/release-notes-v2.0.0.md
```

If SignPath signing was active for this release, keep the attribution line
the workflow added ("Free code signing provided by SignPath.io, certificate
by SignPath Foundation") in the notes.

## 7. After publishing

- From the previous version, run `codeguardian update --check` and one real
  `codeguardian update` to prove the self-update path against the new
  release (checksum + attestation).
- If the release is broken: do not move the tag or swap assets. Mark it as
  a pre-release or delete the release, fix forward, and ship a patch version.
  Users who already downloaded keep verifying against what they fetched.
- Bump the version on `main` to the next development version only when work
  on it starts; the SBOM and notes are regenerated per release.
