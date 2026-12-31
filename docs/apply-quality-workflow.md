# Applying the quality-gates workflow change (owner action required)

The `quality` branch adds strict typing (`python -m mypy`, config in
`pyproject.toml`) and a coverage floor (`python -m coverage report`,
`fail_under = 88`). The CI workflow should run both, but workflow files
cannot be pushed by the automation that prepared the branch (the token has
no `workflows` permission; see `apply-release-workflow.md` for the same
situation with `release.yml`). The repository owner has to land this change.

## What to change in `.github/workflows/codeguardian-quality-gates.yml`

In the `test` job, after the existing `ruff check .` step, add:

```yaml
      - run: python -m mypy
      - run: python -m coverage run -m pytest -q
      - run: python -m coverage report
```

and remove the now-duplicated plain `python -m pytest -q` step (coverage
runs the same suite). The self-scan step (`codeguardian scan . --fail`)
stays as it is.

## Dependency lock first

CI installs dev tools from the hash-locked `requirements.txt`, which does
not contain `mypy` or `coverage` yet. Before adding the steps above,
regenerate the lock with both tools included and hashes for every wheel,
e.g. with pip-tools:

```bash
pip-compile --generate-hashes --extra dev -o requirements.txt pyproject.toml
```

Review the diff (it should only add `mypy`, `coverage` and their
dependencies: `mypy_extensions`, `pathspec`, `tomli` on old Pythons), then
push the workflow change with credentials that may modify workflows (SSH
key, or a token with the `workflow` scope), as in
`apply-release-workflow.md` Option A. Alternatively paste the two steps in
the GitHub web UI (Option B there).

## Verify

```bash
gh workflow list --repo ajmedinaf/CodeGuardian
gh run list --workflow codeguardian-quality-gates.yml --limit 1
```

The `test` job must show the `mypy` and `coverage report` steps green on
both Python versions in the matrix.

## Pre-existing self-scan findings in release.yml

`codeguardian scan . --fail` currently reports three `ci/unpinned-action`
findings, all in `.github/workflows/release.yml` (`actions/upload-artifact@v4`,
`actions/download-artifact@v4`, `actions/attest-build-provenance@v2`). They
pre-date the `quality` branch (present on `main`) and live in a workflow
file, so they are left for the owner together with the change above: pin
each action to its full commit SHA (with the version as a trailing comment,
as `actions/checkout` already is in that file) and the self-scan returns
to zero.
