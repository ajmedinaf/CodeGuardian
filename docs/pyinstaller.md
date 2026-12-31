# PyInstaller on Linux: onefile vs onedir (measured)

Measured 2026-12-31 in a clean venv on Linux x86_64 (4 CPUs, container,
glibc 2.39), Python 3.12.3, PyInstaller 6.22.3, with the same entry point
and `--add-data` (`codeguardian/ui`, `codeguardian/demo`) as the release
workflow. Startup is the median of 5 runs after one warm-up run (range in
parentheses); the page cache could not be dropped in the container, so
these are warm-disk numbers — the first run of each binary was within
0.04 s of its median. The scan fixture is a two-file project, `--no-cache
--jobs 1`.

| | onefile (current release) | onedir |
| --- | --- | --- |
| Artifact on disk | 13.8 MB single file | 32.8 MB folder |
| ZIP (deflate) | 13.6 MB | 13.8 MB |
| `--version` startup | 0.53 s (0.52–0.57) | 0.27 s (0.27–0.28) |
| `scan` startup + run | 0.56 s (0.56–0.58) | 0.29 s (0.29–0.30) |
| Build time | 15 s | 9 s |

Both binaries were verified end to end on Linux: `--version` prints
`2.0.0`, `scan` reports the fixture finding, and `demo --no-browser`
serves the review page (HTTP 200) offline. The update path and
antivirus/extraction behaviour on Windows/macOS were not measured here.

## Recommendation

Download size is a wash (0.2 MB apart as ZIPs); onedir starts about twice
as fast because it skips onefile's self-extraction to a temp folder on
every invocation — that matters most for repeated CI `scan` runs and for
the VS Code extension shelling out to the CLI. Onefile remains simpler to
distribute and sign as a single file. Switching the release workflow to
onedir is a packaging decision (ZIP layout, signing, `codeguardian
update` expectations) and is deliberately not done here; if it happens,
re-measure on Windows and macOS first, where extraction and Gatekeeper /
SmartScreen behaviour differ.
