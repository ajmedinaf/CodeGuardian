# Getting started

CodeGuardian finds security problems with deterministic rules, proposes a
patch per finding, and changes nothing until you press **Accept**. Every
change can be undone while the app runs. Commit your work first.

## 1. Try the demo (offline, 1 minute)
Needs Python 3.11+, no dependencies/accounts/API keys:
```bash
git clone https://github.com/ajmedinaf/CodeGuardian
cd CodeGuardian
python -m codeguardian demo
```
Your browser opens on a deliberately vulnerable sample shop (throwaway copy).
Scan, diffs, checks, Accept and Undo are real; the two AI answers are samples.
No browser? `python -m codeguardian demo --no-browser` prints the local URL
(127.0.0.1 only, per-launch token — open that exact address).

## 2. Review your code
```bash
python -m pip install .
codeguardian /path/to/project     # or: codeguardian .  /  a public repo URL
```
Keys: J/K move, A accept, R reject, / search. Rejecting never writes a file.
Standalone release ZIPs (Windows/Linux/macOS) need no Python; verify them
against SHA256SUMS.txt — see signing.md. Windows/macOS builds are not yet
signed/notarized, so SmartScreen/Gatekeeper may warn (see faq.md).

## 3. Optional local AI
Rule fixes work without AI. For judgement calls:
```bash
codeguardian models            # tiers for this machine
codeguardian models activate   # one-time verified download, then offline
codeguardian . --model-tier pro
```
Code never leaves the machine. Cloud AI is opt-in by name only:
`codeguardian . --ai anthropic` (ANTHROPIC_API_KEY) or `--ai openai`.

## 4. CI
```bash
codeguardian scan . --fail                     # exit 1 on any finding
codeguardian scan . --write-baseline           # once; commit the baseline
codeguardian scan . --baseline --fail          # fail only on NEW findings
codeguardian scan . --sarif out.sarif --report report.html --json
codeguardian audit verify .                    # decision-log hash chain
codeguardian update --check
codeguardian --version
```

Repeat scans reuse findings for unchanged files from a per-user cache
(never source code or snippets) and analyse the rest in parallel.
`--no-cache` / `--jobs 1` (on `review` and `scan`) force a full
sequential scan; results are identical either way.
