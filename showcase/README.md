# CodeGuardian Showcase

The showcase is a static, read-only interface for exploring CodeGuardian's recorded evidence and opening your own JSON review/verification reports. It runs in the browser; selected report files are not transmitted to a server.

On Windows, from the repository root:

```powershell
.\scripts\serve-showcase.ps1
```

Or serve the repository explicitly from any working directory:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory /path/to/CodeGuardian
```

Open `http://127.0.0.1:8000/showcase/`. The built-in Apache cases load the **original, archived** JSON artifacts under `examples/apache-commons-compress/evidence/`. This interface never executes a scan, a model or tests. Links beneath each result open the actual evidence and available Maven/JUnit logs.

For a new analysis, install the core product and run `codeguardian` followed by `codeguardian-verify` as described in the [root README](../README.md). Then use **Choose JSON reports** in the showcase to view their JSON outputs. You can choose multiple proposals from one review; each is paired with the corresponding candidate by commit, issue key and patched-file hash. When available, the viewer also checks that the loaded review JSON matches the SHA-256 recorded in the verification JSON.

The local viewer reports what the uploaded files claim. It does not independently rerun builds, verify their log files or prove semantic correctness. A verification result is not an authorization to deploy.

No Node, npm or frontend build step is required. Serve the repository root so the static page can read the archived evidence using relative URLs. Opening the HTML directly through `file://` may block JSON fetches due to browser security restrictions.

## Visual and interaction guidelines

The **Field Notes** interface presents real evidence using a technical editorial layout, a paper-and-ink palette, a readable code diff and a verification ledger. The visual and interaction system applies the [GoogleChrome Modern Web Guidance](https://github.com/googlechrome/modern-web-guidance) for responsive design, typography, color and accessibility. Native buttons, links, selects and file inputs support keyboard and assistive interactions, with visible focus states and reduced-motion handling.

The archived exhibits are a product demonstration; real SonarQube reviews and isolated test execution are performed through the CLI. The local JSON viewer lets developers inspect their own results.

## Publish for recruiters

The repository also contains a root `index.html` redirect and a `.nojekyll` marker. When you decide to make the repository publicly accessible, GitHub Pages can serve the demo using **Settings → Pages → Deploy from a branch → main / (root)**. Your Pages repository URL will redirect to `/showcase/`. Review the files you intend to publish first: the page and its evidence links are static, so published JSON reports and logs become publicly accessible.
