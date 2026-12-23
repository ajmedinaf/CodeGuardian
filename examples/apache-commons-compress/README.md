# Case study: Apache Commons Compress 1.28.0 (archived evidence)

These files are the recorded outputs of CodeGuardian **v1** on real SonarQube findings from
Apache Commons Compress 1.28.0 (commit `852d9c23b94127feafc1649d9c7f13d4df338845`), captured in
November 2026. They are kept as a historical record; the v2 code does not regenerate them.

| Recorded run | Outcome | Takeaway |
| --- | --- | --- |
| Jenkins build 5 | One model proposal (`Integer.compare`) passed `test-compile`; no tests run in that build | Compiling is not verifying |
| Jenkins build 7 audit | 6 proposals accepted by static checks, 4 compiled, 3 of those 4 failed existing JUnit tests; the fourth had no matching test | A plausible patch can break behaviour |
| New inference replay | A new proposal failed Java type checking | Static formatting checks are not enough |
| Isolated replay of the build 5 proposal | Baseline and candidate each ran 4,132 tests, 0 failures, 30 skipped | Passing tests is evidence, not proof |

The lesson behind v2: every patch is shown as a diff, a human decides, and tests can be run first.

The archived logs and JSON are copies of local tool outputs, not signed statements. To run the
original scripts, check out the [v1.0.0 release](https://github.com/ajmedinaf/CodeGuardian/releases/tag/v1.0.0).
