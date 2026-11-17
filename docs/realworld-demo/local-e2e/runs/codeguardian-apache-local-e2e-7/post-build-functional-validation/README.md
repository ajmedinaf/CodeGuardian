# Independent functional validation after Jenkins #7

This is a **separate, real post-build experiment performed on 17 November 2026**.
It must not be presented as part of the original Jenkins #7 pipeline. All
original Jenkins artifacts in the parent directory remain unchanged.

The genuine SonarQube scan produced 398 Java findings. Jenkins #7 attempted 35
model reviews (28 completed, 7 failed) and accepted six model proposals. The
original Jenkins pipeline compiled four of six patches, rejected two at Maven
`test-compile`, and restored all six original files.

The updated CodeGuardian verifier then independently reapplied those same six
proposals, one by one, and ran the corresponding pre-existing JUnit tests
where a matching test class existed. The findings were:

| Sonar issue key prefix | Result after post-build validation |
| --- | --- |
| `4bfd80cc` | Compiled; no test class matching the modified `pack200.ClassBands` source, so **not functionally proven** |
| `d7440210` | Compiled but `SegmentConstantPoolArrayCacheTest` failed with three `NullPointerException` errors after the proposal replaced `==` by an unsafe `.equals` call |
| `cc34299c` | Did not compile (original Maven failure) |
| `53c2fffd` | Did not compile (original Maven failure) |
| `f97e053d` | Compiled but existing `NewAttributeBandsTest` cases failed (the proposal changed a character to its numeric representation) |
| `6eb9572a` | Compiled but existing `NewAttributeBandsTest` cases failed with the same kind of character/number mismatch |

**Baseline control:** after restoring the original Apache sources, Maven ran
the unmodified `SegmentConstantPoolArrayCacheTest` and both
`NewAttributeBandsTest` classes: **93 tests run, zero failures, zero errors,
BUILD SUCCESS**. The original commit remained
`852d9c23b94127feafc1649d9c7f13d4df338845` with a clean Git worktree.

`model-patch-verification.json` records each temporary apply, compile, JUnit
outcome, undo, file hashes and test-log paths. `model-patch-maven-*-tests.log`
contains the actual Surefire failures; `baseline-focused-maven.log` records
the passing baseline. No generated edit was retained in Apache.

**Conclusion:** four patches are *compiler-passing*, but three are demonstrably
incorrect against existing tests and the fourth is not functionally proven.
The report does **not** establish a production-ready automated correction.
No patches should be applied or merged without further validation and human
review.
