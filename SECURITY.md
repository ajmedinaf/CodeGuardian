# Security policy
## Supported versions
Latest release (2.0.0) only, until a support window is announced.
## Report a vulnerability
Do not open a public issue. Use GitHub private vulnerability reporting
(Security tab -> Report a vulnerability) for ajmedinaf/CodeGuardian.
Include: version/commit, platform, minimal reproduction, impact.
You will get an acknowledgement as soon as the maintainer can; please allow
reasonable time to fix before disclosure. No bug-bounty is offered.
## Scope notes
In scope: escaping the project folder/symlink checks, loopback server
auth/Origin/Host/CSP bypass, Accept fingerprint bypass, audit-chain forgery,
update/signature verification bypass, secret leakage to cloud AI, sandbox escape.
Out of scope: findings in code you point CodeGuardian at; SmartScreen/
Gatekeeper warnings on unsigned builds (documented in docs/faq.md);
social engineering. CodeGuardian never applies a fix without Accept.
