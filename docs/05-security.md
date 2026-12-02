# Security disclosure

## Reporting a vulnerability

If you believe you have found a security vulnerability in Proxea — in the edge, the control plane, the admin panel, or this website — please report it privately:

Open a private security advisory on the GitHub repository (*Security* tab, *Advisories*, *Report a vulnerability*). Include:

- A description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected version(s)
- Your environment (OS, topology: behind-nginx vs direct ACME)

## What to expect

- **Acknowledgement within 72 hours.**
- An honest assessment. If we disagree on severity or exploitability, we will explain why with technical detail.
- A fix or mitigation timeline proportional to severity. Critical issues in the data plane jump the queue ahead of everything.
- Credit in release notes if you want it.

## Scope notes

Things we consider in scope as vulnerabilities:

- Any way a remote client can influence behavior beyond what the configuration intends (scoring manipulation, ban of legitimate users, auth bypass)
- Leaks that fingerprint the edge beyond what the self-audit checks for
- Privilege escalation across RBAC roles in the control plane
- SSRF, injection, or secret disclosure in any component

Things that are design decisions, not vulnerabilities (but we still want to hear criticism):

- Fail-closed startup behavior
- CRS detection-only default
- Ghost mode being one layer rather than the defense itself — see the [threat model](03-threat-model.md)

## Our commitments to you

Proxea itself is a defensive security tool. We ask that researchers test against their own deployments or the designated demo environment — never against installations you do not own or have permission to test.
