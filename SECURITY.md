# Security Policy

`mcp-hitl-guard` is a safety layer for AI agents: it puts a human in the loop before an agent can run a high-impact tool call. A flaw in the approval path can therefore have outsized impact, and reports about it are taken seriously.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.5.x (latest) | Yes |
| < 0.5 | No |

Only the latest release receives security fixes. If you are on an older version, please upgrade before reporting, or confirm the issue still reproduces on the latest release.

## Reporting a vulnerability

Please report vulnerabilities privately — do not open a public issue, pull request, or discussion for a suspected vulnerability.

Use GitHub's private vulnerability reporting for this repository:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the issue, including:
   - the version you tested (`mcp-hitl-guard` and Python versions),
   - the impact (for example, an approval bypass, a decision that is not audited, or a way to make the guard fail open),
   - steps or a minimal proof of concept to reproduce it, and
   - any suggested fix, if you have one.

Please redact secrets, tokens, and personal data from logs or screenshots before attaching them.

## What to expect

- An acknowledgement of your report within 7 days.
- An initial assessment (confirmed, not a vulnerability, or needs more information) within 14 days.
- For confirmed issues, a fix in a new release and a published security advisory crediting the reporter (unless you prefer to remain anonymous).
- Coordinated disclosure: please give us a reasonable window to ship a fix before disclosing publicly. If you have a disclosure deadline in mind, mention it in your report so we can plan around it.

## Scope

In scope are flaws in this project's code and defaults, especially anything that:

- lets a tool call execute without the required human approval (approval bypass),
- weakens or skips the policy checks that decide which calls need approval,
- loses, forges, or misattributes audit-log entries,
- causes the guard to fail open when the approval channel, policy store, or audit sink errors, or
- exposes approval tokens, secrets, or decision data to parties who should not see them.

See [`docs/threat-model.md`](docs/threat-model.md) for the assets, trust boundaries, and attacker model this policy is based on; reports that map to that document are the most useful.

Out of scope:

- Vulnerabilities in upstream MCP servers, agent frameworks, or the tools being guarded — please report those to their own projects (but do tell us if this guard could have caught the abuse and did not).
- Issues that require an already-compromised host, a malicious approver, or physical access to the machine running the guard.
- Social-engineering the human approver, beyond what the approval UI itself can mitigate.
- Denial of service that only affects the reporter's own local process.

## Safe harbor

Good-faith security research on your own installation is welcome. If you follow this policy — test only systems you own or have permission to test, avoid accessing other people's data, and report promptly — we will not pursue or support legal action against you for that research.
