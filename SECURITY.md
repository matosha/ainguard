# AInguard security policy

**Please report suspected security issues privately.** Do not post details in public issues, pull requests, discussions, commit messages or public gists. If you are unsure whether a problem is security-sensitive, treat it as private.

AInguard is a self-hosted Community Preview. The project uses GitHub for security reports and advisories. It does not operate a hosted AInguard service, a separate reporting website or a security email inbox.

## Report a vulnerability

1. Sign in to GitHub and open [Report a vulnerability](https://github.com/matosha/ainguard/security/advisories/new). You can also look for **Report a vulnerability** on the repository’s [Security tab](https://github.com/matosha/ainguard/security).
2. Confirm that GitHub is offering a **private** report for `matosha/ainguard`. Submit a short summary and the information below.
3. Keep follow-up messages and proposed fixes in the private advisory thread until disclosure is coordinated.

**If the private form is unavailable**, do not put the report in a public issue. If GitHub Issues is available, you may post only this administrative request: **“Please enable GitHub private vulnerability reporting for this repository.”** This request and your GitHub username will be public. Do not name an affected component, describe the problem or attach files. Wait for a verified private channel before sending details.

For an incident affecting your own deployment, contact your organisation’s incident response team first. A project report is not an emergency response service.

## What to include privately

- The affected release or commit, component and operating system, if known.
- What you expected, what you observed and why it matters.
- Relevant operating mode and settings, described without real hostnames or identifying data.
- A minimal example with synthetic data, if available. A working exploit or a patch is not required.

Do not submit credentials, private keys, live tokens, database dumps, full configuration files or unredacted logs, even privately. If you believe a secret was exposed, revoke or rotate it through your own incident response process rather than sending it to us.

## Supported versions

During the Community Preview, maintainers assess reports against the current `main` branch and the latest published preview, if any. Fixes normally land on `main`. Older releases and forks have no guaranteed backports. If you observed a problem on an older build, include its version; you do not need to reproduce it in production.

## Scope and responsible research

Reports are welcome across the node, agent, console, planner integrations, shared policy, deployment files, backups and build process. Examples include unintended changes to a managed host, failures to respect Monitor mode, access outside the intended operator boundary, or unintended disclosure of private data. The [threat model](docs/threat-model.md) describes design assumptions and limitations. You do not need to establish severity before reporting.

Use an isolated environment you own or have explicit permission to test. Avoid service disruption, data changes and access to other people’s information. Stop if you encounter unexpected private data. This policy does not authorise testing other people’s deployments, GitHub infrastructure, model providers or any other third-party service.

**Good-faith research:** Project maintainers will not initiate legal action for good-faith research conducted within this policy and the researcher’s existing authorisation. This statement cannot bind third parties, grant permission on their behalf or override applicable law. The project does not offer a paid bounty programme.

## Response and coordinated disclosure

AInguard is community-maintained. There is no staffed security desk, on-call rotation or guaranteed response time. We aim to acknowledge reports within **seven days** and provide an initial assessment within **fourteen days**. If you have not heard back, please follow up in the same private thread.

We will prioritise by impact and discuss mitigation, fixes and a reasonable disclosure date with the reporter. Please coordinate publication so affected operators have time to act. If timelines change, we will aim to explain why in the thread. Reporters can request credit or anonymity.

For confirmed issues affecting users, maintainers aim to publish a [GitHub security advisory](https://github.com/matosha/ainguard/security/advisories) describing affected versions, impact, mitigations and the fixed release or commit when available. Relevant [release notes](https://github.com/matosha/ainguard/releases) will link to the advisory. Public notices should omit private deployment details and identify reporters only with their consent.
