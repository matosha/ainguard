# AInguard disclaimer and operator responsibilities

**Community Preview — experimental software.** AInguard is intended for evaluation and authorized fleet administration. Its suitability for production has not been independently established. A successful task, a connected agent or an empty findings list does not establish that a host is secure or compliant.

## Authorized use

Use AInguard only on systems you own or have explicit permission to administer. Confirm that your authorization covers the hosts, data and changes involved. Permission to monitor a system does not necessarily include permission to modify it. Follow applicable laws, organizational policies and agreements.

## Operational risks

Agents can perform privileged operations. An incorrect action or target selection can interrupt services, change installed software or cause data loss across multiple hosts. Passive mode can permit package changes without a separate approval. Scheduled work can run while the console is closed.

Before enrolling hosts or expanding a deployment:

- Test in an isolated environment representative of the intended hosts.
- Review agent modes, selected hosts, enabled schedules and who can operate the console. New installations include a paused hourly review. Upgrades preserve existing schedule choices. That review checks package metadata; it does not install updates.
- Verify that you can restore affected hosts and the node from backups. A node backup alone does not restore managed hosts.
- Assign someone to review proposed changes, check actual outcomes and respond to failures.

See the [operator manual](docs/user-manual.md), [threat model](docs/threat-model.md) and [recovery runbook](RUNBOOK.md).

## AI limitations and third-party services

A planner can misunderstand instructions, overlook missing context or propose an inappropriate action. Review the affected hosts and expected effects, and verify results independently. A planner summary is not proof of remediation. A finding marked **Verified** records an operator assessment.

Self-hosting the node does not mean all data stays on your network. Depending on the planner and its configuration, host context, task instructions and command output may be processed by a third-party service. Review the provider's terms, retention practices and data handling before enabling it. Do not submit secrets or data you are not authorized to share.

See [Privacy in AInguard](PRIVACY.md) for data flows, browser storage and retention.

## Warranty and liability

AInguard is provided as is, without warranty, to the extent permitted by applicable law. You are responsible for deciding whether and how to deploy it. The applicable license governs warranty disclaimers and limitations of liability. This notice does not change the terms of the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE).

For suspected security issues, follow the [private reporting guidance](SECURITY.md).
