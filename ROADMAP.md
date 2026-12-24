# AInguard roadmap

AInguard aims to make self-hosted fleet maintenance and security management practical for homelab operators and infrastructure teams without requiring a proprietary cloud service or subscription.

**Secure by default, autonomous by choice.** Operators should be able to see what AInguard knows, what it proposes to change, and how to reverse a change before they enable automation.

This is a community planning document, not a release schedule. Version numbers indicate a proposed sequence, not delivery commitments. The [README](README.md) and [changelog](CHANGELOG.md) describe existing functionality. Everything under **Proposed milestones** and **Exploratory features** is future work.

## Community Preview · v0.2.0-alpha

The preview includes a self-hosted node, enrolled agents, an operations console, approval workflows, scheduled maintenance reviews, operator-recorded findings and aggregate reports. New agents default to Monitor mode, which reports connectivity and basic inventory without executing remote instructions. New schedules start paused.

The preview does **not** continuously ingest security advisories, automatically mitigate unpatched issues, maintain a continuous inventory of running applications or enforce a learned firewall policy.

This preview adds optional asset hardware reports, per-agent bandwidth, 35 days of minute-level traffic history, AI provider profiles and diagnostics, and Windows development shortcuts. See the [console guide](docs/operations-console.md) for what each reading measures.

## Backlog

- **Windows extended inventory opt-in:** document and test a guided enable/disable workflow with a clear data preview. Keep reporting off by default. The existing per-agent marker file remains available to operators who explicitly opt in.
- **Read-only AI assistant:** answer questions from existing inventory and findings without creating tasks, issuing commands or changing policy.
- **Guided setup and accessibility:** review effective permissions and privacy settings, support sign-out and let operators choose whether to remember a session.
- **Lifecycle management:** drain active tasks before shutdown and improve service installation and recovery.

## Proposed milestones

| Milestone | Focus | What operators should be able to do |
| --- | --- | --- |
| v0.3 | Fleet and application inventory | Organise hosts with shared groups and tags. Distinguish installed software from applications recently observed running. See [application visibility](#application-visibility). |
| v0.4 | Operator accountability | Assign individual accounts and roles, separate review from administration and attribute decisions to operators. |
| v0.5 | Maintenance outcomes | Track maintenance history and distinguish evidence of a successful change from a task that merely finished. Track temporary mitigations separately from permanent fixes. |
| v0.6 | Platform compatibility | Consult a tested platform matrix, install supported packages and identify which reports are unavailable on a particular platform. |
| v0.7 | Advisories and integrations | Subscribe to trusted advisory feeds, route notifications and use a documented API. See [advisory response](#advisory-response-before-a-patch-is-available). |
| v0.8 | Recovery and reliability | Protect complete backups, rehearse restores and recover from interrupted changes. Evaluate reversible automation only after those controls are tested. |
| v0.9 | Release candidate | Review independent assessment results, compatibility tests, upgrade guidance and outstanding limitations. |
| v1.0 | Stable release | Rely on published support boundaries, tested upgrades and recovery procedures, and documented release criteria. |

Security fixes and urgent reliability work take priority over this sequence. Exploratory features are not prerequisites for v1.0.

## Exploratory features

### Advisory response before a patch is available

**Operator question:** A vendor reports active exploitation, but there is no patch yet. What can I do now, and when can I safely retire the workaround?

- Start with notifications from operator-selected vendor advisories and public security feeds. Show the original source, publication date, revisions and whether the publisher reports active exploitation. Distinguish a missing patch from an unknown patch status.
- Let an advisory open a review item even when no update is available. Show vendor-recommended mitigations, their operational impact and any uncertainty. If there is no reliable guidance, say so rather than inventing a workaround.
- Explore triggering a **previously reviewed, reversible mitigation** only under an explicit operator policy that defines the affected group, approval requirements, expiry and rollback. A feed entry or model response must never become an executable instruction on its own.
- Track temporary measures until a permanent fix is verified. Notify the operator when guidance changes, a patch becomes available or a workaround is due for review. Do not label a mitigated issue as patched.

**First demonstration:** use a fictional advisory that changes from “no patch” to “patch available”. Show one evolving case, its source history and a reminder to review the temporary measure. No host changes are needed for this demonstration.

### Application visibility

**Operator question:** Which applications are installed, which have actually been running, and how current is that information?

- Build a per-host application view from authorised inventory and process reports. Keep **installed**, **observed running** and **unknown** separate. Include the observation time, evidence source and confidence in the application name and version.
- Account for services, containers and applications outside the system package manager. Show ambiguous or incomplete records rather than guessing. A missing observation is not proof that software has stopped or been removed.
- Make detailed reporting opt-in. Keep Monitor mode limited to its documented inventory and connectivity scope. Minimise collection: raw command lines, environment variables and user identifiers do not belong in a default application inventory.

**First demonstration:** show a synthetic host with an installed but inactive application, a running application with an unknown version and a stale report. Make the differences visible without relying on colour alone.

### Auto Zero Trust · firewall policy assistance

**Operator question:** Can AInguard help me move towards a default-deny firewall policy without disrupting legitimate services or locking me out?

**Observed traffic is evidence, not authorisation.** A frequent connection may be unwanted, and an infrequent connection may be essential for backups, recovery or maintenance. A firewall allowlist alone is not a complete zero-trust architecture.

- Begin in observation-only mode using operator-approved network logs. Propose a baseline of expected communications for each host role. Explain the evidence, ownership and business purpose behind each proposed exception.
- Preview what a default-deny policy would block. Separate approved exceptions, familiar but unapproved traffic, unfamiliar traffic and gaps in log coverage. Missing or stale logs must not trigger enforcement.
- Require explicit approval before enforcement. Consider automation only for pre-authorised policies, with a limited rollout, independent recovery access, automatic rollback on loss of management connectivity and a tested way to restore the previous rules.
- Revisit exceptions when their owner, purpose or expiry changes. Do not silently grant permanent access just because traffic recurs.

**First demonstration:** use synthetic traffic records to preview a proposed policy, including an infrequent backup connection and a frequently observed but unapproved connection. Make no firewall changes.

## Release principles and non-goals

- Preserve a useful self-hosted installation without a mandatory external AI service, maintainer account or subscription.
- Keep observation, recommendation, approval and enforcement distinct in the interface and audit history.
- Do not treat a model output, a feed entry or a historical pattern as proof that an action is safe.
- Do not silently expand an agent’s permissions, change an existing deployment’s scope or enable new automation during an upgrade.
- Do not promise complete application coverage, prevention of every incident or a substitute for tested backups and human oversight.

## How to help

Good first contributions include improving setup instructions for a platform you use, adding keyboard and screen-reader checks, designing synthetic examples for the three demonstrations above, or clarifying how the console distinguishes missing evidence from a healthy result.

Use the [feature request form](https://github.com/matosha/ainguard/issues/new?template=02-feature.yml) to propose a change in priorities. Describe the operator problem, how you would measure success and what should happen when information is incomplete. Read the [contributing guide](CONTRIBUTING.md) before opening a pull request. Keep real fleet data out of public reports and follow [private reporting guidance](SECURITY.md) for security concerns.
