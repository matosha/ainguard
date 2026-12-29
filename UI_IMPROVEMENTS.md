# AInguard console implementation notes

For current behavior see the [operations console](docs/operations-console.md). For installation see the [README](README.md). See the [console tour](docs/console-tour.md) for examples rendered with simulated data.

| Source | Responsibility |
| --- | --- |
| `crates/node/web/index.html` | Workspace structure, forms and dialogs |
| `crates/node/web/app.js` | API client, shared state, fleet, tasks, approvals and schedules |
| `crates/node/web/console.js` | Routing, polling, overview, reports, preferences and schedule presets |
| `crates/node/web/style.css` and `console.css` | Component styles and responsive shell |
| `crates/node/src/api/web.rs` | Embedded assets, API routing and console authorization |
| `crates/node/src/api/web/console.rs` | Dashboard and outcome aggregates |
| `crates/node/web/provider.js` | Profile selection, model listing and inference tests |
| `crates/node/web/monitoring.js` | Traffic charts, resource readings and per-agent statistics |
| `crates/node/web/profile.js` | Asset drawer and lazily loaded command history |
| `crates/node/web/usage.js` and `crates/node/src/api/web/usage.rs` | Explicit prefix searches, cursor pages and flat software observations |
| `crates/node/web/labels.js` and `crates/node/src/api/web/labels.rs` | Object directory, label filters and concurrent edit checks |
| `crates/node/web/intelligence.js` and `mitigations.js` | Feed, editable parameters, asset comparisons and mitigation workflows |
| `crates/node/src/api/web/research.rs` and `advisory_task.rs` | Public ID searches via Parallel and separate local assessment drafts |
| `crates/node/migrations/0023_operator_context.sql`, `0024_usage_lookup.sql` and `0025_advisory_tasks.sql` | Inventory requests, labels, advisory notes, package lookup and task provenance |

The sidebar and favicon use [the original logo](ainguard_image.webp); the README uses a [wide rendering](docs/assets/ainguard-banner.png). Release builds embed the assets. No separate web server is required.

## Regression checks

Check narrow and wide layouts, direct task URLs, keyboard navigation, refresh failure states, canceled confirmations, saved selections containing unavailable agents, and UTC schedule previews. Verify that approval drafts survive a refresh and that concurrent label edits cannot silently overwrite one another. Test against an isolated installation.

For **Software usage**, confirm no request is sent on page load or poll. Search a package prefix with more than 100 matches, page forward and back, and clear the search. For **Task details**, include a long command, multiple attempts, stderr and a failed goal with exit code zero. Check that the host name stays readable at mobile and desktop widths. Use synthetic data for screenshots; never publish an operator token, real inventory or task output.
