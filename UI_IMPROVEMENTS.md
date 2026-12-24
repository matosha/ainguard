# AInguard console implementation notes

For current behavior see the [operations console](docs/operations-console.md). For installation see the [README](README.md). This page replaces the earlier tab-based UI proposal.

| Source | Responsibility |
| --- | --- |
| `crates/node/web/index.html` | Workspace structure, forms and dialogs |
| `crates/node/web/app.js` | API client, shared state, fleet, tasks, approvals and schedules |
| `crates/node/web/console.js` | Routing, polling, overview, findings, reports, preferences and schedule presets |
| `crates/node/web/style.css` and `console.css` | Component styles and responsive shell |
| `crates/node/src/api/web.rs` | Embedded assets, API routing and console authorization |
| `crates/node/src/api/web/console.rs` | Dashboard, outcome aggregates and findings |
| `crates/node/web/provider.js` | Profile selection, model listing and inference tests |
| `crates/node/web/monitoring.js` | Traffic charts, resource readings and per-agent statistics |
| `crates/node/web/profile.js` | Asset drawer and lazily loaded command history |
| `crates/node/migrations/0011_console.sql` through `0014_asset_profiles.sql` | Findings, provider settings, monitoring and inventory |

The sidebar and favicon use [the original logo](ainguard_image.webp); the README uses a [wide rendering](docs/assets/ainguard-banner.png). Release builds embed the assets. No separate web server is required.

## Regression checks

Check narrow and wide layouts, direct task URLs, keyboard navigation, refresh failure states, canceled confirmations, saved selections containing unavailable agents, and UTC schedule previews. Verify that approval drafts survive a refresh and that concurrent finding updates cannot skip a stage. Test against an isolated installation.
