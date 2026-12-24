# AInguard console quick start

1. Start the node using the [setup guide](README.md#start-a-local-node). Open the configured loopback URL (example: http://127.0.0.1:8445) and enter the required console token when prompted.
2. **Overview** shows the last refresh time, connectivity, findings and pending decisions. Open a tile to inspect an agent. A dash means disconnected, not necessarily unhealthy.
3. **Fleet** lets you search agents and save selections in this browser. Clear the selection when finished. New tasks have no default target. Select eligible agents or explicitly choose all eligible agents. Monitor agents are inventory-only.
4. **Tasks** shows manual and scheduled runs. Open a run to bookmark its details. Progress counts finished steps, including failures.
5. **Approvals** shows operations awaiting a decision. Review the exact operation and affected host. Rejections require a note.
6. **Schedules** shows recurring work, including the initially paused hourly update review. Preset times are UTC. Inspect the saved scope and enabled state.
7. **Findings** separates operator records from planner summaries. **Activity** contains recent instruction history.
8. **Fleet → Details** opens Summary, Activity, Commands and Planner context. Hardware inventory requires [agent-side opt-in](docs/operations-console.md#asset-profiles).
9. **Node health** shows live MB/s, traffic history, host resource readings, model usage and an aggregate JSON report. New installations start without a history baseline.
10. **Settings → AI provider** lets you select an approved profile, list models and save preferences. **Test active model** tests the saved settings with a fixed prompt, not an agent command.

Use **Ctrl+K** or **Cmd+K** to jump between pages. Settings controls compact layout and local saved selections.

If data is stale, check the refresh message and node health. If the console is missing, check the configured listener and rebuild the release binary after asset changes. See the [console reference](docs/operations-console.md) and [upgrade notes](docs/upgrade.md).
