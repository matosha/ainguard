# AInguard console quick start

1. Start the node using the [setup guide](README.md#start-a-local-node). Open the configured loopback URL (example: http://127.0.0.1:8445) and enter the required console token when prompted.
2. **Overview** shows the last refresh time, connectivity, findings and pending decisions. Open a tile to inspect an agent. A dash means disconnected, not necessarily unhealthy.
3. **Fleet** lets you search agents and save selections in this browser. Clear the selection when finished. New tasks have no default target. Select eligible agents or explicitly choose all eligible agents. Monitor agents are inventory-only.
4. **Tasks** shows manual and scheduled runs. Open a run to bookmark its details. Progress counts finished steps, including failures.
5. **Approvals** shows operations awaiting a decision. Review the exact operation and affected host. Rejections require a note.
6. **Schedules** shows recurring work, including the initially paused hourly update review. Preset times are UTC. Inspect the saved scope and enabled state.
7. **Findings** separates operator records from planner summaries. **Activity** contains recent instruction history. **Node health** offers an aggregate JSON report.

Use **Ctrl+K** or **Cmd+K** to jump between pages. Settings controls compact layout and local saved selections.

If data is stale, check the refresh message and node health. If the console is missing, check the configured listener and rebuild the release binary after asset changes. See the [console reference](docs/operations-console.md) and [upgrade notes](docs/upgrade.md).
