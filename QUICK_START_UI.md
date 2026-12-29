# AInguard console quick start

[Watch the 64-second tour](docs/assets/ainguard-demo.mp4) or [follow along with screenshots](docs/console-tour.md). No installation is needed to review the examples.

1. Start the node using the [setup guide](README.md#start-a-local-node). Open the configured loopback URL (example: http://127.0.0.1:8445) and enter the required console token when prompted.
2. Check **Overview** for connected agents, complete inventory and pending approvals. Connected does not mean healthy.
3. Open **Fleet → Details** and select **Refresh Context** to request a fresh report at check-in. [Enable the local collectors](docs/operations-console.md#asset-profiles) before expecting hardware, software or package paths.
4. Open **Software usage**, enter a package prefix such as `apt`, and choose **Search**. The pane starts empty. Select an asset name to inspect its profile, or the package to see which hosts report it.
5. In **Labels**, give related objects the same label. Click a label to find the group. Labels do not change permissions or automatically target tasks.
6. In **Threat intelligence**, select a **Feed** entry, review **Parameters** and compare the reported builds in **Assets**. This does not run commands. [Research](docs/operations-console.md#additional-context-and-research) searches a public ID. [Convert Entry to Task](docs/operations-console.md#convert-an-advisory-to-a-task) drafts an editable question locally.
7. For remote work, choose **New task** and review the target list (up to 100 eligible agents). New CLI enrollment keys default to **Moderate**, which allows package changes and recognized service restarts. Use `--mode monitor` for inventory only.
8. Open **Tasks → View details**. Compare each host’s execution state with its goal verification, then inspect the command, stdout and stderr. **Activity** shows recent instruction history.
9. Use **Approvals** for held operations and **Schedules** for recurring work. Check the target scope before enabling a schedule. Preset times are UTC.
10. Inspect throughput, resource use and history in **Node health**. **Settings → AI provider → Test active model** uses a fixed prompt, not an agent command.

Use **Ctrl+K** or **Cmd+K** to jump between pages. Settings controls compact layout and local saved selections.

If data is stale, check the refresh message and node health. If the console is missing, check the configured listener and rebuild the release binary after asset changes. See the [console reference](docs/operations-console.md) and [upgrade notes](docs/upgrade.md).
