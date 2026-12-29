# Console tour: from 384 agents to one package

[Watch the 64-second demo](assets/ainguard-demo.mp4) · [Console reference](operations-console.md) · [Setup](../README.md#start-a-local-node)

The video is silent. This guide gives the same steps and results in text. The console uses fictional hosts, inventory and task responses. The SQLite advisory and Ubuntu fix are real. The opening diagram illustrates agent links to one node; it is not a network map in the console or a capacity test.

## 00:00 · Follow a fleet link

On **Overview**, select **Connected** to open **Fleet**. All 384 agents are connected: 243 Linux and 141 Windows. Only 367 have complete software inventory. Connection status tells you which agents have checked in recently, not what software they run.

![Fleet explorer with 384 connected hosts, platform counts and links to individual assets](assets/console-fleet.png)

Choose **Details** on `api-01`. Its [asset profile](assets/console-profile.png) shows Ubuntu 22.04 LTS. Keep the release handy: the same package name can have different fixed versions across OS releases.

## 00:14 · Follow a scheduled security check

**Schedules** shows an hourly firewall check, a daily update review and a weekday OpenSSL check. Times are UTC. The firewall schedule explicitly targets `api-01` and `api-02`, not the whole fleet.

![Three enabled schedules with UTC times and two named API servers](assets/console-schedules.png)

Open **Tasks → Show agents**. In the [run in progress](assets/console-tasks.png), one agent has completed its check and the other is still dispatched. Choose **View details** to compare the final output.

![Both ufw status queries completed successfully. The first reports active and the second reports inactive.](assets/console-result.png)

Both hosts answered the question. **Goal verified** means the check obtained the requested status. It does not mean the firewall is enabled. Investigate the inactive UFW report on `api-02` against that host's intended configuration. The check did not change it.

## 00:27 · Review the SQLite advisory

In **Threat intelligence → Feed**, select **CVE-2025-6965**. If your feed does not include it, see [sources and import](operations-console.md#threat-intelligence). In **Parameters**, compare the mapping with [Ubuntu security notice USN-7676-1](https://ubuntu.com/security/notices/USN-7676-1).

| Parameter | Value in the example |
| --- | --- |
| Installed binary package | `libsqlite3-0` |
| Version scheme and release | Ubuntu · dpkg, `22.04` |
| First fixed build | `3.37.2-2ubuntu0.5` |

The exact version field is empty because this comparison uses a [vendor version range](operations-console.md#review-package-applicability). **Reassess inventory** reads the latest reports without dispatching a command.

![SQLite selected in the feed, Ubuntu build rule in Parameters and package assessments for each host in Assets](assets/console-advisory.png)

In **Assets**, enter each hostname and choose **Find hosts**. The video labels the two known test cases; the console shows the actual assessment text below.

| Time | Host and reported build | Console indicator | Interpretation for this package |
| --- | --- | --- | --- |
| 00:34.5 | `api-01` · `3.37.2-2ubuntu0.4` | In affected version range | **True positive**: the build is below the reviewed fix. |
| 00:39.5 | `api-02` · `3.37.2-2ubuntu0.5` | At or above vendor fix threshold | **True negative**: the first fixed build itself is outside the affected range. |

The result applies only to the reported Ubuntu package. It does not identify a private copy bundled with an application or prove which library a process has loaded. Missing or stale evidence is **unknown**, not a negative result.

## 00:44.5 · Ask which hosts have Node.js below 26

In **Overview → Ask AInguard**, enter:

> Give me assets which have a node version less than 26.

In this example, “node” means **Node.js**, not the AInguard node. Choose **Review task**, search for `build-`, select the three hosts and check the confirmation before choosing **Run task**. A fleet this large requires an explicit selection of at most 100 agents per task.

![The custom task dialog with three build hosts explicitly selected](assets/console-custom.png)

At **00:55**, the example shows two matches. The simulated command, `dpkg-query -W nodejs`, reports the distribution package rather than every runtime on disk.

| Host | Node.js version | Below 26? |
| --- | --- | --- |
| `build-01` | 22.14.0 | Yes |
| `build-02` | 24.11.0 | Yes |
| `build-03` | 26.0.0 | No |

![Per-host task details with the package query, reported versions and reasons for including or excluding each build host](assets/console-node.png)

A custom task is not an automatic fleet filter. Review the per-host command, output and verification reason. If you need the runtime used by a particular service, specify that scope: a version manager or container can supply a different binary.
