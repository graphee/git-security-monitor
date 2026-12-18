<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="src/gsm-logo.svg">
    <img alt="GSM" src="docs/gsm-logo-light.svg" width="246" height="64">
  </picture>
</p>

<h1 align="center">Git Security Monitor</h1>

<p align="center">
  <strong>Find vulnerable dependencies, decide what to fix, and keep each client’s reports separate.</strong>
</p>

<p align="center">
  <a href="#quick-start">Try the demo</a> ·
  <a href="#scan-your-own-project">Scan a project</a> ·
  <a href="docs/workspaces.md">Configure monitoring</a> ·
  <a href="#cli-reference">CLI reference</a>
</p>

GSM is a self-hosted security monitor for developers who maintain several projects. Scan a local checkout or selected GitHub repositories with [Trivy](https://github.com/aquasecurity/trivy), then review the affected packages, files, advisory links and patched versions in one place.

Run a one-off check in the terminal or leave a worker running. Each **workspace** has its own SQLite history, scan schedule, weekly email recipients and Slack destination. You can monitor your own projects and a client’s repositories without putting their findings in the same report.

![Workspace selector set to demo-store, with five findings across three projects and a critical PyYAML advisory selected](docs/dashboard.png)

Use the **Workspace** menu in the top right to [switch between workspaces on one port](docs/workspaces.md#switch-workspaces-on-one-port). The screenshots show two sample workspaces, `demo-store` and `demo`. The quick start runs `demo` alone, so it shows the workspace name without a menu.

## Quick start

You need Git and Docker with Compose v2. This demo runs locally with a sample Python manifest. It requires no GitHub account, API keys or existing project.

```sh
git clone https://github.com/graphee/git-security-monitor.git
cd git-security-monitor
docker compose -f compose.demo.yaml up --build
```

1. Wait for Trivy to download its vulnerability database and scan the sample. The terminal prints the findings and a **Demo password**.
2. Open **[127.0.0.1:8788](http://127.0.0.1:8788)**. Sign in as `gsm` with the printed password.
3. Select **example** in the project filter. Open a finding to see which version of `requests` triggered it and follow the advisory link.

The [demo](compose.demo.yaml) writes `requests==2.19.1` to a temporary file inside the container. It never installs that package, mounts your repositories or sends alerts. Findings can change as Trivy updates its database.

To stop, press **Ctrl+C** and run `docker compose -f compose.demo.yaml down`. The demo workspace disappears when the container stops.

## Turn several findings into one fix request

One dependency can trigger several advisories. In the demo, select **example**, filter by **Medium**, then click **Group prompts**. The number on the button tells you how many findings will be included.

![Workspace selector set to demo, with four medium-severity findings grouped into one agent prompt for the example project](docs/grouped-prompt.png)

Review the preview and click **Copy grouped prompt**. Paste it into your coding agent to ask for a compatible upgrade, tests and a rescan. The prompt includes the evidence for each selected advisory and stays within one project. GSM never calls an AI service or changes your code.

Prefer the terminal? While the demo is running, try these commands in a second terminal from the repository root. Substitute an ID from your scan if the example has changed.

```sh
docker compose -f compose.demo.yaml exec demo bun src/cli.ts report demo
docker compose -f compose.demo.yaml exec demo bun src/cli.ts prompt demo example CVE-2018-18074
```

## Scan your own project

**With Docker**, follow the [persistent workspace guide](docs/workspaces.md#local-projects-with-docker). It covers read-only project mounts, SQLite storage and the scheduled worker.

**With the native CLI**, install [Bun](https://bun.sh/) and [Trivy](https://trivy.dev/) on your PATH. GSM has been tested with Bun 1.4.4 and Trivy 0.77.0. Run the following from the GSM checkout, replacing the project path with a directory you maintain.

```sh
bun install --frozen-lockfile --ignore-scripts
bun src/cli.ts init personal /absolute/path/to/your-project
bun src/cli.ts scan personal
bun src/cli.ts serve personal
```

Open [127.0.0.1:8787](http://127.0.0.1:8787). The native dashboard listens on loopback and has no password by default. Keep it private and read [SECURITY.md](SECURITY.md) before allowing remote access.

To [switch workspaces on one port](docs/workspaces.md#switch-workspaces-on-one-port), start the dashboard with the names of the workspaces you want to review, for example `bun src/cli.ts serve personal team`. Anyone with dashboard access can view every workspace you list.

## Add a GitHub organization

From the checkout, replace the example URL with an organization you’re authorized to monitor.

```sh
bun src/cli.ts add https://github.com/example-org
```

GSM creates the isolated workspace `example-org` and lists the repositories your account can see that received a push in the last 90 days. It skips archived repositories and excludes forks by default. Add `--include-forks` to monitor active forks in this workspace. It uses your GitHub CLI login when available and otherwise discovers public repositories only.

Use `--dry-run` to preview the list before creating anything, or `--scan` to run the first scan during setup. To scan the workspace created above and review the results, use the following commands.

```sh
bun src/cli.ts scan example-org
bun src/cli.ts serve example-org
```

Each scan refreshes the list. For recurring scans, run `bun src/cli.ts worker example-org` in another terminal. [Discovery options](docs/workspaces.md#automatic-discovery) cover custom names, activity windows, and authentication.

## Monitor a team or client

| Goal | How GSM handles it |
| --- | --- |
| [Select GitHub repositories](docs/workspaces.md#github-repositories) | Discover active repositories or specify a fixed list for a verified owner. |
| [Schedule scans](docs/workspaces.md#scan-schedule) | Set the interval and timezone for each workspace. The worker checks for due jobs every minute. |
| [Send weekly email](docs/workspaces.md#weekly-email) | Review changes since the last successful email, coverage gaps and the top 20 findings per project. |
| [Send critical Slack alerts](docs/workspaces.md#slack-alerts) | Receive new critical findings and matches in CISA’s Known Exploited Vulnerabilities catalog when a scan detects them. |

For client work, use separate credentials, storage and deployments. Review the [configuration example](examples/github.json) before enabling delivery.

## CLI reference

Run `bun link` from the checkout to expose `gsm` on your Bun binary path, or substitute `bun src/cli.ts` for `gsm` below.

| Command | What it does |
| --- | --- |
| `gsm add ORG_URL [options]` | Create a workspace from a GitHub organization. See [discovery options](docs/workspaces.md#automatic-discovery). |
| `gsm init NAME [DIR]` | Create a workspace for a local project. Defaults to the current directory and preserves existing configurations. |
| `gsm check NAME` | Validate the configuration offline. |
| `gsm scan NAME [--json]` | Scan now and save a snapshot without sending notifications. |
| `gsm findings NAME [--json]` | Read the latest findings for the selected projects. |
| `gsm report NAME` | Preview the weekly report. |
| `gsm prompt NAME PROJECT ADVISORY` | Print a fix request for one advisory. |
| `gsm tick NAME` | Run due scans and notifications once, useful with an external scheduler. |
| `gsm worker NAME` | Run a tick at startup and check every minute. |
| `gsm serve NAME [NAME ...] [--port 8787]` | Serve one or more existing workspaces in the read-only dashboard. |

`add --scan`, `scan` and `tick` exit with **2** for coverage gaps and **1** for command or delivery failures. Check warnings even when there are no findings.

## What a scan covers

GSM reads selected manifests in a local working tree or on the GitHub default branch. It copies them to a temporary directory, runs Trivy’s vulnerability scanner and removes the copies. It skips symlinks, common vendor directories and unsupported paths. Limits per project are 200 selected files, 10 MB per file and 32 MB in total.

Optional checks cover Dependabot alerts, exact Node.js pins, literal stable NuGet declarations and known exploitation by CVE ID. Advisory feeds can lag, and multiple IDs can refer to the same issue.

**A dependency match is a reason to investigate.** Verify which versions you ship and whether the affected code is reachable. GSM does not inspect deployed containers, scan for secrets or verify production exposure.

## Development

```sh
bun install --frozen-lockfile --ignore-scripts
bun run check
bun test
```

Tests use temporary databases, a local SMTP receiver and simulated GitHub and Slack calls. No external credentials are required.

[Apache License 2.0](LICENSE) · [Security policy](SECURITY.md)
