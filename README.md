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
  <a href="https://gsm.graphee.co">gsm.graphee.co</a> ·
  <a href="https://gsm.graphee.co/#demo">Live demo</a> ·
  <a href="#quick-start">Run locally</a> ·
  <a href="#how-gsm-fits-with-other-tools">Compare tools</a> ·
  <a href="#scan-your-own-project">Scan a project</a> ·
  <a href="docs/workspaces.md">Configure monitoring</a> ·
  <a href="#privacy--data-flow">Privacy &amp; data flow</a> ·
  <a href="#cli-reference">CLI reference</a> ·
  <a href="https://github.com/graphee/git-security-monitor/releases/latest">Latest release</a>
</p>

GSM is a self-hosted security monitor for developers who maintain several projects. Scan a local checkout or repositories from [your personal GitHub account](#monitor-your-personal-github-account) and [organizations](#add-a-github-organization) with [Trivy](https://github.com/aquasecurity/trivy), then review the affected packages, files, advisory links and patched versions in one place.

Run a one-off check in the terminal or leave a worker running. Each **workspace** has its own SQLite history, scan schedule, weekly email recipients and Slack destination. You can monitor your own projects and a client’s repositories without putting their findings in the same report.

![Workspace selector set to demo-store, with five findings across three projects and a critical PyYAML advisory selected](docs/dashboard.png)

## Quick start

**In your browser**, [open the interactive dashboard](https://gsm.graphee.co/#demo) to switch between two sample workspaces, filter findings and copy a fix prompt. The demo uses sample data and requires no installation or GitHub login.

**On your machine**, run a real Trivy scan of four sample projects with Docker Compose v2. You’ll need internet access for the container build and Trivy’s vulnerability database. No GitHub account, API keys or local projects are required.

[Download the v0.2.0 Docker demo ZIP](https://github.com/graphee/git-security-monitor/releases/download/v0.2.0/gsm-demo-0.2.0.zip) · [SHA-256 checksum](https://github.com/graphee/git-security-monitor/releases/download/v0.2.0/SHA256SUMS) · [Release notes](https://github.com/graphee/git-security-monitor/releases/tag/v0.2.0)

Extract the ZIP and run this command in the folder containing `compose.demo.yaml`.

```sh
docker compose -f compose.demo.yaml up --build
```

<details>
<summary>Prefer to clone the full repository?</summary>

```sh
git clone https://github.com/graphee/git-security-monitor.git
cd git-security-monitor
docker compose -f compose.demo.yaml up --build
```

</details>

1. Wait for both scans to finish. Open [127.0.0.1:8788](http://127.0.0.1:8788) and sign in as `gsm` with the **Demo password** printed in the terminal.
2. In **demo-store**, open a finding to inspect the affected file, package and patched version.
3. Use **Workspace** in the top right to switch to **demo**. The project list now contains only **example**.

The [demo](compose.demo.yaml) scans temporary Python manifests inside the container. It never installs the sample packages, mounts your repositories or sends alerts. The demo uses the same [privacy defaults](#privacy--data-flow) as the CLI. Trivy telemetry and version checks are disabled. Database updates remain enabled, so findings can change over time.

To stop, press **Ctrl+C** and run `docker compose -f compose.demo.yaml down`. Both demo workspaces disappear when the container stops.

## Turn several findings into one fix request

In **demo**, select the **example** project and filter by **Medium**. Click **Group prompts** to combine the matching advisories for `requests`. If fewer than two findings match, choose **All severities**.

![GSM discovers three active repositories, switches from demo-store to demo, filters by project and severity, and copies a grouped prompt](docs/walkthrough.gif)

The first step shows the [organization setup command](#add-a-github-organization) with simulated GitHub responses. The Docker demo starts with both workspaces ready. [View the grouped prompt as a still image](docs/grouped-prompt.png).

Review the preview and click **Copy grouped prompt**. Paste it into your coding agent to ask for a compatible upgrade, tests and a rescan. The prompt includes the evidence for each selected advisory and stays within one project. GSM never calls an AI service or changes your code.

Prefer the terminal? While the demo is running, try these commands in a second terminal from the folder containing `compose.demo.yaml`. Substitute an ID from your scan if the example has changed.

```sh
docker compose -f compose.demo.yaml exec demo bun src/cli.ts report demo
docker compose -f compose.demo.yaml exec demo bun src/cli.ts prompt demo example CVE-2018-18074
```

## How GSM fits with other tools

Use GSM to see which fixes need attention today across repositories and what changed for each team this week. Keep using your existing tools to propose and apply upgrades.

| Tool | What it handles | How it works with GSM |
| --- | --- | --- |
| [Dependabot](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts) | Flags vulnerable dependencies on GitHub. [Security updates](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates) can open pull requests for available fixes. | GSM can read open alerts alongside Trivy findings when enabled and authorized. Anonymous discovery skips this check. |
| [Renovate](https://docs.renovatebot.com/) | Opens pull requests to update dependencies and lockfiles. | Check existing update PRs before requesting a fix. GSM has no direct Renovate integration and does not open or merge PRs. |
| [Trivy](https://trivy.dev/docs/latest/target/filesystem/) | Scans filesystems and [container images](https://trivy.dev/docs/latest/target/container_image/), among other targets. | GSM runs Trivy on selected dependency files and adds scheduling, history, weekly email and critical Slack alerts. Keep separate image and secret scans. |

For example, one `requests` upgrade may resolve several findings. Review any existing PR, group the remaining work for that project, then test and rescan after merging. Check [scan coverage](#what-a-scan-covers) before treating a clean report as evidence of a fix.

## Privacy & Data Flow

**GSM runs Trivy on your machine or self-hosted server.** It does not upload project files to a scanning service. For GitHub projects, GSM requests the default branch’s file list and downloads only [supported dependency and runtime files](#what-a-scan-covers). It can also read open Dependabot alerts when authorized. It never clones the full repository.

```mermaid
flowchart TD
    github["GitHub API"] -->|Selected files and alerts| gsm
    feeds["Trivy, CISA, Node.js and NuGet"] -->|Advisory updates| scan
    subgraph host["Your machine or server"]
        files["Local checkout"] -->|Selected files| gsm["GSM"]
        gsm -->|Dependency and runtime data| scan["Trivy and GSM checks"]
        scan -->|Findings| store[("SQLite per workspace")]
        store --> view["CLI and dashboard"]
        store --> worker["Scheduled notifications"]
    end
    worker -.->|If configured| alerts["Email or Slack"]
    view -.->|Manual copy and paste| agent["Coding agent"]
```

- **Network access** is still needed for GitHub scans, database updates and optional CISA, Node.js and NuGet feeds. GSM compares versions against downloaded advisories locally.
- **Trivy** runs with [telemetry](https://trivy.dev/docs/latest/advanced/telemetry/) and version checks disabled (`--disable-telemetry`, `--skip-version-check`). GSM also uses `--offline-scan` to avoid remote dependency lookups. [Vulnerability database downloads](https://trivy.dev/docs/latest/advanced/air-gap/) remain enabled so scans can use current advisories.
- **Storage** is local to the host. GSM removes temporary manifest copies after each scan. Each workspace has its own unencrypted SQLite history. Anyone with access to a shared dashboard can see all workspaces it serves. Use [separate deployments](SECURITY.md) for different audiences.
- **Sharing** is optional. Email and Slack can disclose repository names, packages and vulnerabilities to configured recipients. GSM generates prompts locally and never calls an AI service. Review the details before pasting a prompt into a coding agent.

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

To enable **Refresh scan** on a trusted local machine, run `bun src/cli.ts serve personal team --allow-scan`. Select a workspace and click the button beside the last scan time. GSM scans the whole selected workspace, keeps your filters and updates the results automatically. [Manual scans](docs/workspaces.md#refresh-a-scan) are optional and limited to loopback.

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

### Monitor your personal GitHub account

Sign in with `gh` and replace `your-login` with your own GitHub login. Preview the list first, then remove `--dry-run` to create the workspace.

```sh
bun src/cli.ts add https://github.com/your-login --personal --dry-run
```

Personal discovery includes accessible private repositories you own. It excludes organization repositories and projects where you are a collaborator. The same activity window and fork rules apply.

## Monitor a team or client

| Goal | How GSM handles it |
| --- | --- |
| [Select GitHub repositories](docs/workspaces.md#github-repositories) | Discover active repositories or specify a fixed list for a verified owner. |
| [Schedule scans](docs/workspaces.md#scan-schedule) | Set the interval and timezone for each workspace. The worker checks for due jobs every minute. |
| [Send weekly email](docs/workspaces.md#weekly-email) | Review changes since the last successful email, coverage gaps and the top 20 findings per project. |
| [Send critical Slack alerts](docs/workspaces.md#slack-alerts) | Get a summary of new critical and known exploited vulnerabilities with one thread reply per repository, or a single grouped webhook message. |

For client work, use separate credentials, storage and deployments. Review the [configuration example](examples/github.json) before enabling delivery.

## CLI reference

Run `bun link` from the checkout to expose `gsm` on your Bun binary path, or substitute `bun src/cli.ts` for `gsm` below.

| Command | What it does |
| --- | --- |
| `gsm add URL [options]` | Create a workspace from a GitHub organization or your own profile (`--personal`). See [discovery options](docs/workspaces.md#automatic-discovery). |
| `gsm init NAME [DIR]` | Create a workspace for a local project. Defaults to the current directory and preserves existing configurations. |
| `gsm check NAME` | Validate the configuration offline. |
| `gsm scan NAME [--json]` | Scan now and save a snapshot without sending notifications. |
| `gsm findings NAME [--json]` | Read the latest findings for the selected projects. |
| `gsm report NAME` | Preview the weekly report. |
| `gsm prompt NAME PROJECT ADVISORY` | Print a fix request for one advisory. |
| `gsm tick NAME` | Run due scans and notifications once, useful with an external scheduler. |
| `gsm worker NAME` | Run a tick at startup and check every minute. |
| `gsm serve NAME [NAME ...] [--port 8787] [--allow-scan]` | Open the dashboard. It is read-only by default. |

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
