# Configure a GSM workspace

[Back to the README](../README.md) · [Local configuration](../examples/config.json) · [GitHub configuration](../examples/github.json)

Use one workspace per client or organization. Names use lowercase letters, digits and hyphens. Give every project a unique name within its workspace.

| Installation | Configuration | Scan history |
| --- | --- | --- |
| Native CLI | `~/.gsm/NAME/config.json` | `~/.gsm/NAME/gsm.sqlite` |
| Docker Compose, on the host | `data/NAME/config.json` | `data/NAME/gsm.sqlite` |

Set `GSM_HOME` to change the native storage root. Docker uses `/data` inside the container. Each database retains the latest 30 snapshots and is bound to the workspace name and numeric GitHub owner ID. A local-only workspace has no owner. **Create a new workspace to change that identity.**

## Switch workspaces on one port

For a private dashboard, pass the names of the workspaces you manage. Each must already have a scan database under the same `GSM_HOME`.

```sh
bun src/cli.ts serve personal team --port 8787
```

Open [the dashboard](http://127.0.0.1:8787). The first name is the default. Choose **Workspace** in the header to change the view, or bookmark a URL such as [the team workspace](http://127.0.0.1:8787/w/team/). Switching clears the current filters and prompt. Other tabs keep their own selection.

GSM opens only the named databases, each read-only. Findings, coverage gaps and prompts come from one workspace per request. Keep running a separate worker or scheduled job for each workspace.

**Everyone with access to this dashboard can view every listed workspace.** For client access, serve a single name in a separate deployment with its own credentials. The standard Compose setup mounts just one workspace.

## Refresh a scan

The native dashboard is read-only by default. To enable **Refresh scan**, start it on a trusted machine with the same project access, Trivy installation and GitHub credentials you use for `gsm scan`.

```sh
bun src/cli.ts serve personal team --allow-scan
```

Select a workspace, then click **Refresh scan**. The scan covers all configured projects in that workspace regardless of your filters. It refreshes automatic repository selections and saves a snapshot. You can switch workspaces or close the tab while it runs. Leave the dashboard process running. When the scan finishes, review any coverage warnings.

Repeated requests join the running dashboard scan. If a separate worker or CLI job holds the lock, wait for that job to finish and try again. Manual scans send no notifications. The worker uses the latest snapshot to determine when the next scan is due and handles scheduled delivery.

This option requires `GSM_BIND=127.0.0.1` (the default). Anyone with dashboard access can start a scan for any listed workspace. Keep the standard Docker Compose dashboard read-only.

## Local projects with Docker

The standard [Compose file](../compose.yaml) runs a worker and a read-only dashboard. It is separate from the disposable quick start. These instructions assume a fresh checkout and a POSIX shell.

```sh
umask 077
mkdir -p data/demo projects/demo/example
cp -n examples/config.json data/demo/config.json
cp -n .env.example .env
```

1. Set `GSM_WORKSPACE=demo` and set `GSM_PASSWORD` in `.env` to a unique random password of at least 16 characters. Choose a different host port with `GSM_PORT` if needed.
2. Place the project inside `projects/demo/example` or change the worker’s read-only bind mount to point at your checkout. The default mapping exposes `projects/demo` as `/projects` inside the worker. Use container paths in the configuration.
3. On Linux, ensure the unprivileged container user can read the configuration and project files and write to the workspace directory. Check its numeric ID with `docker compose run --rm --build --entrypoint id worker`. Grant access to that user without making client files world-readable.

```sh
docker compose config --quiet
docker compose up -d --build
docker compose logs --tail 20 worker
```

Open [127.0.0.1:8787](http://127.0.0.1:8787) and sign in as `gsm` with the password you set. Refresh after the first scan. To inspect the stored report or stop the services, run the corresponding command.

```sh
docker compose exec worker bun src/cli.ts report demo
docker compose down
```

The bind-mounted data survives shutdown. Recreate services after changing configuration or credentials with `docker compose up -d --force-recreate`. For each client use a separate checkout, Compose project name, env file, storage and host port. Use `docker compose -p CLIENT` consistently when choosing a project name.

## GitHub repositories

### Automatic discovery

Use a GitHub.com organization URL. Preview the selection first if only some repositories are in scope. These commands illustrate a 30-day window and a custom workspace name.

```sh
gsm add https://github.com/example-org --name team --days 30 --dry-run
gsm add https://github.com/example-org --name team --days 30 --scan
```

Run `bun src/cli.ts` in place of `gsm` from an unlinked checkout.

| Option | Behavior |
| --- | --- |
| `--name NAME` | Defaults to the lowercase owner login. Existing workspace directories are protected. |
| `--personal` | Use your own GitHub profile URL. Requires `gh` or `--token-env`. Each scan verifies the signed-in login and ID and lists only repositories owned by that account. |
| `--days N` | Include repositories pushed to in the last 1–3650 days. Defaults to 90 days. |
| `--include-forks` | Include active forks in this workspace during setup and future scans. Archived repositories remain excluded. |
| `--dry-run` | Show the selection without creating a workspace or scanning files. |
| `--scan` | Run an initial scan after creation. Review coverage warnings. Use `gsm scan NAME` for retries. |
| `--public` | Use anonymous public access and disable Dependabot checks. |
| `--token-env VAR` | Read a token from the named environment variable during setup and future scans. Pass only the variable name. |

By default, GSM uses the active `gh` login for github.com. For organizations only, setup falls back to public access when no login is available. The configuration records the authentication method and never stores the token. An authenticated workspace requires the same method for subsequent scans. For unattended deployments use a dedicated read-only token via `--token-env`. The Docker image does not include `gh`.

GSM verifies the owner login and numeric ID, checks all visible pages and skips archived repositories. Discovery skips forks unless `github.includeForks` is true in that workspace. Only the specified owner’s copy of a fork is scanned. A push to any branch can make a repository active. GSM scans the default branch. Visibility depends on the credentials used for each scan.

**Automatic discovery includes newly active repositories.** While `github.activeDays` is set, GSM maintains `github.repositories` at each manual or scheduled scan. A failed discovery, owner mismatch or empty selection stops the scan and preserves the previous list. To keep a fixed selection, remove `github.activeDays`, edit `github.repositories`, and restart any running worker and dashboard.

Creation alone starts no background processes and configures no notifications. Run `gsm worker team` for daily scans, or schedule `gsm tick team`. Add the name explicitly to the dashboard command, for example `gsm serve personal team`. Only share that dashboard with viewers authorized for both workspaces.

### Fixed repository list

For a limited project selection or a GitHub App installation, keep an explicit list. Start with [examples/github.json](../examples/github.json) in a **new** workspace. Replace the sample values before starting the worker. Omit the `email` and `slack` sections until you have reviewed the results and confirmed the recipients.

- Set `workspace` to the directory name. Set `github.owner` to the account login and use `gh api users/OWNER --jq .id` to look up `github.ownerId`.
- List exact repository names in `github.repositories`. Include only projects you are authorized to monitor. GSM checks the owner ID, login and repository name before reading files. Archived or mismatched repositories produce coverage gaps.
- For public projects, you can omit `github.auth`. Set `github.dependabot` to `false` if you lack access to alerts.
- For private projects, use a separate fine-grained token or GitHub App installation per owner. Grant read-only access to metadata and contents, plus Dependabot alerts when enabled. Restrict access to the selected repositories.

A token configuration looks like `"auth": {"tokenEnv": "DEMO_GH_TOKEN"}`. For an App, replace the value of `github.auth` with this object, using your own IDs.

```json
{
  "appId": 123,
  "installationId": 456,
  "keyFile": "/run/secrets/github.pem"
}
```

Mount the private key read-only in the worker at that path. GSM requests an installation token limited to the configured repositories.

Keys ending in `Env` specify the **name** of an environment variable. Supply its value to the worker through its environment or the private Compose `.env` file. Never commit credentials, workspace configurations, databases or reports.

## Scan schedule

```json
{
  "timezone": "Europe/Paris",
  "everyHours": 6,
  "weeklyDay": "Mon",
  "weeklyHour": 8
}
```

Use this object as `schedule`. The worker runs immediately when there is no matching snapshot. It measures `everyHours` (1–168) from the latest scan. A manual scan updates the snapshot and resets the interval. The next tick considers that snapshot for delivery.

Run one worker per workspace, or invoke `gsm tick NAME` from an external scheduler. Stop older workers before upgrading. For native installations, restart the worker and dashboard after changing the configuration.

GSM reserves `gsm.sqlite.lock` beside each workspace database while a job runs. An overlapping scheduled check logs a skip and exits successfully. The next check evaluates what is due. A manual scan reports `Workspace busy` if a job already holds the lock. The operating system releases the lock when the process exits, even after a crash. Leave the lock file in place. Its presence alone does not mean a job is running.

With `feeds` enabled, GSM checks exact Node.js pins against the Node Security WG index, literal stable NuGet declarations against NuGet’s vulnerability feed and CVE IDs against CISA KEV. Setting `feeds` to `false` disables those three checks. Trivy still needs its database and GitHub targets still use GitHub.

## Weekly email

Set the sender, approved recipients and `smtpUrlEnv` in the `email` section. Provide a URL such as `smtps://USER:PASSWORD@HOST:465` or `smtp://USER:PASSWORD@HOST:587` with URL-encoded credentials. Remote SMTP without implicit TLS requires STARTTLS.

The first tick at or after the configured hour on the selected weekday in the chosen IANA timezone refreshes the scan and sends the report. The worker must run that day. Reports include up to 20 findings per project, coverage gaps and changes since the last successful email for the same project selection. Recipients can see one another’s addresses. Failed sends retry on subsequent ticks.

## Slack alerts

Choose a private channel for each workspace. GSM alerts on new critical findings and matches in CISA’s Known Exploited Vulnerabilities (KEV) catalog. A critical KEV counts once, under KEV. The first scheduled check can include existing urgent findings. Later checks suppress repeats by repository and advisory ID until a complete scan observes resolution.

### Threaded alerts with a Slack bot

GSM posts one summary in the channel and one reply per affected repository in the same thread. Each reply lists linked advisory IDs, affected packages and available fixes. For example, a channel might see the following summary.

> **GSM · team**<br>
> 3 new urgent findings across 2 repositories<br>
> 1 with known exploitation (KEV) · 2 other critical

The thread would contain two replies, one for each repository. If delivery stops partway through, the next check resumes outstanding replies in the original thread for the same destination.

1. Open your app in [Slack Apps](https://api.slack.com/apps). Under **OAuth & Permissions**, add the `chat:write` bot scope. Install or reinstall the app in the intended Slack workspace. GSM uses [chat.postMessage](https://docs.slack.dev/reference/methods/chat.postMessage/) and needs no channel history permission.
2. Invite the app to the private channel. Copy the channel ID from the channel details.
3. Put the **Bot User OAuth Token** (`xoxb-…`) in a workspace-specific environment variable available to the worker or scheduled job, such as `DEMO_SLACK_BOT_TOKEN`. Keep the token out of configuration files committed to Git.
4. Set the top-level `slack` property in the workspace’s `config.json` as shown below. Replace the sample channel ID. When switching from a webhook, replace the whole `slack` object.

```json
{
  "slack": {
    "botTokenEnv": "DEMO_SLACK_BOT_TOKEN",
    "channelId": "C0123456789"
  }
}
```

Run `gsm check team` with your workspace name to validate the configuration. This checks the file locally without testing Slack access. Restart any running worker and dashboard after changing the configuration. Switching delivery methods preserves alert history, so previously delivered findings stay quiet.

### Single message with an incoming webhook

Keep `"slack": { "webhookEnv": "DEMO_SLACK_URL" }` to receive one message with a summary and findings grouped by repository. Set the named variable to the private webhook URL. [Incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) do not return the parent timestamp GSM needs for replies.

Both modes send only from `worker` or `tick`. Delivery latency depends on the scan and check intervals. Failed sends retry independently of email. Large alerts may be shortened with a command to view the complete findings locally.

Read the [security policy](../SECURITY.md) before sharing reports or enabling remote access.
