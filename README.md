# GSM · Git Security Monitor

Run a dependency scan from the CLI or keep a worker running for weekly email and critical Slack alerts. One command targets one workspace. Each workspace has its own projects, SQLite database, schedule, recipients and notification history.

![GSM dashboard with a sample Python dependency scan](docs/dashboard.png)

## Try it with Docker

From the repository root, create a local workspace with one sample dependency. The example uses a text manifest only. It never installs the sample dependency. Start with a fresh directory or preserve your existing configuration.

```sh
umask 077
mkdir -p data/demo projects/demo/example
cp -n examples/config.json data/demo/config.json
printf 'requests==2.19.1\n' > projects/demo/example/requirements.txt
cp -n .env.example .env
```

Set `GSM_PASSWORD` in `.env` to a unique random password of at least 16 characters. Start the worker and read-only dashboard.

```sh
docker compose up -d --build
docker compose logs -f worker
```

Open [localhost:8787](http://127.0.0.1:8787) and sign in as `gsm` with that password. The first run downloads Trivy's database. Refresh after the first scan. No notifications are configured in this example.

```sh
docker compose exec worker bun src/cli.ts findings demo
docker compose exec worker bun src/cli.ts report demo
docker compose exec worker bun src/cli.ts prompt demo example CVE-2018-18074
docker compose down
```

Use a separate Compose directory, project name, env file and local port per client. The container runs as the Bun image's unprivileged user. Ensure it can read the selected configuration and write its workspace directory on Linux. Only that workspace's project directory is mounted under `/projects`, read-only. The dashboard reads its workspace volume without a project mount. Keep credentials outside that volume.

## Native CLI

Use Bun 1.4.4 and Trivy 0.77.0 on PATH. Docker includes both. From this checkout run the CLI as `bun src/cli.ts` or link the local package with `bun link` to expose `gsm` on your Bun binary path.

```sh
bun install --frozen-lockfile --ignore-scripts
bun link
gsm init personal /absolute/path/to/checkout
gsm check personal
gsm scan personal
gsm findings personal --json
gsm report personal
gsm serve personal --port 8787
```

The native server defaults to loopback. Keep it private. Set `GSM_PASSWORD` to require HTTP Basic authentication and terminate TLS before any remote access. The dashboard never starts scans or sends prompts.

| Command | Behavior |
|---|---|
| `gsm init NAME [DIR]` | Create a workspace using the directory name as its first project. Defaults to the current directory. Never overwrites an existing configuration. |
| `gsm check NAME` | Validate the configuration offline. Credentials and remote access are checked at use time. |
| `gsm scan NAME [--json]` | Scan now and save the snapshot without sending messages. |
| `gsm findings NAME [--json]` | Read the most recent snapshot for the current project selection. |
| `gsm report NAME` | Show the weekly report format. Sent reports also compare with the last successful email. |
| `gsm prompt NAME PROJECT ADVISORY` | Generate a scoped fix request with evidence, advisory URL and verification steps. |
| `gsm tick NAME` | Run due scans and notifications once, suitable for an external scheduler. |
| `gsm worker NAME` | Run a tick at startup, then check every minute. |
| `gsm serve NAME` | Serve the read-only dashboard after a database exists. |

Scan and tick exit with 2 for coverage gaps and 1 for command or delivery failures. Inspect warnings before relying on an empty report. Standard output contains private information.

## Workspaces and delivery

Edit `$GSM_HOME/NAME/config.json`. The native default is `~/.gsm`. Docker uses `/data`. Restart services after configuration changes. See the [local example](examples/config.json) and [GitHub example](examples/github.json). Each project name must be unique in a workspace.

- **GitHub.** Use only repositories you are authorized to monitor. Set the owner login, immutable account ID and exact repository names. Obtain the ID with `gh api users/OWNER --jq .id`. Archived or mismatched repositories produce coverage gaps. Omit auth for public repositories and disable Dependabot if inaccessible. Use a separate fine-grained token or App installation for each owner. Grant read-only contents, metadata and optionally Dependabot alerts. For a GitHub App replace the auth object with `{"appId":123,"installationId":456,"keyFile":"/run/secrets/github.pem"}` and mount the key read-only in the worker. The installation token is narrowed to the requested repositories. An existing database is bound to the workspace and numeric owner, including a local-only workspace with no owner. Create a new workspace to change that identity.
- **Secrets.** Config entries ending in `Env` name environment variables. Supply their values in the worker environment or its private `.env`. Keep separate credentials for each deployment. Never commit secrets, customer configuration or reports.
- **Schedule.** `everyHours` is a scan interval between 1 and 168 hours measured from the latest scan. The first tick scans immediately if no matching snapshot exists. A manual scan updates this snapshot. The next tick considers it for delivery. Run a single worker per workspace. A SQLite lease guards against overlapping jobs.
- **Weekly email.** Configure an SMTP URL such as `smtps://USER:PASSWORD@HOST:465` or `smtp://USER:PASSWORD@HOST:587` with URL-encoded credentials. STARTTLS is required for remote SMTP without implicit TLS. Set the sender and approved recipients in config. At the first tick on or after the configured hour on the selected weekday in the chosen IANA timezone, the worker refreshes the scan and sends the top 20 findings per project, coverage gaps and changes. The worker must be running that day. Failed sends retry on subsequent ticks. Recipient addresses are visible to one another.
- **Slack.** Configure a private incoming webhook for each workspace. The first tick sends a bounded summary of urgent matches. New critical or CISA KEV matches alert when detected during a scan. Delivery latency depends on the interval. No continuously listening webhook is required. Failed sends retry independently. A repeat is suppressed by project and advisory ID until a complete scan observes resolution.
- **Agents.** Choose one project, filter by severity or search, then select **Group prompts** to review and copy one remediation request for all matching findings. For a single issue, select it and copy its prompt, or use `gsm prompt demo example CVE-2018-18074`. Review prompts before sharing with an approved AI service. GSM never calls a model or modifies a repository.

## Coverage and limitations

GSM reads selected manifests in local working trees or the GitHub default branch. It skips symlinks, common vendor directories and unsupported paths. Each project is limited to 200 selected files, 10 MB per file and 32 MB total. It copies selected manifests into a temporary directory, runs Trivy's vulnerability scanner and removes the directory. It does not execute build scripts or install target dependencies.

With `feeds` enabled, GSM also checks exact Node pins against the Node Security WG index, literal stable NuGet declarations against NuGet's vulnerability feed and CVE IDs against CISA KEV. Feeds can lag announcements. Set `feeds` to false to disable these three checks. Trivy still needs its database and GitHub targets still use GitHub. No secret scanning, container image inspection or deployed-version verification is performed by this release. Advisory aliases can overlap. A dependency match alone does not establish runtime exposure.

Each SQLite database retains the latest 30 snapshots. Keep the database private. See [SECURITY.md](SECURITY.md) for deployment boundaries and reporting guidance.

## Development

```sh
bun run check
bun test
```

The test suite uses isolated temporary databases, a local SMTP receiver and simulated GitHub and Slack calls. No external credentials are required.

Released under the [Apache License 2.0](LICENSE).
