# Security

Run each client deployment under a separate OS account or isolated container stack with distinct credentials and storage. Workspace filters provide application-level separation. An administrator with access to the host can read both the configuration and the unencrypted SQLite files.

Restrict dashboard access to trusted users. A dashboard started with several workspace names grants access to all of them under the same login. Use the selector only when all viewers are authorized for every listed workspace. For separate audiences, run separate single-workspace dashboards.

Only enable `serve --allow-scan` on a trusted local machine. This option requires a loopback listener and grants every dashboard user permission to scan all listed workspaces with the server's credentials. Do not proxy or forward a scan-enabled dashboard. The standard Docker Compose dashboard stays read-only.

The local CLI defaults to loopback and accepts unauthenticated local requests unless a password is configured. Use TLS and an authenticated reverse proxy for remote access. Never expose the worker, Docker socket or raw SQLite files. Keep the scanning engine and base images patched.

Use short-lived GitHub App tokens wherever possible. Treat all repository and advisory text as untrusted. Check project authorization and recipient lists before starting a worker. Alerts and prompts contain package names and may include private repository details. Review agent changes before applying them.

Report suspected vulnerabilities privately to the repository maintainer through GitHub private vulnerability reporting where enabled. Do not include production tokens, webhook URLs, client files or database contents in public issues. Use synthetic reproductions.
