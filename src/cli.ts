#!/usr/bin/env bun
import { parseArgs } from "node:util";
import { resolve, basename } from "node:path";
import { ZodError } from "zod";
import { init, load, slug, directory, createWorkspace } from "./policy";
import { planWorkspace, type AddOptions } from "./discovery";
import { Store } from "./store";
import { issues, label, gaps, prompt, digest } from "./report";
import { tickIfIdle } from "./notify";
import { scanWorkspace, serve } from "./web";

const usage = `GSM · Git Security Monitor

  gsm add URL [options]               Discover active GitHub repositories
  gsm init NAME [DIRECTORY]           Create a local workspace
  gsm check NAME                      Validate configuration
  gsm scan NAME [--json]              Save a scan without sending notifications
  gsm findings NAME [--json]          List the latest findings
  gsm prompt NAME PROJECT ADVISORY    Write a remediation prompt to stdout
  gsm report NAME                     Preview a weekly email
  gsm tick NAME                       Run due jobs and deliver notifications
  gsm worker NAME                     Check schedules once a minute
  gsm serve NAME [NAME ...] [--port 8787] [--allow-scan]
    Serve a read-only dashboard. Add --allow-scan for manual scans on loopback.

Add options:
  --personal           Discover only repositories owned by your signed-in account
  --name NAME          Workspace name (defaults to the lowercase owner login)
  --days N             Last push within N days (default 90, skips archives)
  --include-forks      Include active forks for this workspace only
  --dry-run            Preview the repository list without writing anything
  --scan               Run the first scan immediately
  --token-env VAR      Read a GitHub token from this variable
  --public             Only use public access (default uses gh login if available)

GSM_HOME defaults to ~/.gsm. Only serve accepts multiple workspaces.`;
async function add(url: string, options: AddOptions) {
  if (options.scan && options["dry-run"])
    throw Error("Choose either --scan or --dry-run");
  const { config, visible, api } = await planWorkspace(url, options);
  const github = config.github!;
  const name = config.workspace;
  console.log(
    github.owner +
      " · " +
      (github.auth
        ? "gh" in github.auth
          ? "GitHub CLI"
          : "token"
        : "public access only"),
  );
  console.log(
    name +
      " · " +
      github.repositories.length +
      " of " +
      visible +
      " repositories active in the last " +
      github.activeDays +
      " days",
  );
  for (const repo of github.repositories) console.log("  " + repo);
  if (options["dry-run"]) return;
  const file = createWorkspace(config, true);
  const db = new Store(config);
  try {
    console.log("Created " + file);
    if (options.scan) {
      const report = await db.exclusive(() => db.scan(undefined, api));
      console.log(issues(report).length + " findings");
      for (const gap of gaps(report)) console.error("Coverage: " + gap);
      if (gaps(report).length) process.exitCode = 2;
    } else console.log("First scan: gsm scan " + name);
    console.log("Dashboard: gsm serve " + name);
    console.log("Scheduled scans: gsm worker " + name);
  } finally {
    db.db.close();
  }
}

async function main() {
  process.umask(0o077);
  if (process.argv[2] === "add") {
    const { positionals, values } = parseArgs({
      args: process.argv.slice(3),
      allowPositionals: true,
      options: {
        help: { type: "boolean", short: "h" },
        personal: { type: "boolean" },
        name: { type: "string" },
        days: { type: "string" },
        "include-forks": { type: "boolean" },
        "token-env": { type: "string" },
        public: { type: "boolean" },
        "dry-run": { type: "boolean" },
        scan: { type: "boolean" },
      },
    });
    if (values.help) return console.log(usage);
    if (positionals.length !== 1) throw Error(usage);
    return add(positionals[0], values);
  }
  const { positionals: args, values } = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    options: {
      help: { type: "boolean", short: "h" },
      json: { type: "boolean" },
      port: { type: "string" },
      "allow-scan": { type: "boolean" },
    },
  });
  const [command, name, project, id] = args;
  if (!command || command === "help" || values.help) {
    console.log(usage);
    return;
  }
  if (
    !name ||
    ![
      "init",
      "check",
      "scan",
      "findings",
      "report",
      "worker",
      "tick",
      "serve",
      "prompt",
    ].includes(command) ||
    (command === "prompt"
      ? args.length !== 4
      : command !== "serve" && args.length > (command === "init" ? 3 : 2)) ||
    (values.json && !["scan", "findings"].includes(command)) ||
    ((values.port || values["allow-scan"]) && command !== "serve")
  )
    throw Error(usage);
  slug.parse(name);
  if (command === "init") {
    const path = resolve(project ?? ".");
    console.log("Created " + init(name, path, basename(path)));
    return;
  }
  if (command === "serve") {
    const names = new Set(args.slice(1));
    const stores = Array.from(
      names,
      (workspace) => new Store(load(workspace), undefined, true),
    );
    serve(
      stores,
      Number(values.port ?? 8787),
      values["allow-scan"] ? scanWorkspace : undefined,
    );
    return;
  }
  const config = load(name);
  if (command === "check") {
    console.log("Valid configuration · " + directory(name));
    return;
  }
  const db = new Store(config);
  if (command === "worker") {
    console.log("GSM worker · " + name);
    while (true) {
      try {
        const before = db.latest()?.time;
        const report = await tickIfIdle(db);
        if (report && report.time !== before)
          console.log(
            report.time,
            name,
            issues(report).length,
            "findings,",
            gaps(report).length,
            "coverage gaps",
          );
      } catch (e) {
        console.error(new Date().toISOString(), safe(e));
      }
      await Bun.sleep(60000);
    }
  }
  try {
    let report = db.latest();
    if (command === "scan") report = await db.exclusive(() => db.scan());
    if (command === "tick") {
      report = await tickIfIdle(db);
      if (!report) return;
    }
    if (!report) throw Error("No matching scan. Run gsm scan " + name);
    if (command === "prompt") {
      console.log(prompt(report, project, id));
      return;
    }
    if (command === "report") {
      console.log(digest(report));
      return;
    }
    if (values.json) console.log(JSON.stringify(report, null, 2));
    else {
      const rows = issues(report);
      console.log(
        name +
          " · " +
          report.time +
          " · " +
          report.projects.length +
          " projects · " +
          rows.length +
          " findings",
      );
      for (const g of gaps(report)) console.error("Coverage: " + g);
      for (const group of rows) console.log(label(group));
    }
    if ((command === "scan" || command === "tick") && gaps(report).length)
      process.exitCode = 2;
  } finally {
    db.db.close();
  }
}
function safe(e: unknown) {
  if (e instanceof ZodError)
    return e.issues.map((i) => i.path.join(".") + " " + i.message).join("\n");
  if (e instanceof SyntaxError)
    return "Invalid JSON in workspace configuration or stored report";
  return e instanceof Error ? e.message : "Operation failed";
}
main().catch((e) => {
  console.error("gsm: " + safe(e));
  process.exitCode = 1;
});
