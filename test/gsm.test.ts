import { test, expect, beforeEach, afterEach } from "bun:test";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  symlinkSync,
  mkdirSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Store } from "../src/store";
import { slack } from "../src/slack";
import { dashboard, scanWorkspace } from "../src/web";
import { collect, local, targets } from "../src/collect";
import {
  type Report,
  type Config,
  settings,
  directory,
  init,
  load,
} from "../src/policy";
import { verifyRepo } from "../src/github";
import { weeklySlot, tick, tickIfIdle, services, email } from "../src/notify";
import { prompt, groupedPrompt, digest, issues } from "../src/report";
import { nodeFindings, nodePins } from "../src/scan";
import { within } from "../src/nuget";

let home: string, c: Config, r: Report, db: Store;
const previous = process.env.GSM_HOME;
const monday = new Date("2026-06-01T06:00:00Z");
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "gsm-test-"));
  process.env.GSM_HOME = home;
  init("alpha", home);
  c = settings.parse({
    ...load("alpha"),
    feeds: false,
    schedule: {
      timezone: "Europe/Paris",
      weeklyDay: "Mon",
      weeklyHour: 8,
      everyHours: 24,
    },
    slack: { webhookEnv: "GSM_TEST_HOOK" },
    email: {
      smtpUrlEnv: "GSM_TEST_SMTP",
      from: "monitor@example.test",
      to: ["dev@example.test"],
    },
  });
  db = new Store(c);
  r = {
    workspace: "alpha",
    time: monday.toISOString(),
    gaps: [],
    projects: [
      {
        ...targets(c)[0],
        gaps: [],
        findings: [
          {
            repo: "project",
            id: "CVE-2026-1234",
            package: "dep@1.2.3",
            fix: "1.2.4",
            severity: "critical",
            link: "https://example.test/advisory",
            file: "bun.lock",
          },
        ],
      },
    ],
  };
});
afterEach(() => {
  db.db.close();
  if (previous === undefined) delete process.env.GSM_HOME;
  else process.env.GSM_HOME = previous;
  delete process.env.GSM_TEST_HOOK;
  delete process.env.GSM_TEST_SLACK_BOT;
  delete process.env.GSM_TEST_SMTP;
  rmSync(home, { recursive: true, force: true });
});
test("rejects traversal, clobbering and mismatched workspace identities", () => {
  expect(() => directory("../demo")).toThrow();
  expect(() => init("alpha", home)).toThrow();
  expect(
    () => new Store({ ...c, workspace: "beta" }, directory("alpha")),
  ).toThrow();
  expect(() => db.save({ ...r, workspace: "foreign" })).toThrow();
  init("beta", home);
  const beta = new Store(load("beta"));
  db.save(r);
  expect(beta.latest()).toBeUndefined();
  beta.db.close();
});
test("old projects disappear immediately when scope changes", () => {
  db.save(r);
  const other = new Store({
    ...c,
    local: [{ name: "project", path: "/different" }],
  });
  expect(other.latest()).toBeUndefined();
  other.db.close();
});
test("selected GitHub repos must match login and ID", () => {
  const cfg = {
    owner: "sample",
    ownerId: 123,
    repositories: ["one"],
    dependabot: false,
  };
  const repo = {
    id: 1,
    name: "one",
    owner: { login: "sample", id: 123 },
    default_branch: "main",
    archived: false,
  };
  verifyRepo(cfg, "one", repo);
  expect(() => verifyRepo(cfg, "two", repo)).toThrow();
  expect(() =>
    verifyRepo(cfg, "one", { ...repo, owner: { login: "sample", id: 124 } }),
  ).toThrow();
});
test("Trivy disables telemetry and version checks but still updates its database", () => {
  // Capture the scanner arguments without installing Trivy or using the network.
  writeFileSync(
    join(home, "trivy"),
    `#!/bin/sh
printf '%s\\n' "$@" > args.txt
echo '{}'
`,
    { mode: 0o700 },
  );
  const child = Bun.spawnSync(
    [
      process.execPath,
      "-e",
      'import { scanFiles } from "./src/scan"; await scanFiles(process.env.GSM_HOME)',
    ],
    { cwd: join(import.meta.dir, ".."), env: { GSM_HOME: home, PATH: home } },
  );
  expect(child.exitCode).toBe(0);
  const args = readFileSync(join(home, "args.txt"), "utf8").trim().split("\n");
  expect(args[0]).toBe("fs");
  expect(args).toContain("--disable-telemetry");
  expect(args).toContain("--skip-version-check");
  expect(args).toContain("--offline-scan");
  expect(args).not.toContain("--skip-db-update");
  expect(args).not.toContain("--skip-java-db-update");
});
test("local scans consume selected files only", async () => {
  writeFileSync(join(home, "requirements.txt"), "example==0.1");
  writeFileSync(join(home, ".env"), "sensitive");
  symlinkSync(join(home, ".env"), join(home, "bun.lock"));
  mkdirSync(join(home, "node_modules"));
  writeFileSync(join(home, "node_modules", "yarn.lock"), "ignored");
  expect((await local(home)).files.map((f) => f.path)).toEqual([
    "requirements.txt",
  ]);
  const report = await collect(c, {
    scanner: async () => ({
      Results: [
        {
          Target: "requirements.txt",
          Packages: [{}],
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-1",
              Severity: "HIGH",
              PkgName: "example",
              InstalledVersion: "0.1",
            },
          ],
        },
      ],
    }),
  });
  expect(issues(report)[0][0].file).toBe("requirements.txt");
  expect(report.projects[0].gaps).toHaveLength(0);
});
test("inaccessible and incomplete scans are visible", async () => {
  const report = await collect({
    ...c,
    local: [{ name: "none", path: join(home, "unknown") }],
  });
  expect(digest(report)).toContain("Incomplete coverage");
});
test("prompts stay scoped and include evidence", () => {
  r.projects.push({ name: "other", origin: "private", gaps: [], findings: [] });
  const text = prompt(r, "project", "CVE-2026-1234");
  expect(text).toContain("bun.lock");
  expect(text).toContain("https://example.test/advisory");
  expect(text).not.toContain("private");
  expect(text).not.toContain(home);
  expect(() => prompt(r, "other", "CVE-2026-1234")).toThrow();
});
test("different clocks in summer and winter", () => {
  expect(weeklySlot(c, monday)).toBe("2026-06-01");
  expect(weeklySlot(c, new Date("2026-12-21T06:00Z"))).toBeUndefined();
  expect(weeklySlot(c, new Date("2026-12-21T07:00Z"))).toBe("2026-12-21");
});
test("one scan and one message per channel, persists across restarts", async () => {
  const calls: string[] = [];
  const io = {
    collect: async () => {
      calls.push("scan");
      return r;
    },
    email: async () => {
      calls.push("mail");
    },
    slack: async () => {
      calls.push("slack");
    },
  };
  await tick(db, monday, io);
  const reopened = new Store(c);
  await tick(reopened, monday, io);
  reopened.db.close();
  expect(calls).toEqual(["scan", "slack", "mail"]);
});
test("failures are retried independently and incomplete scans never clear known alerts", async () => {
  const calls: string[] = [];
  const io = {
    collect: async () => r,
    email: async () => {
      calls.push("mail");
    },
    slack: async () => {
      calls.push("slack");
      if (calls.length === 1) throw Error();
    },
  };
  await expect(tick(db, monday, io)).rejects.toThrow("Slack");
  await tick(db, monday, io);
  const incomplete = structuredClone(r);
  incomplete.projects[0].findings = [];
  incomplete.projects[0].gaps = ["Trivy unavailable"];
  db.save(incomplete);
  await tick(db, monday, io);
  db.save(r);
  await tick(db, monday, io);
  expect(calls).toEqual(["slack", "mail", "slack"]);
});
test("clean resolution rearms urgent alerts and low findings stay quiet", async () => {
  let alerts = 0;
  const io = {
    ...services,
    collect: async () => r,
    email: async () => {},
    slack: async () => {
      alerts++;
    },
  };
  await tick(db, monday, io);
  const quiet = structuredClone(r);
  quiet.projects[0].findings[0].severity = "low";
  db.save(quiet);
  await tick(db, monday, io);
  expect(alerts).toBe(1);
  quiet.projects[0].findings[0].kev = true;
  db.save(quiet);
  await tick(db, monday, io);
  expect(alerts).toBe(2);
});
test("overlapping ticks skip only the locked workspace and manual scans fail fast", async () => {
  init("beta", home);
  const other = new Store(c);
  const beta = new Store(load("beta"));
  const view = new Store(c, directory("alpha"), true);
  try {
    await db.exclusive(async () => {
      db.save(r);
      expect(view.latest()).toEqual(r);
      await expect(view.exclusive(async () => {})).rejects.toThrow("Read-only");
      await expect(other.exclusive(async () => {})).rejects.toThrow("busy");
      expect(await beta.exclusive(async () => "ran")).toBe("ran");
      const child = Bun.spawnSync(
        [
          process.execPath,
          join(import.meta.dir, "../src/cli.ts"),
          "tick",
          "alpha",
        ],
        { env: { ...process.env, GSM_HOME: home } },
      );
      expect(child.exitCode).toBe(0);
      expect(child.stderr.toString()).toContain("tick skipped");
      expect(
        await tickIfIdle(other, monday, {
          ...services,
          collect: async () => {
            throw Error("duplicate scan");
          },
        }),
      ).toBeUndefined();
    });
    expect(await other.exclusive(async () => "ran")).toBe("ran");
  } finally {
    other.db.close();
    beta.db.close();
    view.db.close();
  }
});

test("abrupt exit releases the workspace immediately without a lease timeout", async () => {
  const script = `
    import { Store } from "./src/store";
    import { load } from "./src/policy";
    const store = new Store(load("alpha"));
    await store.exclusive(async () => process.exit(42));
  `;
  const child = Bun.spawnSync([process.execPath, "-e", script], {
    cwd: join(import.meta.dir, ".."),
    env: { ...process.env, GSM_HOME: home },
  });
  expect(child.exitCode).toBe(42);
  expect(await db.exclusive(async () => "recovered")).toBe("recovered");
  expect(db.get("lease")).toBeUndefined();
});

test("migration respects active legacy leases and removes expired ones", async () => {
  const token = Date.now() + 600000 + ":legacy";
  db.put("lease", token);
  await expect(db.exclusive(async () => {})).rejects.toThrow("busy");
  expect(db.get("lease")).toBe(token);
  db.put("lease", "1:expired");
  await expect(
    tickIfIdle(db, monday, {
      ...services,
      collect: async () => {
        throw Error("collection failed");
      },
    }),
  ).rejects.toThrow("collection failed");
  expect(db.get("lease")).toBeUndefined();
  expect(await db.exclusive(async () => "retry")).toBe("retry");
});
test("Slack requires trusted host and sends plain text", async () => {
  process.env.GSM_TEST_HOOK = "https://invalid.example/services/xyz";
  const message = {
    text: "test",
    blocks: [
      { type: "section", text: { type: "plain_text", text: "<!channel>" } },
    ],
  };
  await expect(slack(c.slack!, message)).rejects.toThrow("Invalid");
  process.env.GSM_TEST_HOOK = "https://hooks.slack.com/services/fixture";
  let body: any;
  const mock = async (_: unknown, options: any) => {
    body = JSON.parse(options.body);
    return new Response("ok");
  };
  await slack(c.slack!, message, mock as unknown as typeof fetch);
  expect(body.blocks[0].text.type).toBe("plain_text");
});
test("SMTP sends a complete report to a loopback-only receiver", async () => {
  let message = "";
  const listener = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(s) {
        s.write("220 test ESMTP\r\n");
      },
      data(s, b) {
        const text = b.toString();
        if (/^EHLO/.test(text)) s.write("250 localhost\r\n");
        else if (text === "DATA\r\n") s.write("354 go\r\n");
        else if (/^(MAIL|RCPT)/.test(text)) s.write("250 ok\r\n");
        else if (/^QUIT/.test(text)) s.end("221 bye\r\n");
        else {
          message += text;
          if (message.endsWith("\r\n.\r\n")) s.write("250 accepted\r\n");
        }
      },
    },
  });
  try {
    process.env.GSM_TEST_SMTP = "smtp://127.0.0.1:" + listener.port;
    await email(c.email!, "GSM weekly report", digest(r));
    expect(message).toContain("To: dev@example.test");
    expect(message).toContain("Subject: GSM weekly report");
  } finally {
    listener.stop(true);
  }
});
test("Node exclusions and NuGet range boundaries", () => {
  const versions = nodePins(
    "Dockerfile",
    "FROM node:24.24.0-slim\nFROM node:26.15.0",
  );
  expect(
    nodeFindings("project", versions, [
      {
        cve: ["CVE-2026-143945"],
        vulnerable: "26.x",
        patched: "^26.15.1",
        severity: "critical",
      },
    ]),
  ).toHaveLength(1);
  expect(within("1.0.1", "[1.0.0,1.0.1)")).toBe(false);
});
test("failed weekly email retries outside the slot and creates a comparison baseline only on success", async () => {
  const messages: string[] = [];
  const io = {
    collect: async () => r,
    slack: async () => {},
    email: async (_c: unknown, _s: string, body: string) => {
      messages.push(body);
      if (messages.length === 1) throw Error("offline");
    },
  };
  await expect(tick(db, monday, io)).rejects.toThrow("SMTP");
  expect(db.get("baseline")).toBeUndefined();
  await tick(db, new Date("2026-06-02T08:00Z"), io);
  r.projects[0].findings = [];
  await tick(db, new Date("2026-06-08T08:00Z"), io);
  expect(messages).toHaveLength(3);
  expect(messages[2]).toContain("1 no longer detected");
});
test("read-only dashboard cannot write to shared scan storage", () => {
  const view = new Store(c, directory("alpha"), true);
  db.save(r);
  expect(view.latest()).toEqual(r);
  expect(() => view.save(r)).toThrow();
  view.db.close();
});
test("Github reads only explicit targets and rejects mismatched repositories before reading files", async () => {
  const paths: string[] = [];
  const cfg = settings.parse({
    ...c,
    local: [],
    github: { owner: "example", ownerId: 123, repositories: ["one"] },
  });
  const report = await collect(cfg, {
    api: async (path) => {
      paths.push(path);
      return { owner: { id: 999, login: "other" }, name: "one" };
    },
  });
  expect(paths).toEqual(["/repos/example/one"]);
  expect(report.projects[0].gaps).toHaveLength(1);
});
test("group prompts include only the selected project and advisories, once each", () => {
  const p = r.projects[0],
    f = p.findings[0];
  p.branch = "main";
  p.findings.push(
    { ...f, file: "second.lock" },
    {
      ...f,
      id: "CVE-2",
      severity: "high",
      kev: true,
      link: "https://example.test/two",
    },
    { ...f, id: "CVE-3", package: "hidden" },
  );
  r.projects.push({
    name: "other",
    origin: "private",
    gaps: [],
    findings: [
      { ...f, repo: "other", package: "foreign" },
      { ...f, repo: "other", id: "CVE-4" },
    ],
  });
  const text = groupedPrompt(r, "project", ["CVE-2", f.id, "CVE-2"]);
  expect(text).toContain("2 security findings");
  expect(text).toContain("main");
  expect(text).toContain("second.lock");
  expect(text).toContain("https://example.test/two");
  expect(text.match(/CVE-2"/g)).toHaveLength(1);
  expect(text).toContain(f.id);
  expect(text).not.toContain("foreign");
  expect(text).not.toContain("hidden");
  expect(text).not.toContain(home);
  expect(() => groupedPrompt(r, "project", ["CVE-2", "CVE-4"])).toThrow();
  expect(() => groupedPrompt(r, "project", [])).toThrow();
  expect(() => groupedPrompt(r, "", [f.id])).toThrow();
});

test("dashboard scopes simultaneous reviews and prompts with identical project, advisory and scan keys", async () => {
  init("beta", home);
  init("unlisted", home);
  const first = r.projects[0].findings[0];
  const second = { ...first, id: "CVE-2026-5678" };
  r.projects[0].findings.push(second);
  db.save(r);
  const beta = new Store(load("beta"));
  const other = structuredClone(r);
  other.workspace = "beta";
  other.gaps = ["beta-only gap"];
  for (const f of other.projects[0].findings) f.package = "private-beta@1";
  beta.save(other);
  beta.db.close();

  const stores = ["alpha", "beta"].map(
    (name) => new Store(load(name), undefined, true),
  );
  try {
    const handle = dashboard(stores);
    const get = (path: string) =>
      handle(new Request("http://localhost" + path));
    const single =
      "/prompt?" +
      new URLSearchParams({ repo: first.repo, id: first.id, time: r.time });
    const group = (prefix: string, ids = [first.id, second.id]) =>
      handle(
        new Request("http://localhost" + prefix + "/prompt/group", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ repo: first.repo, ids, time: r.time }),
        }),
      );
    expect((await get("/")).headers.get("location")).toBe("/w/alpha/");
    for (const prefix of ["", "/w/unlisted", "/w/%2e%2e", "/w/unknown"]) {
      expect((await get(prefix + "/api")).status).toBe(404);
      expect((await get(prefix + single)).status).toBe(404);
      expect((await group(prefix)).status).toBe(404);
    }
    await Promise.all(
      ["alpha", "beta"].map(async (name) => {
        const prefix = "/w/" + name;
        const api = await get(prefix + "/api");
        expect(api.headers.get("cache-control")).toBe("no-store");
        const data = await api.json();
        expect(data.workspace).toBe(name);
        expect(data.workspaces).toEqual(["alpha", "beta"]);
        expect(data.gaps).toEqual(name === "alpha" ? [] : other.gaps);
        for (const text of [
          JSON.stringify(data.rows),
          await (await get(prefix + single)).text(),
          await (await group(prefix)).text(),
        ]) {
          expect(text).toContain(
            name === "alpha" ? first.package : "private-beta@1",
          );
          expect(text).not.toContain(
            name === "alpha" ? "private-beta@1" : first.package,
          );
        }
      }),
    );
    expect((await group("/w/beta", [first.id, "missing"])).status).toBe(409);
    expect((await get("/w/alpha/prompt?time=stale")).status).toBe(409);
  } finally {
    for (const store of stores) store.db.close();
  }
});

test("single dashboard preserves legacy routes and authentication protects workspace discovery", async () => {
  db.save(r);
  const single = dashboard([db]);
  const request = (path: string) => new Request("http://localhost" + path);
  expect((await single(request("/"))).status).toBe(200);
  expect((await (await single(request("/api"))).json()).workspaces).toEqual([
    "alpha",
  ]);
  expect((await single(request("/w/beta/api"))).status).toBe(404);
  expect(
    (await single(new Request("http://external.test/w/alpha/api"))).status,
  ).toBe(403);
  const protectedDashboard = dashboard([db], "example-password");
  for (const path of [
    "/",
    "/w/alpha/api",
    "/w/unknown/api",
    "/w/alpha/prompt",
  ]) {
    expect((await protectedDashboard(request(path))).status).toBe(401);
  }
  const authorized = request("/w/alpha/api");
  authorized.headers.set(
    "authorization",
    "Basic " + btoa("gsm:example-password"),
  );
  expect((await protectedDashboard(authorized)).status).toBe(200);
});

const origin = "http://127.0.0.1:8787";
function scanRequest(path = "/w/alpha/scan", body?: string) {
  return new Request(origin + path, {
    method: "POST",
    headers: { origin, "X-GSM-Action": "scan" },
    body,
  });
}

test("manual dashboard scans require opt-in, an authorized local origin and a listed workspace", async () => {
  let calls = 0;
  const run = async () => {
    calls++;
  };
  const readOnly = dashboard([db]);
  expect((await readOnly(scanRequest())).status).toBe(405);
  expect(
    (await (await readOnly(new Request(origin + "/api"))).json()).scan,
  ).toBeUndefined();
  expect((await dashboard([db], "secret", run)(scanRequest())).status).toBe(
    401,
  );
  const handle = dashboard([db], undefined, run);
  for (const key of ["origin", "X-GSM-Action"]) {
    const req = scanRequest();
    req.headers.delete(key);
    expect((await handle(req)).status).toBe(403);
  }
  const cross = scanRequest();
  cross.headers.set("origin", "http://127.0.0.1:1234");
  expect((await handle(cross)).status).toBe(403);
  expect((await handle(scanRequest("/scan"))).status).toBe(405);
  expect((await handle(scanRequest("/w/other/scan"))).status).toBe(404);
  expect(
    (await handle(scanRequest("/w/alpha/scan?workspace=other"))).status,
  ).toBe(400);
  expect((await handle(scanRequest(undefined, "other"))).status).toBe(400);
  expect(calls).toBe(0);
});

test("dashboard joins repeated requests, isolates scan status and keeps failures private", async () => {
  init("beta", home);
  const beta = new Store(load("beta"));
  db.save(r);
  const other = structuredClone(r);
  other.workspace = "beta";
  other.projects[0].findings[0].package = "beta-only";
  beta.save(other);
  const pending = Promise.withResolvers<void>();
  const calls: string[] = [];
  const handle = dashboard([db, beta], undefined, async (view) => {
    calls.push(view.config.workspace);
    if (view === beta) throw Error("Private scanner details");
    await pending.promise;
    db.save({ ...r, time: "2026-06-02T00:00:00Z" });
  });
  const read = async (path: string) =>
    (await handle(new Request(origin + path))).json();
  try {
    expect((await handle(scanRequest())).status).toBe(202);
    expect((await handle(scanRequest())).status).toBe(202);
    expect((await read("/w/alpha/api")).time).toBe(r.time);
    expect(await read("/w/beta/scan")).toEqual({ state: "idle" });
    await handle(scanRequest("/w/beta/scan"));
    expect(await read("/w/beta/scan")).toEqual({ state: "failed" });
    expect(await read("/w/alpha/scan")).toEqual({ state: "running" });
    expect(calls).toEqual(["alpha", "beta"]);
    pending.resolve();
    await Bun.sleep(0);
    expect((await read("/w/alpha/api")).scan).toBe("complete");
    expect((await read("/w/alpha/api")).time).toBe("2026-06-02T00:00:00Z");
    expect(beta.latest()).toEqual(other);
  } finally {
    beta.db.close();
  }
});

test("manual scans honor the worker lock and update a read-only view without notifications", async () => {
  writeFileSync(join(directory("alpha"), "config.json"), JSON.stringify(c));
  const view = new Store(load("alpha"), undefined, true);
  const handle = dashboard([view], undefined, scanWorkspace);
  try {
    await db.exclusive(async () => {
      await handle(scanRequest());
      await Bun.sleep(0);
      const result = await handle(new Request(origin + "/w/alpha/scan"));
      expect(await result.json()).toEqual({ state: "busy" });
      expect(view.latest()).toBeUndefined();
    });
    await scanWorkspace(view);
    expect(view.latest()?.workspace).toBe("alpha");
    expect(view.latest()?.projects[0].gaps.length).toBeGreaterThan(0);
    expect(() => view.put("key", "value")).toThrow();
    writeFileSync(
      join(directory("alpha"), "config.json"),
      JSON.stringify({ ...c, local: [{ name: "new", path: home }] }),
    );
    await expect(scanWorkspace(view)).rejects.toThrow("configuration changed");
  } finally {
    view.db.close();
  }
});

const bot = { botTokenEnv: "GSM_TEST_SLACK_BOT", channelId: "C0123456789" };
function slackFixture() {
  c.slack = bot;
  c.email = undefined;
  process.env.GSM_TEST_SLACK_BOT = "xoxb-fake";
  c.local.push({ name: "shop", path: home });
  const first = r.projects[0].findings[0];
  const second = {
    ...first,
    id: "CVE-2026-2345",
    kev: true,
    severity: "low",
    package: "<!channel> dep@2",
    link: "javascript:fake",
  };
  r.projects[0].findings.push(
    second,
    { ...first },
    { ...first, id: "quiet", severity: "high" },
  );
  r.projects.push({
    ...targets(c)[1],
    gaps: [],
    findings: [{ ...first, repo: "shop", package: "shop-only@1" }],
  });
  db.save(r);
}
test("Slack settings select one delivery method and require a channel ID", () => {
  expect(settings.parse({ ...c, slack: bot }).slack).toEqual(bot);
  for (const bad of [
    { ...bot, channelId: "#alerts" },
    { ...bot, channelId: "D0123456789" },
    { ...bot, webhookEnv: "HOOK" },
    { botTokenEnv: "BOT" },
    { ...bot, botTokenEnv: "xoxb-value" },
  ]) {
    expect(settings.safeParse({ ...c, slack: bad }).success).toBe(false);
  }
});
test("Slack posts one summary and one non-broadcast reply per repository, with grouped literal evidence", async () => {
  slackFixture();
  const messages: any[] = [];
  const waits: number[] = [];
  const mock = async (url: unknown, options: any) => {
    expect(url).toBe("https://slack.com/api/chat.postMessage");
    expect(options.headers.Authorization).toBe("Bearer xoxb-fake");
    expect(options.redirect).toBe("error");
    messages.push(JSON.parse(options.body));
    return Response.json({
      ok: true,
      channel: bot.channelId,
      ts: messages.length + ".001",
    });
  };
  const io = {
    ...services,
    slack: (
      destination: NonNullable<Config["slack"]>,
      message: Parameters<typeof slack>[1],
    ) =>
      slack(
        destination,
        message,
        mock as unknown as typeof fetch,
        async (ms) => {
          waits.push(ms);
        },
      ),
  };
  await tick(db, monday, io);
  await tick(db, monday, io);
  expect(messages).toHaveLength(3);
  const [parent, project, shop] = messages;
  expect(parent.thread_ts).toBeUndefined();
  expect(parent.text).toContain("3 new urgent findings across 2 repositories");
  expect(parent.text).toContain(
    "1 with known exploitation (KEV) · 2 other critical",
  );
  expect(JSON.stringify(parent)).not.toContain("CVE-");
  for (const msg of messages) {
    expect(msg.channel).toBe(bot.channelId);
    expect(msg.reply_broadcast).toBeUndefined();
    expect(msg.mrkdwn).toBe(false);
    expect(msg.unfurl_links).toBe(false);
    expect(JSON.stringify(msg)).not.toContain("xoxb-");
  }
  expect(project.thread_ts).toBe("1.001");
  expect(shop.thread_ts).toBe("1.001");
  expect(project.text).toContain("project · 2 new urgent findings");
  expect(shop.text).toContain("shop · 1 new urgent finding");
  const rows = project.blocks[0].elements;
  expect(rows).toHaveLength(3);
  expect(rows[1].elements[1]).toEqual({ type: "text", text: "CVE-2026-2345" });
  expect(rows[1].elements[2].text).toContain("<!channel> dep@2");
  expect(rows[2].elements[1]).toEqual({
    type: "link",
    text: "CVE-2026-1234",
    url: "https://example.test/advisory",
  });
  expect(rows[2].elements[2].text).toBe("  ·  dep@1.2.3 → 1.2.4");
  expect(JSON.stringify(project)).not.toMatch(/shop-only|quiet|javascript:/);
  expect(JSON.stringify(shop)).not.toContain("dep@");
  expect(waits).toEqual([1000, 1000]);
});
test("a failed thread resumes only missing replies after restart, separate from new findings", async () => {
  slackFixture();
  const calls: Parameters<typeof slack>[1][] = [];
  const io = {
    ...services,
    slack: async (_: unknown, message: Parameters<typeof slack>[1]) => {
      calls.push(message);
      if (calls.length === 3) throw Error("offline");
      return calls.length + ".001";
    },
  };
  await expect(tick(db, monday, io)).rejects.toThrow("Slack");
  expect(db.get("slackThread")).not.toContain("xoxb-fake");
  r.projects[0].findings.push({
    ...r.projects[0].findings[0],
    id: "CVE-2026-9999",
  });
  db.save(r);
  const reopened = new Store(c);
  try {
    await tick(reopened, monday, io);
    await tick(reopened, monday, io);
    expect(calls.map((m) => m.thread_ts)).toEqual([
      undefined,
      "1.001",
      "1.001",
      "1.001",
      undefined,
      "5.001",
    ]);
    expect(calls[3].text).toContain("shop");
    expect(calls[4].text).toContain("1 new urgent finding across 1 repository");
    expect(JSON.stringify(calls[5])).toContain("CVE-2026-9999");
    expect(reopened.get("slackThread")).toBe("");
  } finally {
    reopened.db.close();
  }
});
test("failed threads never resume in another channel", async () => {
  slackFixture();
  const io = {
    ...services,
    slack: async (_: unknown, m: Parameters<typeof slack>[1]) => {
      if (m.thread_ts) throw Error("offline");
      return "1.001";
    },
  };
  await expect(tick(db, monday, io)).rejects.toThrow("Slack");
  c.slack = { ...bot, channelId: "C0123456790" };
  const parents: (string | undefined)[] = [];
  await tick(db, monday, {
    ...services,
    slack: async (_, m) => {
      parents.push(m.thread_ts);
      return "2.001";
    },
  });
  expect(parents).toEqual([undefined, "2.001", "2.001"]);
});
test("Slack honors Retry-After and rejects API errors, missing timestamps and mismatched channels", async () => {
  process.env.GSM_TEST_SLACK_BOT = "xoxb-fake";
  const waits: number[] = [];
  const message = { text: "summary", blocks: [] };
  const responses = [
    new Response("", { status: 429, headers: { "retry-after": "3" } }),
    Response.json({ ok: true, ts: "2.003", channel: bot.channelId }),
  ];
  const mock = async () => responses.shift()!;
  expect(
    await slack(bot, message, mock as unknown as typeof fetch, async (ms) => {
      waits.push(ms);
    }),
  ).toBe("2.003");
  expect(waits).toEqual([3000]);
  for (const result of [
    { ok: false, error: "not_in_channel" },
    { ok: true, channel: bot.channelId },
    { ok: true, channel: "C999999999", ts: "2.345" },
  ]) {
    responses.push(Response.json(result));
    await expect(
      slack(bot, message, mock as unknown as typeof fetch),
    ).rejects.toThrow("Slack rejected");
  }
});
test("incoming webhooks group repositories in one post and keep oversized reports bounded", async () => {
  slackFixture();
  c.slack = { webhookEnv: "GSM_TEST_HOOK" };
  const sent: Parameters<typeof slack>[1][] = [];
  const io = {
    ...services,
    slack: async (_: unknown, message: Parameters<typeof slack>[1]) => {
      sent.push(message);
    },
  };
  await tick(db, monday, io);
  expect(sent).toHaveLength(1);
  expect(sent[0].blocks).toHaveLength(4);
  expect(JSON.stringify(sent[0].blocks[2])).toContain("project · 2 new urgent");
  expect(JSON.stringify(sent[0].blocks[3])).toContain("shop · 1 new urgent");
  r.projects[0].findings.push({
    ...r.projects[0].findings[0],
    id: "oversized",
    package: "x".repeat(50000),
  });
  db.save(r);
  await tick(db, monday, io);
  expect(JSON.stringify(sent[1])).toContain("gsm findings alpha");
  expect(JSON.stringify(sent[1]).length).toBeLessThan(4000);
});

test("switching from a webhook to a bot only threads newly discovered findings", async () => {
  slackFixture();
  const messages: Parameters<typeof slack>[1][] = [];
  const io = {
    ...services,
    slack: async (_: unknown, message: Parameters<typeof slack>[1]) => {
      messages.push(message);
      return messages.length + ".005";
    },
  };
  c.slack = { webhookEnv: "GSM_TEST_HOOK" };
  await tick(db, monday, io);
  c.slack = bot;
  await tick(db, monday, io);
  expect(messages).toHaveLength(1);
  r.projects[0].findings.push({
    ...r.projects[0].findings[0],
    id: "CVE-2026-9876",
  });
  db.save(r);
  await tick(db, monday, io);
  expect(messages).toHaveLength(3);
  expect(messages[1].text).toContain(
    "1 new urgent finding across 1 repository",
  );
  expect(messages[2].thread_ts).toBe("2.005");
  expect(JSON.stringify(messages[2])).toContain("CVE-2026-9876");
  expect(JSON.stringify(messages[2])).not.toContain("CVE-2026-1234");
});
