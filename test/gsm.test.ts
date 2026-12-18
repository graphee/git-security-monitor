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
import {
  weeklySlot,
  tick,
  tickIfIdle,
  services,
  slack,
  email,
} from "../src/notify";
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
  await expect(slack(c.slack!, "test")).rejects.toThrow("Invalid");
  process.env.GSM_TEST_HOOK = "https://hooks.slack.com/services/fixture";
  let body: any;
  const mock = async (_: unknown, options: any) => {
    body = JSON.parse(options.body);
    return new Response("ok");
  };
  await slack(c.slack!, "<!channel>", mock as unknown as typeof fetch);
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
