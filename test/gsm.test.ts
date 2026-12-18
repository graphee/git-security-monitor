import { test, expect, beforeEach, afterEach } from "bun:test";
import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  symlinkSync,
  mkdirSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Store } from "../src/store";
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
import { weeklySlot, tick, services, slack, email } from "../src/notify";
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
test("lease prevents duplicate work", async () => {
  const other = new Store(c);
  await db.exclusive(async () => {
    await expect(other.exclusive(async () => {})).rejects.toThrow("busy");
  });
  other.db.close();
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
