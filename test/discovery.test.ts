import { afterEach, beforeEach, expect, test } from "bun:test";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  discover,
  ownerLogin,
  refreshRepositories,
  reloadConfig,
} from "../src/discovery";
import {
  createWorkspace,
  defaultSchedule,
  directory,
  load,
  settings,
} from "../src/policy";
import { Store } from "../src/store";
import { dashboard } from "../src/web";

const now = Date.parse("2026-06-01T10:00:00Z");
const org = { login: "Example-Org", id: 123, type: "Organization" };
const repo = (name: string, age = 0) => ({
  owner: org,
  name,
  archived: false,
  fork: false,
  pushed_at: new Date(now - age * 86400000).toISOString(),
});
const original = process.env.GSM_HOME;
let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "gsm-org-"));
  process.env.GSM_HOME = home;
});
afterEach(() => {
  if (original === undefined) delete process.env.GSM_HOME;
  else process.env.GSM_HOME = original;
  rmSync(home, { recursive: true, force: true });
});

test("accepts GitHub profile URLs and reserves /orgs/ for organizations", () => {
  expect(ownerLogin("https://github.com/Example-Org/")).toBe(org.login);
  expect(ownerLogin("https://github.com/orgs/Example-Org")).toBe(org.login);
  expect(ownerLogin("https://github.com/me", true)).toBe("me");
  expect(() => ownerLogin("https://github.com/orgs/me", true)).toThrow();
  for (const bad of [
    "http://github.com/name",
    "https://github.com.evil.test/name",
    "https://user@github.com/name",
    "https://github.com/org/project",
    "https://github.com/a/../b",
    "https://github.com/a%2Fb",
    "https://github.com/",
  ]) {
    expect(() => ownerLogin(bad)).toThrow();
  }
});

test("collects every page, includes the cutoff, and excludes forks, archives and missing pushes", async () => {
  const paths: string[] = [];
  const result = await discover(
    async (path) => {
      paths.push(path);
      if (paths.length === 1) return org;
      if (paths.length === 2)
        return [
          repo("z", 90),
          ...Array.from({ length: 99 }, (_, i) => repo("old" + i, 91)),
        ];
      return [
        repo("a"),
        { ...repo("b"), archived: true },
        { ...repo("c"), fork: true },
        { ...repo("d"), pushed_at: null },
      ];
    },
    "example-org",
    90,
    { expectedId: org.id, now },
  );
  expect(paths).toEqual([
    "/orgs/example-org",
    "/orgs/Example-Org/repos?type=all&per_page=100&page=1",
    "/orgs/Example-Org/repos?type=all&per_page=100&page=2",
  ]);
  expect(result).toEqual({
    owner: org.login,
    ownerId: org.id,
    visible: 104,
    repositories: ["a", "z"],
  });
});

test("rejects account mismatches and invalid or empty inventories", async () => {
  for (const entry of [
    { ...org, type: "User" },
    { ...org, id: 456 },
    { ...org, login: "unrelated" },
  ]) {
    await expect(
      discover(async () => entry, org.login, 90, { expectedId: org.id, now }),
    ).rejects.toThrow("identity");
  }
  for (const rows of [
    [],
    [repo("old", 91)],
    [{ ...repo("a"), owner: { ...org, id: 456 } }],
    [repo("a"), repo("A")],
    [repo("../escape")],
    [{ ...repo("a"), pushed_at: "bad" }],
  ]) {
    await expect(
      discover(
        async (path) => (path.includes("/repos?") ? rows : org),
        org.login,
        90,
        { expectedId: org.id, now },
      ),
    ).rejects.toThrow();
  }
});

test("personal discovery rejects changed identities and repositories owned by others", async () => {
  const user = { login: "Example-User", type: "User", id: 456 };
  const options = { personal: true, expectedId: user.id, now };
  for (const account of [
    { ...user, login: "other" },
    { ...user, id: 457 },
    { ...user, type: "Organization" },
  ]) {
    await expect(
      discover(async () => account, user.login, 90, options),
    ).rejects.toThrow("identity");
  }
  await expect(
    discover(
      async (path) => (path === "/user" ? user : [repo("foreign")]),
      user.login,
      90,
      options,
    ),
  ).rejects.toThrow("Unexpected repository");
});

test("a failed refresh preserves the selection and fixed lists bypass discovery", async () => {
  const config = settings.parse({
    workspace: "sample",
    schedule: defaultSchedule,
    github: {
      owner: org.login,
      ownerId: org.id,
      repositories: ["api"],
      activeDays: 90,
    },
  });
  createWorkspace(config, true);
  const api = async (path: string) => {
    if (path.endsWith("page=2")) throw Error("offline");
    if (path.includes("/repos?"))
      return Array.from({ length: 100 }, (_, i) => repo("app-" + i));
    return org;
  };
  await expect(refreshRepositories(config, api)).rejects.toThrow("offline");
  expect(load("sample")).toEqual(config);
  const fixed = settings.parse({
    ...config,
    github: { ...config.github, activeDays: undefined },
  });
  expect(
    await refreshRepositories(fixed, async () => {
      throw Error("unexpected request");
    }),
  ).toEqual(fixed);
});

test("dashboard permits managed inventory updates without accepting owner or policy changes", () => {
  const config = settings.parse({
    workspace: "sample",
    schedule: defaultSchedule,
    github: { owner: org.login, ownerId: org.id, repositories: ["api"] },
  });
  const file = createWorkspace(config, true);
  const updated = settings.parse({
    ...config,
    github: { ...config.github, repositories: ["web"] },
  });
  writeFileSync(file, JSON.stringify(updated));
  expect(() => reloadConfig(config)).toThrow("configuration changed");
  expect(reloadConfig(config, true)).toEqual(updated);
  writeFileSync(
    file,
    JSON.stringify({ ...updated, github: { ...updated.github, ownerId: 456 } }),
  );
  expect(() => reloadConfig(config, true)).toThrow("configuration changed");
  writeFileSync(file, JSON.stringify({ ...updated, feeds: !updated.feeds }));
  expect(() => reloadConfig(config, true)).toThrow("configuration changed");
});

// Exercise the real CLI and auth code with no live credentials or network.
function cli(...args: string[]) {
  const fake = join(home, "fake.ts");
  writeFileSync(
    fake,
    `
    globalThis.fetch = async (url, options) => {
      if (String(url).startsWith("https://www.cisa.gov/") && !options.headers?.Authorization)
        return Response.json({vulnerabilities:[{cveID:"CVE-1"}]});
      const expected=process.env.MOCK_PUBLIC?"":"Bearer fake-value";
      if ((options.headers.Authorization ?? "") !== expected) throw Error("wrong auth");
      const path=String(url).replace("https://api.github.com","");
      const org=${JSON.stringify(org)};
      const name=process.env.MOCK_REPO || "api";
      const r={owner:org,name,archived:false,fork:!!process.env.MOCK_FORK,pushed_at:new Date().toISOString(),default_branch:"main"};
      const user={login:"Example-User",id:456,type:"User"};
      if(path==="/user")return Response.json(user);
      if(path==="/user/repos?affiliation=owner&per_page=100&page=1")
        return Response.json([{...r,owner:user,private:true}]);
      if(path==="/repos/Example-User/"+name)return Response.json({...r,owner:user});
      if(path==="/orgs/Example-Org")return Response.json(org);
      if(path.startsWith("/orgs/Example-Org/repos?"))return Response.json([r]);
      if(path==="/repos/Example-Org/"+name)return Response.json(r);
      if(path.endsWith("/git/trees/main?recursive=1"))return Response.json({tree:[]});
      if(path.includes("/dependabot/alerts?"))return Response.json([]);
      throw Error("unexpected request");
    };
  `,
  );
  return Bun.spawnSync(
    [
      process.execPath,
      "--preload",
      fake,
      join(import.meta.dir, "../src/cli.ts"),
      ...args,
    ],
    {
      env: {
        ...process.env,
        GSM_HOME: home,
        PATH: home,
        DEMO_TOKEN: "fake-value",
        MOCK_FORK: existsSync(join(home, "fork-only")) ? "yes" : "",
        MOCK_PUBLIC: args.includes("--public") ? "yes" : "",
        MOCK_REPO: args[0] === "tick" ? "new-api" : "api",
      },
    },
  );
}
const url = "https://github.com/Example-Org";
test("personal CLI discovery requires authentication and refreshes only owned repositories", () => {
  const add = ["add", "https://github.com/Example-User", "--personal"];
  const auth = ["--token-env", "DEMO_TOKEN"];
  expect(cli(...add, "--public").exitCode).toBe(1);
  expect(cli(...add).exitCode).toBe(1);
  expect(cli("add", url, "--personal", ...auth).exitCode).toBe(1);
  expect(cli(...add, ...auth, "--dry-run").exitCode).toBe(0);
  expect(existsSync(directory("example-user"))).toBe(false);
  expect(cli(...add, ...auth).exitCode).toBe(0);
  expect(load("example-user").github).toMatchObject({
    personal: true,
    ownerId: 456,
    repositories: ["api"],
  });
  expect(cli("tick", "example-user").exitCode).toBe(2);
  expect(load("example-user").github?.repositories).toEqual(["new-api"]);
});

test("CLI previews without writes, initializes from a URL and refuses to overwrite", () => {
  const preview = cli("add", url, "--dry-run", "--public");
  expect(preview.exitCode).toBe(0);
  expect(preview.stdout.toString()).toContain("  api");
  expect(existsSync(directory("example-org"))).toBe(false);
  expect(cli("add", url, "--public").exitCode).toBe(0);
  const config = load("example-org");
  expect(config.github).toEqual({
    owner: org.login,
    ownerId: 123,
    activeDays: 90,
    repositories: ["api"],
    dependabot: false,
  });
  expect(config.slack).toBeUndefined();
  expect(config.email).toBeUndefined();
  expect(cli("add", url, "--public").exitCode).toBe(1);
  expect(load("example-org")).toEqual(config);
  expect(cli("add", url, "--scan", "--dry-run").exitCode).toBe(1);
  expect(cli("add", url, "--days", "0", "--dry-run").exitCode).toBe(1);
  expect(cli("add", url, "--name", "../outside").exitCode).toBe(1);
});
test("CLI token references stay private and a due tick updates an open dashboard", async () => {
  const result = cli(
    "add",
    url,
    "--token-env",
    "DEMO_TOKEN",
    "--days",
    "30",
    "--name",
    "team",
  );
  expect(result.exitCode).toBe(0);
  const config = load("team");
  expect(config.github?.activeDays).toBe(30);
  expect(config.github?.auth).toEqual({ tokenEnv: "DEMO_TOKEN" });
  expect(
    readFileSync(join(directory("team"), "config.json"), "utf8") +
      result.stdout +
      result.stderr,
  ).not.toContain("fake-value");
  const view = new Store(config, undefined, true);
  try {
    const fetch = dashboard([view]);
    const tick = cli("tick", "team");
    expect(tick.exitCode).toBe(2); // No lockfiles in the synthetic repository.
    expect(load("team").github?.repositories).toEqual(["new-api"]);
    const data = await (
      await fetch(new Request("http://localhost/w/team/api"))
    ).json();
    expect(data.projects).toEqual(["new-api"]);
    expect(data.gaps).toEqual(["new-api — no supported lockfiles"]);
    expect(cli("scan", "team").exitCode).toBe(2);
    expect(view.latest()?.projects.map((p) => p.name)).toEqual(["api"]);
  } finally {
    view.db.close();
  }
});
test("add --scan saves the initial report and surfaces coverage gaps", () => {
  const result = cli("add", url, "--public", "--scan");
  expect(result.exitCode).toBe(2);
  expect(result.stderr.toString()).toContain("no supported lockfiles");
  expect(cli("report", "example-org").exitCode).toBe(0);
});

test("a URL alone uses gh when signed in and never silently downgrades on refresh", () => {
  const gh = join(home, "gh");
  writeFileSync(
    gh,
    '#!/bin/sh\n[ "$*" = "auth token --hostname github.com" ] || exit 1\necho fake-value\n',
    { mode: 0o700 },
  );
  const result = cli("add", url);
  expect(result.exitCode).toBe(0);
  expect(result.stdout.toString()).toContain("GitHub CLI");
  const config = load("example-org");
  expect(config.github?.auth).toEqual({ gh: true });
  expect(JSON.stringify(config) + result.stdout + result.stderr).not.toContain(
    "fake-value",
  );
  rmSync(gh);
  expect(cli("scan", "example-org").exitCode).toBe(1);
  expect(load("example-org")).toEqual(config);
});

test("fork discovery is opt-in per workspace and persists across scheduled scans", () => {
  writeFileSync(join(home, "fork-only"), "");
  const add = ["add", url, "--token-env", "DEMO_TOKEN"];
  const preview = cli(...add, "--dry-run");
  expect(preview.exitCode).toBe(1);
  expect(preview.stderr.toString()).toContain("--include-forks");
  expect(cli(...add, "--include-forks").exitCode).toBe(0);
  expect(load("example-org").github?.includeForks).toBe(true);
  expect(load("example-org").github?.repositories).toEqual(["api"]);
  expect(cli("tick", "example-org").exitCode).toBe(2); // Fixture has no lockfiles.
  expect(load("example-org").github?.repositories).toEqual(["new-api"]);
  expect(cli(...add, "--name", "other").exitCode).toBe(1);
  expect(existsSync(directory("other"))).toBe(false);
});

test("including forks still checks the owner, archives and activity window", async () => {
  const options = { expectedId: org.id, now, includeForks: true };
  const rows = [
    { ...repo("recent"), fork: true },
    { ...repo("old", 91), fork: true },
    { ...repo("archive"), fork: true, archived: true },
    repo("regular"),
  ];
  const api = async (path: string) => (path.includes("/repos?") ? rows : org);
  expect((await discover(api, org.login, 90, options)).repositories).toEqual([
    "recent",
    "regular",
  ]);
  rows[0].owner = { ...org, id: 456 };
  await expect(discover(api, org.login, 90, options)).rejects.toThrow(
    "Unexpected repository",
  );
});
