import { readdir, readFile, lstat, realpath } from "node:fs/promises";
import { join } from "node:path";
import { type Config, type Report, type Project, priority } from "./policy";
import { type Manifest, selected, inspect, nodeFindings, remote } from "./scan";
import { nuget, nugetFindings } from "./nuget";
import { type Api, connect, verifyRepo, dependabot } from "./github";

export async function local(path: string) {
  const root = await realpath(path);
  const files: Manifest[] = [];
  async function walk(prefix: string) {
    for (const d of await readdir(join(root, prefix), {
      withFileTypes: true,
    })) {
      if (files.length > 200) return;
      if (
        d.isSymbolicLink() ||
        [
          ".git",
          "node_modules",
          "Pods",
          "vendor",
          ".venv",
          "venv",
          ".next",
          "build",
          "dist",
        ].includes(d.name)
      )
        continue;
      const file = prefix + d.name;
      if (d.isDirectory() && file.split("/").length < 20)
        await walk(file + "/");
      else if (d.isFile() && selected(file)) {
        const absolute = join(root, file);
        files.push({
          path: file,
          size: (await lstat(absolute)).size,
          read: async () => {
            if ((await realpath(absolute)) !== absolute)
              throw Error("Path changed");
            return readFile(absolute);
          },
        });
      }
    }
  }
  await walk("");
  return { files, truncated: false };
}
async function json(url: string) {
  const r = await fetch(url, {
    signal: AbortSignal.timeout(20000),
    redirect: "error",
  });
  if (!r.ok) throw Error("Feed unavailable");
  return (await r.json()) as any;
}
export function targets(c: Config) {
  return [
    ...c.local.map((l) => ({ name: l.name, origin: l.path })),
    ...(c.github?.repositories ?? []).map((name) => ({
      name,
      origin: "https://github.com/" + c.github!.owner + "/" + name,
    })),
  ];
}
export async function collect(
  c: Config,
  options: { api?: Api; scanner?: (dir: string) => Promise<any> } = {},
): Promise<Report> {
  const gaps: string[] = [],
    projects: Project[] = [];
  let api = options.api;
  if (c.github && !api)
    try {
      api = await connect(c.github);
    } catch {
      gaps.push("GitHub authentication failed");
    }
  const kev = new Set<string>();
  if (c.feeds)
    try {
      const feed = await json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      );
      if (!feed.vulnerabilities?.length) throw Error();
      for (const v of feed.vulnerabilities) kev.add(v.cveID);
    } catch {
      gaps.push("CISA KEV unavailable");
    }
  let nodes: any[] | undefined,
    index: Awaited<ReturnType<typeof nuget>> | undefined;
  for (const target of targets(c)) {
    const p: Project = { ...target, gaps: [], findings: [] };
    projects.push(p);
    const name = p.name;
    try {
      let tree;
      const folder = c.local.find((v) => v.name === name);
      if (folder) tree = await local(folder.path);
      else {
        if (!api || !c.github) throw Error("GitHub unavailable");
        const repo = await api("/repos/" + c.github.owner + "/" + name);
        verifyRepo(c.github, name, repo);
        p.branch = repo.default_branch;
        if (c.github.dependabot)
          try {
            p.findings.push(...(await dependabot(api, repo)));
          } catch {
            p.gaps.push("Dependabot disabled or inaccessible");
          }
        tree = await remote(api, repo);
      }
      const result = await inspect(name, tree, options.scanner);
      p.gaps.push(...result.gaps);
      p.findings.push(...result.findings);
      if (c.feeds && result.nodes.size)
        try {
          nodes ??= Object.values(
            await json(
              "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json",
            ),
          );
          if (!nodes.length) throw Error();
          for (const [version, file] of result.nodes)
            p.findings.push(
              ...nodeFindings(name, [version], nodes).map((f) => ({
                ...f,
                file,
              })),
            );
        } catch {
          p.gaps.push("Node advisory index unavailable");
        }
      if (c.feeds && result.refs.length)
        try {
          index ??= await nuget();
          p.findings.push(...nugetFindings(name, result.refs, index));
        } catch {
          p.gaps.push("NuGet feed unavailable");
        }
    } catch {
      p.gaps.push("Repository unavailable or identity check failed");
    }
    for (const f of p.findings) {
      f.kev = kev.has(f.id);
      f.repo = name;
    }
    p.findings.sort(
      (a, b) => priority(a) - priority(b) || a.id.localeCompare(b.id),
    );
  }
  return {
    workspace: c.workspace,
    time: new Date().toISOString(),
    projects,
    gaps,
  };
}
