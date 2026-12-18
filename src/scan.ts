import { declarations } from "./nuget";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Finding, type Repo } from "./policy";
import type { Api } from "./github";

const manifests =
  /^(?:bun\.lockb?|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|npm-shrinkwrap\.json|requirements[\w.-]*\.txt|poetry\.lock|uv\.lock|Pipfile\.lock|go\.(?:mod|sum)|Cargo\.lock|composer\.lock|Gemfile\.lock|packages\.lock\.json|packages\.config|Directory\.Packages\.props|[\w.-]+\.csproj|pubspec\.lock|Podfile\.lock|pom\.xml|gradle\.lockfile)$/i;
const runtimes =
  /^(?:\.nvmrc|\.node-version|package\.json|Dockerfile(?:\.[\w.-]+)?)$/i;
export function selected(path: string) {
  const parts = path.split("/");
  return (
    parts.length <= 20 &&
    parts.every((p) => /^[\w. -]+$/.test(p) && p !== "." && p !== "..") &&
    !parts.some((p) =>
      [
        "vendor",
        "Pods",
        "node_modules",
        ".git",
        ".venv",
        "venv",
        ".next",
        "build",
        "dist",
      ].includes(p),
    ) &&
    (manifests.test(parts.at(-1)!) || runtimes.test(parts.at(-1)!))
  );
}
export function nodePins(file: string, body: string): string[] {
  const name = file.split("/").at(-1)!;
  if (/^Dockerfile/i.test(name))
    return Array.from(
      body.matchAll(
        /^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io\/(?:library\/)?)?node:(\d+\.\d+\.\d+)(?=[-@\s]|$)/gim,
      ),
      (m) => m[1],
    );
  if (name === "package.json") {
    const p = JSON.parse(body);
    return [p.volta?.node, p.engines?.node].filter(
      (v) => typeof v === "string" && /^\d+\.\d+\.\d+$/.test(v),
    );
  }
  return /^v?\d+\.\d+\.\d+$/.test(body.trim())
    ? [body.trim().replace(/^v/, "")]
    : [];
}
export function nodeFindings(
  repo: string,
  versions: string[],
  entries: any[],
): Finding[] {
  const hits: Finding[] = [];
  for (const version of versions)
    for (const e of entries) {
      if (
        !e.vulnerable ||
        !Bun.semver.satisfies(version, e.vulnerable) ||
        (e.patched && Bun.semver.satisfies(version, e.patched))
      )
        continue;
      for (const id of e.cve ?? [])
        hits.push({
          source: "Node.js",
          repo,
          id,
          package: "Node.js " + version,
          severity: e.severity?.toLowerCase() || "high",
          fix: e.patched || "",
          link: "https://www.cve.org/CVERecord?id=" + encodeURIComponent(id),
        });
    }
  return hits;
}
export function trivyFindings(repo: string, report: any): Finding[] {
  return (report.Results ?? []).flatMap((r: any) =>
    (r.Vulnerabilities ?? []).map((v: any) => ({
      repo,
      source: "Trivy",
      file: r.Target,
      id: v.VulnerabilityID,
      package: v.PkgName + "@" + v.InstalledVersion,
      fix: v.FixedVersion || "",
      severity: v.Severity.toLowerCase(),
      link: v.VulnerabilityID.startsWith("GHSA-")
        ? "https://github.com/advisories/" + v.VulnerabilityID
        : "https://avd.aquasec.com/nvd/" +
          encodeURIComponent(v.VulnerabilityID.toLowerCase()),
    })),
  );
}
export async function scanFiles(dir: string) {
  if (!Bun.which("trivy")) throw Error("Missing Trivy");
  const p = Bun.spawn(
    [
      "trivy",
      "fs",
      "--quiet",
      "--disable-telemetry",
      "--skip-version-check",
      "--offline-scan",
      "--list-all-pkgs",
      "--scanners",
      "vuln",
      "--format",
      "json",
      "--timeout",
      "3m",
      dir,
    ],
    {
      cwd: dir,
      stdout: "pipe",
      stderr: "ignore",
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR,
      },
    },
  );
  const out = await new Response(p.stdout).text();
  if (await p.exited) throw Error("Trivy failed");
  return JSON.parse(out);
}
// No checkout, archives, symlinks, executable content, or repository-supplied scanner configuration.
export type Manifest = {
  path: string;
  size: number;
  read: () => Promise<Buffer>;
};
export async function remote(api: Api, repo: Repo) {
  const base = "/repos/" + repo.owner.login + "/" + repo.name + "/git";
  const tree = await api(
    base + "/trees/" + encodeURIComponent(repo.default_branch) + "?recursive=1",
  );
  const files: Manifest[] = tree.tree
    .filter(
      (f: any) =>
        f.type === "blob" &&
        ["100644", "100755"].includes(f.mode) &&
        selected(f.path) &&
        /^[a-f0-9]{40}$/.test(f.sha),
    )
    .map((file: any) => ({
      path: file.path,
      size: file.size,
      read: async () =>
        Buffer.from((await api(base + "/blobs/" + file.sha)).content, "base64"),
    }));
  return { files, truncated: !!tree.truncated };
}
export async function inspect(
  name: string,
  tree: { files: Manifest[]; truncated: boolean },
  scan = scanFiles,
) {
  const files = tree.files;
  const gaps: string[] = [],
    nodes = new Map<string, string>();
  if (tree.truncated || files.length > 200) gaps.push("partial tree");
  const dir = await mkdtemp(join(tmpdir(), "manifests-"));
  const refs: ReturnType<typeof declarations> = [];
  let total = 0,
    count = 0;
  let findings: Finding[] = [];
  try {
    for (const file of files.slice(0, 200)) {
      if (
        !selected(file.path) ||
        file.size > 10000000 ||
        (total += file.size) > 32000000
      ) {
        gaps.push("file limit");
        continue;
      }
      try {
        const bytes = await file.read();
        if (bytes.length !== file.size) throw Error();
        if (
          /(?:\.csproj|Directory\.Packages\.props|packages\.config)$/i.test(
            file.path,
          )
        )
          refs.push(
            ...declarations(bytes.toString()).map((ref) => ({
              ...ref,
              file: file.path,
            })),
          );
        if (runtimes.test(file.path.split("/").at(-1)!))
          for (const v of nodePins(file.path, bytes.toString()))
            nodes.set(v, file.path);
        else {
          await Bun.write(join(dir, file.path), bytes);
          count++;
        }
      } catch {
        gaps.push("manifest unavailable");
      }
    }
    if (count)
      try {
        const report = await scan(dir);
        if (!report.Results?.some((r: any) => r.Packages?.length))
          gaps.push(
            refs.length ? "NuGet declarations only" : "no Trivy packages",
          );
        findings = trivyFindings(name, report);
      } catch (e) {
        gaps.push(
          e instanceof Error && e.message === "Missing Trivy"
            ? "Install Trivy or use the GSM Docker image"
            : "Trivy failed",
        );
      }
    else gaps.push("no supported lockfiles");
    return { refs, nodes, findings, gaps: [...new Set(gaps)] };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
