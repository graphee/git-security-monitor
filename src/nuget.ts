import type { Finding } from "./policy";

export type Advisory = { url: string; versions: string; severity: number };
export type Index = Record<string, Advisory[]>;
async function get(url: string) {
  if (new URL(url).origin !== "https://api.nuget.org")
    throw Error("Untrusted feed");
  const res = await fetch(url, {
    signal: AbortSignal.timeout(20000),
    redirect: "error",
  });
  if (!res.ok) throw Error("NuGet unavailable");
  const bytes = new Uint8Array(await res.arrayBuffer());
  return JSON.parse(
    new TextDecoder().decode(
      bytes[0] === 31 && bytes[1] === 139 ? Bun.gunzipSync(bytes) : bytes,
    ),
  );
}
export async function nuget() {
  const index: Index = Object.create(null);
  const pages = await get(
    "https://api.nuget.org/v3/vulnerabilities/index.json",
  );
  for (const page of pages) {
    const data: Index = await get(page["@id"]);
    for (const [name, items] of Object.entries(data))
      (index[name] ??= []).push(...items);
  }
  if (!Object.keys(index).length) throw Error("Empty NuGet feed");
  return index;
}
// Check only literal stable versions. A project declaration is not a resolved lock.
export function within(version: string, range: string) {
  const bounds = range
    .slice(1, -1)
    .split(",")
    .map((s) => s.trim());
  if (!bounds.every((b) => !b || /^\d+(?:\.\d+){0,3}$/.test(b))) return false;
  function compare(b: string) {
    const parts = b.split(".").map(Number);
    const v = version.split(".").map(Number);
    for (let i = 0; i < 4; i++) {
      const diff = (v[i] ?? 0) - (parts[i] ?? 0);
      if (diff) return diff;
    }
    return 0;
  }
  const [min, max] = bounds;
  if (bounds.length === 1) return compare(min) === 0;
  return (
    (!min ||
      compare(min) > 0 ||
      (range.startsWith("[") && compare(min) === 0)) &&
    (!max || compare(max) < 0 || (range.endsWith("]") && compare(max) === 0))
  );
}
export function declarations(xml: string) {
  const results: { name: string; version: string; file?: string }[] = [];
  for (const [tag] of xml
    .replace(/<!--[\s\S]*?-->/g, "")
    .matchAll(/<(?:PackageReference|PackageVersion|package)\s+[^>]*>/gi)) {
    const name = tag.match(
      /\b(?:Include|Update|id)\s*=\s*["']([\w.-]+)["']/i,
    )?.[1];
    const version = tag.match(
      /\bVersion\s*=\s*["'](\d+(?:\.\d+){1,3})["']/i,
    )?.[1];
    if (name && version) results.push({ name, version });
  }
  return results;
}
export function nugetFindings(
  repo: string,
  refs: ReturnType<typeof declarations>,
  index: Index,
): Finding[] {
  const hits: Finding[] = [];
  for (const { name, version } of refs)
    for (const a of index[name.toLowerCase()] ?? []) {
      if (!within(version, a.versions)) continue;
      hits.push({
        repo,
        source: "NuGet",
        file: refs.find((r) => r.name === name && r.version === version)?.file,
        id: a.url.split("/").pop()!,
        package: name + "@" + version + " (declared)",
        severity: ["low", "medium", "high", "critical"][a.severity],
        fix: "",
        link: a.url,
      });
    }
  return hits;
}
