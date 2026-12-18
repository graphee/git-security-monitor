import { sign } from "node:crypto";
import { required, type GitHub, type Repo, type Finding } from "./policy";
async function request(
  path: string,
  token: string | undefined,
  method = "GET",
  body?: string,
) {
  const r = await fetch("https://api.github.com" + path, {
    method,
    body,
    headers: {
      ...(token ? { Authorization: "Bearer " + token } : {}),
      Accept: "application/vnd.github+json",
      "User-Agent": "git-security-monitor",
    },
    redirect: "error",
    signal: AbortSignal.timeout(25000),
  });
  if (!r.ok) throw Error("GitHub HTTP " + r.status);
  return r.json() as Promise<any>;
}
export function verifyRepo(cfg: GitHub, name: string, r: Repo) {
  if (
    !cfg.repositories.includes(name) ||
    r.owner?.id !== cfg.ownerId ||
    r.owner.login.toLowerCase() !== cfg.owner.toLowerCase() ||
    r.name.toLowerCase() !== name.toLowerCase() ||
    r.archived
  )
    throw Error("Repository outside workspace or archived");
}
export function cliToken() {
  const gh = Bun.which("gh");
  if (!gh) return;
  const result = Bun.spawnSync(
    [gh, "auth", "token", "--hostname", "github.com"],
    {
      stdout: "pipe",
      stderr: "ignore",
      stdin: "ignore",
    },
  );
  if (result.exitCode === 0)
    return result.stdout.toString().trim() || undefined;
}

export function githubApi(token?: string): Api {
  return (path) => request(path, token);
}

export async function connect(cfg: GitHub): Promise<Api> {
  const auth = cfg.auth;
  if (!auth) return githubApi();
  if ("tokenEnv" in auth) return githubApi(required(auth.tokenEnv));
  if ("gh" in auth) {
    const token = cliToken();
    if (!token)
      throw Error(
        "GitHub CLI authentication unavailable. Run gh auth login for github.com.",
      );
    return githubApi(token);
  }
  const app = auth.appId,
    id = auth.installationId;
  const now = Math.floor(Date.now() / 1000);
  const part = (x: any) => Buffer.from(JSON.stringify(x)).toString("base64url");
  const input =
    part({ alg: "RS256", typ: "JWT" }) +
    "." +
    part({ iss: app, iat: now - 60, exp: now + 540 });
  const jwt =
    input +
    "." +
    sign(
      "RSA-SHA256",
      Buffer.from(input),
      await Bun.file(auth.keyFile).text(),
    ).toString("base64url");
  const path = "/app/installations/" + id;
  const info = await request(path, jwt);
  if (
    info.id !== id ||
    info.account?.id !== cfg.ownerId ||
    info.account?.login?.toLowerCase() !== cfg.owner.toLowerCase()
  )
    throw Error("Wrong GitHub installation");
  const { token } = await request(
    path + "/access_tokens",
    jwt,
    "POST",
    JSON.stringify({
      repositories: cfg.repositories,
      permissions: {
        contents: "read",
        ...(cfg.dependabot ? { vulnerability_alerts: "read" } : {}),
      },
    }),
  );
  return (path: string) => request(path, token);
}
export type Api = (path: string) => Promise<any>;
export async function pages(api: Api, path: string) {
  const rows = [];
  for (let page = 1; ; page++) {
    const batch = await api(
      path + (path.includes("?") ? "&" : "?") + "per_page=100&page=" + page,
    );
    if (!Array.isArray(batch)) throw Error("Invalid GitHub response");
    rows.push(...batch);
    if (batch.length < 100) return rows;
  }
}
export async function dependabot(api: Api, repo: Repo): Promise<Finding[]> {
  const owner = repo.owner.login;
  const alerts = await pages(
    api,
    "/repos/" + owner + "/" + repo.name + "/dependabot/alerts?state=open",
  );
  return alerts.map((a) => {
    const v = a.security_vulnerability;
    return {
      source: "Dependabot",
      file: a.dependency?.manifest_path,
      id: a.security_advisory.cve_id || a.security_advisory.ghsa_id,
      repo: repo.name,
      package: v.package.name,
      fix: v.first_patched_version?.identifier || "",
      severity: v.severity,
      link:
        "https://github.com/" +
        owner +
        "/" +
        repo.name +
        "/security/dependabot/" +
        Number(a.number),
    };
  });
}
