import { existsSync, renameSync, writeFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { cliToken, githubApi, pages, type Api } from "./github";
import {
  activeDays,
  defaultSchedule,
  directory,
  env,
  load,
  project,
  required,
  settings,
  slug,
  type Config,
} from "./policy";

export function organization(url: string) {
  const match =
    /^https:\/\/github\.com\/(?:orgs\/)?([a-z0-9][a-z0-9-]{0,38})\/?$/i.exec(
      url,
    );
  if (!match)
    throw Error(
      "Expected an organization URL like https://github.com/example-org",
    );
  return match[1];
}

export async function discover(
  api: Api,
  login: string,
  days: number,
  {
    expectedId,
    now = Date.now(),
    includeForks = false,
  }: {
    expectedId?: number;
    now?: number;
    includeForks?: boolean;
  } = {},
) {
  const org = await api("/orgs/" + login);
  if (
    org?.type !== "Organization" ||
    typeof org.login !== "string" ||
    org.login.toLowerCase() !== login.toLowerCase() ||
    !Number.isSafeInteger(org.id) ||
    org.id <= 0 ||
    (expectedId !== undefined && org.id !== expectedId)
  ) {
    throw Error("GitHub organization identity mismatch");
  }
  const repos = await pages(api, "/orgs/" + org.login + "/repos?type=all");
  const cutoff = now - days * 86400000;
  const repositories: string[] = [];
  const seen = new Set<string>();
  for (const repo of repos) {
    if (
      repo?.owner?.id !== org.id ||
      typeof repo.owner.login !== "string" ||
      repo.owner.login.toLowerCase() !== org.login.toLowerCase() ||
      typeof repo.archived !== "boolean" ||
      typeof repo.fork !== "boolean" ||
      !project.safeParse(repo.name).success ||
      seen.has(repo.name.toLowerCase())
    )
      throw Error("Unexpected repository in GitHub inventory");
    seen.add(repo.name.toLowerCase());
    if (
      repo.archived ||
      (repo.fork && !includeForks) ||
      repo.pushed_at === null
    )
      continue;
    if (
      typeof repo.pushed_at !== "string" ||
      !Number.isFinite(Date.parse(repo.pushed_at))
    )
      throw Error("Invalid GitHub push date");
    if (Date.parse(repo.pushed_at) >= cutoff) repositories.push(repo.name);
  }
  if (!repositories.length)
    throw Error(
      "No active repositories visible. Check GitHub access or increase the activity window." +
        (!includeForks &&
        repos.some(
          (r) => r.fork && !r.archived && Date.parse(r.pushed_at) >= cutoff,
        )
          ? " Active forks were skipped. Use --include-forks to include them."
          : ""),
    );
  return {
    owner: org.login as string,
    ownerId: org.id as number,
    repositories: repositories.sort(),
    visible: repos.length,
  };
}

export type AddOptions = {
  name?: string;
  days?: string;
  "include-forks"?: boolean;
  public?: boolean;
  "token-env"?: string;
  "dry-run"?: boolean;
  scan?: boolean;
};

export async function planWorkspace(url: string, options: AddOptions) {
  const login = organization(url);
  const workspace = slug.parse(options.name ?? login.toLowerCase());
  const days = activeDays.parse(Number(options.days ?? 90));
  if (!options["dry-run"] && existsSync(directory(workspace)))
    throw Error("Workspace directory already exists. Choose another --name.");
  if (options.public && options["token-env"] !== undefined)
    throw Error("Choose either --public or --token-env");
  const key =
    options["token-env"] === undefined
      ? undefined
      : env.parse(options["token-env"]);
  const token = key ? required(key) : options.public ? undefined : cliToken();
  const auth = key ? { tokenEnv: key } : token ? { gh: true } : undefined;
  const api = githubApi(token);
  const includeForks = options["include-forks"];
  const { visible, ...inventory } = await discover(api, login, days, {
    includeForks,
  });
  const config = settings.parse({
    workspace,
    schedule: defaultSchedule,
    github: {
      ...inventory,
      activeDays: days,
      ...(includeForks ? { includeForks } : {}),
      ...(auth ? { auth } : {}),
      dependabot: !!auth,
    },
  });
  return { config, visible, api };
}

// An already running dashboard or worker must see roster updates from other
// processes. Other configuration changes still require a restart.
export function managedConfig(current: Config) {
  if (!current.github?.activeDays) return current;
  const disk = load(current.workspace);
  if (
    !disk.github ||
    !isDeepStrictEqual(
      {
        ...disk,
        github: { ...disk.github, repositories: current.github.repositories },
      },
      current,
    )
  )
    throw Error(
      "Workspace configuration changed. Restart the dashboard or worker.",
    );
  return disk;
}

// Only auto-managed workspaces opt into inventory changes. Never rewrite a
// manually maintained list or replace it with an empty/failed API response.
export async function refreshRepositories(current: Config, api: Api) {
  const github = current.github;
  if (!github?.activeDays) return current;
  const { repositories } = await discover(
    api,
    github.owner,
    github.activeDays,
    { expectedId: github.ownerId, includeForks: github.includeForks },
  );
  const next = settings.parse({
    ...current,
    github: { ...github, repositories },
  });
  const path = join(directory(current.workspace), "config.json");
  const disk = load(current.workspace);
  if (!isDeepStrictEqual(disk, current))
    throw Error("Workspace configuration changed. Restart the worker.");
  if (!isDeepStrictEqual(github.repositories, repositories)) {
    const temp = path + "." + randomUUID();
    writeFileSync(temp, JSON.stringify(next, null, 2) + "\n", {
      flag: "wx",
      mode: 0o600,
    });
    renameSync(temp, path);
  }
  return next;
}
