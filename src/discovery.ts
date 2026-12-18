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

export function ownerLogin(url: string, personal = false) {
  const match =
    /^https:\/\/github\.com\/(orgs\/)?([a-z0-9][a-z0-9-]{0,38})\/?$/i.exec(
      url,
    );
  if (personal && (!match || match[1]))
    throw Error("Expected your GitHub profile URL like https://github.com/example");
  if (!match)
    throw Error(
      "Expected an organization URL like https://github.com/example-org",
    );
  return match[2];
}

export async function discover(
  api: Api,
  login: string,
  days: number,
  {
    expectedId,
    now = Date.now(),
    includeForks = false,
    personal = false,
  }: {
    expectedId?: number;
    now?: number;
    includeForks?: boolean;
    personal?: boolean;
  } = {},
) {
  const account = await api(personal ? "/user" : "/orgs/" + login);
  if (
    account?.type !== (personal ? "User" : "Organization") ||
    typeof account.login !== "string" ||
    account.login.toLowerCase() !== login.toLowerCase() ||
    !Number.isSafeInteger(account.id) ||
    account.id <= 0 ||
    (expectedId !== undefined && account.id !== expectedId)
  ) {
    throw Error(
      personal
        ? "GitHub personal account identity mismatch"
        : "GitHub organization identity mismatch",
    );
  }
  const repos = await pages(
    api,
    personal
      ? "/user/repos?affiliation=owner"
      : "/orgs/" + account.login + "/repos?type=all",
  );
  const cutoff = now - days * 86400000;
  const repositories: string[] = [];
  const seen = new Set<string>();
  for (const repo of repos) {
    if (
      repo?.owner?.id !== account.id ||
      typeof repo.owner.login !== "string" ||
      repo.owner.login.toLowerCase() !== account.login.toLowerCase() ||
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
    owner: account.login as string,
    ownerId: account.id as number,
    repositories: repositories.sort(),
    visible: repos.length,
  };
}

export type AddOptions = {
  personal?: boolean;
  name?: string;
  days?: string;
  "include-forks"?: boolean;
  public?: boolean;
  "token-env"?: string;
  "dry-run"?: boolean;
  scan?: boolean;
};

export async function planWorkspace(url: string, options: AddOptions) {
  const login = ownerLogin(url, options.personal);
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
  if (options.personal && !token)
    throw Error("Personal discovery requires gh auth login or --token-env");
  const auth = key ? { tokenEnv: key } : token ? { gh: true } : undefined;
  const api = githubApi(token);
  const includeForks = options["include-forks"];
  const { visible, ...inventory } = await discover(api, login, days, {
    includeForks,
    personal: options.personal,
  });
  const config = settings.parse({
    workspace,
    schedule: defaultSchedule,
    github: {
      ...inventory,
      activeDays: days,
      ...(options.personal ? { personal: true } : {}),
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
  return reloadConfig(current);
}

// A trusted scan launcher may manage the repository list externally. Every
// other change, including the owner and credentials, requires a restart.
export function reloadConfig(
  current: Config,
  allowRepositoryChanges = Boolean(current.github?.activeDays),
) {
  const disk = load(current.workspace);
  const comparable =
    allowRepositoryChanges && disk.github && current.github
      ? {
          ...disk,
          github: { ...disk.github, repositories: current.github.repositories },
        }
      : disk;
  if (!isDeepStrictEqual(comparable, current))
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
    {
      expectedId: github.ownerId,
      includeForks: github.includeForks,
      personal: github.personal,
    },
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
