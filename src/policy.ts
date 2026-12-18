import { z } from "zod";
import { join, isAbsolute } from "node:path";
import { homedir } from "node:os";
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

export const slug = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9-]{0,62}$/,
    "Use a lowercase workspace name with letters, digits or hyphens",
  );
export const project = z
  .string()
  .regex(/^[a-zA-Z0-9_.-]{1,100}$/)
  .refine((n) => n !== "." && n !== "..");
export const env = z.string().regex(/^[A-Z_][A-Z_0-9]*$/);
export const activeDays = z.number().int().min(1).max(3650);
const github = z.strictObject({
  owner: z.string().regex(/^[\w-]+$/),
  ownerId: z.number().int().positive(),
  repositories: z.array(project).min(1),
  activeDays: activeDays.optional(),
  personal: z.boolean().optional(),
  includeForks: z.boolean().optional(),
  dependabot: z.boolean().default(true),
  auth: z
    .union([
      z.strictObject({ tokenEnv: env }),
      z.strictObject({ gh: z.literal(true) }),
      z.strictObject({
        appId: z.number().int().positive(),
        installationId: z.number().int().positive(),
        keyFile: z.string().refine(isAbsolute),
      }),
    ])
    .optional(),
});
export const settings = z
  .strictObject({
    workspace: slug,
    local: z
      .array(
        z.strictObject({ name: project, path: z.string().refine(isAbsolute) }),
      )
      .default([]),
    github: github.optional(),
    schedule: z.strictObject({
      timezone: z.string().refine((s) => {
        try {
          new Intl.DateTimeFormat("en", { timeZone: s });
          return true;
        } catch {
          return false;
        }
      }),
      everyHours: z.number().int().min(1).max(168),
      weeklyDay: z.enum(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]),
      weeklyHour: z.number().int().min(0).max(23),
    }),
    feeds: z.boolean().default(true),
    email: z
      .strictObject({
        from: z.email(),
        to: z.array(z.email()).min(1),
        smtpUrlEnv: env,
      })
      .optional(),
    slack: z
      .union([
        z.strictObject({ webhookEnv: env }),
        z.strictObject({
          botTokenEnv: env,
          channelId: z.string().regex(/^[CG][A-Z0-9]{8,}$/),
        }),
      ])
      .optional(),
  })
  .superRefine((c, ctx) => {
    if (c.github?.activeDays && c.github.auth && "appId" in c.github.auth)
      ctx.addIssue({
        code: "custom",
        message:
          "Use a fixed repository list with scoped GitHub App installations",
      });
    const names = [
      ...c.local.map((l) => l.name),
      ...(c.github?.repositories ?? []),
    ].map((n) => n.toLowerCase());
    if (!names.length || new Set(names).size !== names.length)
      ctx.addIssue({
        code: "custom",
        message: "Choose at least one project and use unique names",
      });
  });
export type Config = z.infer<typeof settings>;
export type GitHub = NonNullable<Config["github"]>;
export type Repo = {
  id: number;
  name: string;
  default_branch: string;
  owner: { login: string; id: number };
  archived: boolean;
};
export type Finding = {
  id: string;
  repo: string;
  package: string;
  fix: string;
  severity: string;
  link: string;
  file?: string;
  source?: string;
  kev?: boolean;
};
export type Project = {
  name: string;
  origin: string;
  branch?: string;
  gaps: string[];
  findings: Finding[];
};
export type Report = {
  workspace: string;
  time: string;
  projects: Project[];
  gaps: string[];
};

export function directory(name: string) {
  const dir = join(
    process.env.GSM_HOME || join(homedir(), ".gsm"),
    slug.parse(name),
  );
  return dir;
}
export const defaultSchedule = {
  timezone: "UTC",
  everyHours: 24,
  weeklyDay: "Mon",
  weeklyHour: 8,
};
export function init(name: string, path: string, label = "project") {
  return createWorkspace(
    settings.parse({
      workspace: name,
      local: [
        { name: project.safeParse(label).success ? label : "project", path },
      ],
      schedule: defaultSchedule,
    }),
  );
}
export function createWorkspace(config: Config, fresh = false) {
  const dir = directory(config.workspace);
  if (fresh) mkdirSync(join(dir, ".."), { recursive: true, mode: 0o700 });
  mkdirSync(dir, { recursive: !fresh, mode: 0o700 });
  if (lstatSync(dir).isSymbolicLink())
    throw Error("Refusing symlinked workspace");
  const file = join(dir, "config.json");
  writeFileSync(file, JSON.stringify(config, null, 2) + "\n", {
    flag: "wx",
    mode: 0o600,
  });
  return file;
}
export function load(name: string) {
  const dir = directory(name);
  if (lstatSync(dir).isSymbolicLink())
    throw Error("Refusing symlinked workspace");
  const config = settings.parse(
    JSON.parse(readFileSync(join(dir, "config.json"), "utf8")),
  );
  if (config.workspace !== name) throw Error("Wrong workspace configuration");
  return config;
}
export function required(key: string) {
  const v = process.env[key]?.trim();
  if (!v) throw Error("Missing " + key);
  return v;
}
export function urgent(f: Finding) {
  return f.severity === "critical" || !!f.kev;
}
export function priority(f: Finding) {
  return f.kev
    ? 0
    : (({ critical: 1, high: 2, medium: 3, low: 4 } as Record<string, number>)[
        f.severity
      ] ?? 5);
}
