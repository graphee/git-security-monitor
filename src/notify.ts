import nodemailer from "nodemailer";
import { type Config, type Report, required, urgent } from "./policy";
import { issues, label, digest, findingKeys } from "./report";
import { type Store, WorkspaceBusyError } from "./store";
import { collect } from "./collect";

export function weeklySlot(c: Config, date: Date) {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: c.schedule.timezone,
    weekday: "short",
    hourCycle: "h23",
    hour: "2-digit",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(date);
  const get = (k: string) => parts.find((p) => p.type === k)!.value;
  if (
    get("weekday") !== c.schedule.weeklyDay ||
    Number(get("hour")) < c.schedule.weeklyHour
  )
    return;
  return [get("year"), get("month"), get("day")].join("-");
}

export async function email(
  c: NonNullable<Config["email"]>,
  subject: string,
  text: string,
) {
  const url = new URL(required(c.smtpUrlEnv));
  if (!["smtp:", "smtps:"].includes(url.protocol) || url.search)
    throw Error("Use an SMTP URL without query options");
  const secure = url.protocol === "smtps:";
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  const transport = nodemailer.createTransport({
    host: url.hostname,
    port: Number(url.port) || (secure ? 465 : 587),
    secure,
    requireTLS: !secure && !local,
    auth: url.username
      ? {
          user: decodeURIComponent(url.username),
          pass: decodeURIComponent(url.password),
        }
      : undefined,
    disableFileAccess: true,
    disableUrlAccess: true,
    connectionTimeout: 15000,
    socketTimeout: 30000,
  });
  const info = await transport.sendMail({
    from: c.from,
    to: c.to,
    subject,
    text,
  });
  if (info.rejected.length) throw Error("SMTP rejected recipients");
}
export async function slack(
  c: NonNullable<Config["slack"]>,
  text: string,
  post = fetch,
) {
  const url = new URL(required(c.webhookEnv));
  if (
    url.origin !== "https://hooks.slack.com" ||
    !url.pathname.startsWith("/services/")
  )
    throw Error("Invalid Slack endpoint");
  const res = await post(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      blocks: [{ type: "section", text: { type: "plain_text", text } }],
      unfurl_links: false,
      unfurl_media: false,
    }),
    signal: AbortSignal.timeout(15000),
    redirect: "error",
  });
  if (!res.ok || (await res.text()).trim() !== "ok")
    throw Error("Slack rejected notification");
}
export const services = { email, slack, collect };
export async function notify(db: Store, r: Report, now: Date, io = services) {
  const c = db.config,
    failed: string[] = [];
  if (c.slack)
    try {
      const seen = new Set<string>(JSON.parse(db.get("urgent") ?? "[]"));
      const current = new Set<string>(),
        lines: string[] = [];
      for (const g of issues(r)) {
        if (!urgent(g[0])) continue;
        const key = JSON.stringify([g[0].repo, g[0].id]);
        current.add(key);
        if (!seen.has(key)) lines.push(label(g) + "\n" + g[0].link);
      }
      if (lines.length) {
        const text =
          "GSM / " +
          c.workspace +
          " · " +
          lines.length +
          " new urgent findings\n" +
          lines.join("\n");
        await io.slack(
          c.slack,
          text.length < 2900
            ? text
            : text.slice(0, 2750) + "…\nFull list: gsm findings " + c.workspace,
        );
      }
      // Incomplete scans cannot establish resolution.
      for (const k of seen) {
        const p = r.projects.find((p) => p.name === JSON.parse(k)[0]);
        if (p && (p.gaps.length || r.gaps.length)) current.add(k);
      }
      db.put("urgent", JSON.stringify([...current]));
    } catch {
      failed.push("Slack");
    }
  const slot = weeklySlot(c, now);
  if (c.email && slot && db.get("emailed") !== slot) db.put("pending", slot);
  const pending = db.get("pending");
  if (c.email && pending)
    try {
      const baseline = JSON.parse(db.get("baseline") ?? "null");
      await io.email(
        c.email,
        "[GSM] " + c.workspace + " weekly security review · " + pending,
        digest(r, baseline?.scope === db.scope() ? baseline.keys : undefined),
      );
      db.db.transaction(() => {
        db.put(
          "baseline",
          JSON.stringify({ scope: db.scope(), keys: findingKeys(r) }),
        );
        db.put("emailed", pending);
        db.put("pending", "");
      })();
    } catch {
      failed.push("SMTP");
    }
  if (failed.length) throw Error("Delivery failed: " + failed.join(", "));
}

export function tick(db: Store, now = new Date(), io = services) {
  return db.exclusive(async () => {
    const c = db.config;
    let r = db.latest();
    const slot = weeklySlot(c, now);
    const weekly = !!c.email && slot && db.get("weeklyScan") !== slot;
    if (
      !r ||
      weekly ||
      now.getTime() - Date.parse(r.time) >= c.schedule.everyHours * 3600000
    ) {
      r = await io.collect(c);
      db.save(r);
      if (weekly) db.put("weeklyScan", slot);
    }
    await notify(db, r, now, io);
    return r;
  });
}

// Schedulers can safely defer an overlapping run. Explicit scans still fail fast.
export async function tickIfIdle(db: Store, now = new Date(), io = services) {
  try {
    return await tick(db, now, io);
  } catch (error) {
    if (!(error instanceof WorkspaceBusyError)) throw error;
    console.error(
      now.toISOString(),
      db.config.workspace,
      "tick skipped, workspace lock held. Will retry at the next scheduled check.",
    );
    return undefined;
  }
}
