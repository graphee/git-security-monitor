import {
  type Config,
  type Finding,
  type Report,
  required,
  urgent,
} from "./policy";
import { issues } from "./report";
import type { Store } from "./store";

type Destination = NonNullable<Config["slack"]>;
type Message = { text: string; blocks: object[]; thread_ts?: string };
type Thread = {
  channelId: string;
  botTokenEnv: string;
  ts: string;
  keys: string[];
};

export async function slack(
  destination: Destination,
  message: Message,
  post = fetch,
  wait: (ms: number) => Promise<void> = Bun.sleep,
): Promise<string | void> {
  const payload = {
    ...message,
    mrkdwn: false,
    unfurl_links: false,
    unfurl_media: false,
  };
  const options = { method: "POST", redirect: "error" } as const;
  const headers = { "Content-Type": "application/json" };
  if ("webhookEnv" in destination) {
    const url = new URL(required(destination.webhookEnv));
    if (
      url.origin !== "https://hooks.slack.com" ||
      !url.pathname.startsWith("/services/")
    )
      throw Error("Invalid Slack endpoint");
    const res = await post(url, {
      ...options,
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok || (await res.text()).trim() !== "ok")
      throw Error("Slack rejected notification");
    return;
  }

  const token = required(destination.botTokenEnv);
  if (!token.startsWith("xoxb-")) throw Error("Expected Slack bot token");
  const channel = destination.channelId;
  // Slack generally accepts one message per second in each channel.
  if (message.thread_ts) await wait(1000);
  for (let attempt = 0; ; attempt++) {
    const res = await post("https://slack.com/api/chat.postMessage", {
      ...options,
      headers: { ...headers, Authorization: "Bearer " + token },
      body: JSON.stringify({ ...payload, channel }),
      signal: AbortSignal.timeout(15000),
    });
    if (res.status === 429 && !attempt) {
      const seconds = Number(res.headers.get("retry-after"));
      if (Number.isInteger(seconds) && seconds > 0 && seconds <= 30) {
        await wait(seconds * 1000);
        continue;
      }
    }
    if (!res.ok) throw Error("Slack rejected notification");
    const result = await res.json();
    if (
      result.ok !== true ||
      result.channel !== channel ||
      typeof result.ts !== "string" ||
      !/^\d+\.\d+$/.test(result.ts)
    )
      throw Error("Slack rejected notification");
    return result.ts;
  }
}

function count(n: number, singular: string, plural = singular + "s") {
  return n + " " + (n === 1 ? singular : plural);
}
function plain(text: string, type = "section") {
  return { type, text: { type: "plain_text", text, emoji: false } };
}
function projectTitle(name: string, groups: Finding[][]) {
  return name + " · " + count(groups.length, "new urgent finding");
}

// Never interpolate scanner output into Slack markup. The only active elements
// are explicit HTTPS links. Packages and versions stay literal, even with @ or <.
function projectBlock(
  name: string,
  groups: Finding[][],
  workspace: string,
  budget: number,
) {
  const title = projectTitle(name, groups);
  const elements: object[] = [
    {
      type: "rich_text_section",
      elements: [{ type: "text", text: title, style: { bold: true } }],
    },
  ];
  let used = title.length;
  for (const group of groups) {
    const f = group[0];
    const fixes = [
      ...new Set(
        group.map((x) => x.package + " → " + (x.fix || "review advisory")),
      ),
    ].join(", ");
    const link = URL.parse(f.link);
    const id =
      link?.protocol === "https:" &&
      !link.username &&
      !link.password &&
      link.href.length <= 2048
        ? { type: "link", text: f.id, url: link.href }
        : { type: "text", text: f.id };
    const size = fixes.length + f.id.length + (id.url?.length ?? 0) + 32;
    if (used + size > budget || elements.length > 80) {
      const text = "\nSee all findings with gsm findings " + workspace;
      elements.push({
        type: "rich_text_section",
        elements: [{ type: "text", text }],
      });
      used += text.length;
      break;
    }
    elements.push({
      type: "rich_text_section",
      elements: [
        {
          type: "text",
          text: f.kev ? "\nKEV  " : "\nCritical  ",
          style: { bold: true },
        },
        id,
        { type: "text", text: "  ·  " + fixes },
      ],
    });
    used += size;
  }
  return { block: { type: "rich_text", elements }, used };
}

function groupByRepo(groups: Finding[][]) {
  return Map.groupBy(groups, ([f]) => f.repo);
}

function summary(
  workspace: string,
  groups: Finding[][],
  threaded: boolean,
): Message {
  const repos = groupByRepo(groups);
  const kev = groups.filter(([f]) => f.kev).length;
  const title = "GSM · " + workspace;
  const totals =
    count(groups.length, "new urgent finding") +
    " across " +
    count(repos.size, "repository", "repositories");
  const breakdown =
    kev +
    " with known exploitation (KEV) · " +
    (groups.length - kev) +
    " other critical";
  const blocks: object[] = [
    plain(title, "header"),
    plain(totals + "\n" + breakdown),
  ];
  if (threaded) {
    blocks.push(plain("See the thread for fixes by repository."));
  } else {
    // Incoming webhooks only return "ok". Keep all details in one bounded post.
    let budget = 16000;
    for (const [name, list] of repos) {
      if (blocks.length >= 49 || budget < 500) {
        blocks.push(plain("See all findings with gsm findings " + workspace));
        break;
      }
      const { block, used } = projectBlock(name, list, workspace, budget);
      blocks.push(block);
      budget -= used;
    }
  }
  return { text: title + " · " + totals + " · " + breakdown, blocks };
}

const key = ([f]: Finding[]) => JSON.stringify([f.repo, f.id]);

export async function notifySlack(
  db: Store,
  report: Report,
  send: typeof slack,
) {
  const config = db.config.slack;
  if (!config) return;
  const workspace = db.config.workspace;
  if (report.workspace !== workspace) throw Error("Slack workspace mismatch");
  const seen = new Set<string>(JSON.parse(db.get("urgent") ?? "[]"));
  const groups = issues(report).filter(([f]) => urgent(f));
  const current = new Set(groups.map(key));
  // Only a complete check can establish resolution for a retained project.
  const incomplete = new Set(
    report.projects
      .filter((p) => p.gaps.length || report.gaps.length)
      .map((p) => p.name),
  );
  for (const k of seen) {
    if (incomplete.has(JSON.parse(k)[0])) current.add(k);
    if (!current.has(k)) seen.delete(k);
  }
  const fresh = groups.filter((g) => !seen.has(key(g)));
  if ("webhookEnv" in config) {
    if (fresh.length) await send(config, summary(workspace, fresh, false));
  } else if (fresh.length) {
    // Save only the parent ID, destination identity and advisory keys. Rebuild
    // pending replies from the current scan so removed projects stay removed.
    const pending: Thread | null = JSON.parse(db.get("slackThread") || "null");
    const resume =
      pending?.channelId === config.channelId &&
      pending.botTokenEnv === config.botTokenEnv;
    const queued = new Set(resume ? pending.keys : []);
    const replies = async (batch: Finding[][], parent?: string) => {
      if (!batch.length) return;
      const ts =
        parent || (await send(config, summary(workspace, batch, true)));
      if (!ts) throw Error("Missing Slack thread timestamp");
      if (!parent)
        db.put(
          "slackThread",
          JSON.stringify({ ...config, ts, keys: batch.map(key) }),
        );
      for (const [name, list] of groupByRepo(batch)) {
        await send(config, {
          text: workspace + " · " + projectTitle(name, list),
          blocks: [projectBlock(name, list, workspace, 16000).block],
          thread_ts: ts,
        });
        for (const g of list) seen.add(key(g));
        db.put("urgent", JSON.stringify([...seen]));
      }
    };
    await replies(
      fresh.filter((g) => queued.has(key(g))),
      pending?.ts,
    );
    await replies(fresh.filter((g) => !queued.has(key(g))));
  }
  db.db.transaction(() => {
    db.put("urgent", JSON.stringify([...current]));
    if (db.get("slackThread")) db.put("slackThread", "");
  })();
}
