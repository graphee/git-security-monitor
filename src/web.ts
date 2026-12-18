import { timingSafeEqual } from "node:crypto";
import { reloadConfig } from "./discovery";
import { Store, WorkspaceBusyError } from "./store";
import { issues, prompt, groupedPrompt, gaps } from "./report";

type RunScan = (view: Store) => Promise<void>;
type ScanState = "idle" | "running" | "complete" | "busy" | "failed";

// The dashboard keeps its read-only connection. Only an explicit manual scan
// opens a separate writer and uses the same workspace lock as the CLI.
export async function scanWorkspace(view: Store) {
  const writer = new Store(reloadConfig(view.config));
  try {
    await writer.exclusive(() => writer.scan());
  } finally {
    writer.db.close();
  }
}

export function serve(stores: Store[], port: number, runScan?: RunScan) {
  const password = process.env.GSM_PASSWORD;
  const hostname = process.env.GSM_BIND || "127.0.0.1";
  if (runScan && hostname !== "127.0.0.1")
    throw Error("Manual scans require a loopback dashboard (127.0.0.1)");
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw Error("Invalid port");
  if (hostname !== "127.0.0.1" && (!password || password.length < 16))
    throw Error(
      "Set GSM_PASSWORD with at least 16 characters for non-loopback binding",
    );
  const server = Bun.serve({
    port,
    hostname,
    maxRequestBodySize: 1024 * 1024,
    fetch: dashboard(stores, password, runScan),
  });
  console.log(
    "GSM · " +
      stores.map((db) => db.config.workspace).join(", ") +
      " · http://127.0.0.1:" +
      server.port,
  );
  return server;
}

export function dashboard(
  stores: Store[],
  password?: string,
  runScan?: RunScan,
) {
  const scans = new Map<Store, ScanState>();
  function state(db: Store) {
    return runScan ? (scans.get(db) ?? "idle") : undefined;
  }
  async function refresh(db: Store, run: RunScan) {
    scans.set(db, "running");
    try {
      await run(db);
      scans.set(db, "complete");
    } catch (error) {
      // Never send scanner output, filesystem paths or credentials to clients.
      scans.set(db, error instanceof WorkspaceBusyError ? "busy" : "failed");
    }
  }
  const available = new Map(stores.map((db) => [db.config.workspace, db]));
  const workspaces = [...available.keys()];
  if (!workspaces.length) throw Error("Select at least one workspace");
  const expected = Buffer.from(
    "Basic " + Buffer.from("gsm:" + password).toString("base64"),
  );
  return async (req: Request) => {
    const url = new URL(req.url);
    const headers = {
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    };
    if (!password && !["localhost", "127.0.0.1"].includes(url.hostname))
      return new Response(null, { status: 403 });
    if (password) {
      const auth = Buffer.from(req.headers.get("authorization") || "");
      if (auth.length !== expected.length || !timingSafeEqual(auth, expected))
        return new Response(null, {
          status: 401,
          headers: { "WWW-Authenticate": 'Basic realm="GSM"' },
        });
    }
    const { pathname } = url;
    if (
      req.method === "GET" &&
      ["/dashboard.css", "/dashboard.js", "/gsm.svg", "/gsm-logo.svg"].includes(
        pathname,
      )
    )
      return new Response(Bun.file(import.meta.dir + pathname), { headers });

    // Resolve only against the startup allowlist. No selection is shared between requests.
    const scoped = /^\/w\/([^/]+)(\/.*)$/.exec(pathname);
    const route = scoped ? scoped[2] : pathname;
    const isPage =
      req.method === "GET" && (route === "/" || route === "/index.html");
    if (!scoped && workspaces.length > 1) {
      if (isPage)
        return new Response(null, {
          status: 302,
          headers: { ...headers, Location: "/w/" + workspaces[0] + "/" },
        });
      return new Response(null, { status: 404, headers });
    }
    const db = available.get(scoped ? scoped[1] : workspaces[0]);
    if (!db) return new Response(null, { status: 404, headers });
    if (isPage)
      return new Response(Bun.file(import.meta.dir + "/index.html"), {
        headers,
      });
    // Only the explicit, allowlisted workspace path can launch a scan.
    if (scoped && route === "/scan" && runScan) {
      if (req.method === "GET")
        return Response.json({ state: state(db) }, { headers });
      if (req.method !== "POST")
        return new Response(null, { status: 405, headers });
      if (
        !["localhost", "127.0.0.1"].includes(url.hostname) ||
        req.headers.get("origin") !== url.origin ||
        req.headers.get("x-gsm-action") !== "scan"
      )
        return new Response(null, { status: 403, headers });
      if (url.search || (await req.text()) !== "")
        return new Response(null, { status: 400, headers });
      // A scan can outlive the browser tab. Other tabs can join the same job.
      if (state(db) !== "running") void refresh(db, runScan);
      return Response.json({ state: state(db) }, { status: 202, headers });
    }
    if (req.method === "POST" && route === "/prompt/group") {
      if (req.headers.get("content-type")?.split(";")[0] !== "application/json")
        return new Response(null, { status: 415, headers });
      const selection = await req.json().catch(() => null);
      if (
        !selection ||
        typeof selection.repo !== "string" ||
        !Array.isArray(selection.ids) ||
        !selection.ids.length ||
        !selection.ids.every((id: unknown) => typeof id === "string" && id)
      )
        return new Response("Invalid selection", { status: 400, headers });
      const r = db.latest();
      if (r && selection.time === r.time) {
        try {
          return new Response(groupedPrompt(r, selection.repo, selection.ids), {
            headers,
          });
        } catch {
          // The requested set must exist in its entirety in this project.
        }
      }
      return new Response("Reload the latest scan", { status: 409, headers });
    }
    if (req.method !== "GET") return new Response(null, { status: 405 });
    if (route === "/api") {
      const r = db.latest();
      return Response.json(
        {
          workspace: db.config.workspace,
          workspaces,
          scan: state(db),
          time: r?.time,
          projects: r?.projects.map((p) => p.name) ?? [],
          gaps: r ? gaps(r) : [],
          rows: r ? issues(r) : [],
        },
        { headers },
      );
    }
    if (route === "/prompt") {
      const r = db.latest();
      if (r && url.searchParams.get("time") === r.time)
        try {
          return new Response(
            prompt(
              r,
              url.searchParams.get("repo")!,
              url.searchParams.get("id")!,
            ),
            { headers },
          );
        } catch {}
      return new Response("Reload the latest scan", { status: 409, headers });
    }
    return new Response(null, { status: 404, headers });
  };
}
