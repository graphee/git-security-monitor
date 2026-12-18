import { timingSafeEqual } from "node:crypto";
import { Store } from "./store";
import { issues, prompt, gaps } from "./report";

export function serve(db: Store, port: number) {
  const password = process.env.GSM_PASSWORD;
  const hostname = process.env.GSM_BIND || "127.0.0.1";
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw Error("Invalid port");
  if (hostname !== "127.0.0.1" && (!password || password.length < 16))
    throw Error(
      "Set GSM_PASSWORD with at least 16 characters for non-loopback binding",
    );
  const expected = Buffer.from(
    "Basic " + Buffer.from("gsm:" + password).toString("base64"),
  );
  const server = Bun.serve({
    port,
    hostname,
    fetch(req) {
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
      if (req.method !== "GET") return new Response(null, { status: 405 });
      if (url.pathname === "/api") {
        const r = db.latest();
        return Response.json(
          {
            workspace: db.config.workspace,
            time: r?.time,
            projects: r?.projects.map((p) => p.name) ?? [],
            gaps: r ? gaps(r) : [],
            rows: r ? issues(r) : [],
          },
          { headers },
        );
      }
      if (url.pathname === "/prompt") {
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
      const file = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
      if (["index.html", "dashboard.css", "dashboard.js"].includes(file))
        return new Response(Bun.file(import.meta.dir + "/" + file), {
          headers,
        });
      return new Response(null, { status: 404 });
    },
  });
  console.log(
    "GSM · " + db.config.workspace + " · http://127.0.0.1:" + server.port,
  );
  return server;
}
