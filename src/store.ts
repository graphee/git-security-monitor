import { Database } from "bun:sqlite";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { directory, type Config, type Report } from "./policy";
import { targets } from "./collect";

export class Store {
  db: Database;
  constructor(
    public config: Config,
    dir = directory(config.workspace),
    readonly = false,
  ) {
    this.db = new Database(
      join(dir, "gsm.sqlite"),
      readonly ? { readonly: true } : { create: true },
    );
    if (!readonly)
      this.db.exec(
        "PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, scope TEXT NOT NULL, report TEXT NOT NULL)",
      );
    const identity = JSON.stringify([
      config.workspace,
      config.github?.ownerId ?? null,
    ]);
    if (!readonly)
      this.db.run("INSERT OR IGNORE INTO state VALUES ('identity',?)", [
        identity,
      ]);
    if (this.get("identity") !== identity) {
      this.db.close();
      throw Error("Database belongs to a different workspace or GitHub owner");
    }
  }
  scope() {
    return JSON.stringify(targets(this.config));
  }
  get(key: string) {
    const row = this.db
      .query("SELECT value FROM state WHERE key=?")
      .get(key) as { value: string } | null;
    return row?.value;
  }
  put(key: string, value: string) {
    this.db.run("INSERT OR REPLACE INTO state VALUES (?,?)", [key, value]);
  }
  latest(): Report | undefined {
    const row = this.db
      .query("SELECT report FROM scans WHERE scope=? ORDER BY id DESC LIMIT 1")
      .get(this.scope()) as { report: string } | null;
    if (row) return JSON.parse(row.report);
  }
  save(r: Report) {
    if (
      r.workspace !== this.config.workspace ||
      JSON.stringify(
        r.projects.map(({ name, origin }) => ({ name, origin })),
      ) !== this.scope()
    )
      throw Error("Scan scope mismatch");
    this.db.transaction(() => {
      this.db.run("INSERT INTO scans(scope,report) VALUES(?,?)", [
        this.scope(),
        JSON.stringify(r),
      ]);
      this.db.run(
        "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT 30)",
      );
    })();
  }
  async exclusive<T>(job: () => Promise<T>) {
    const id = randomUUID();
    const sql =
      "INSERT INTO state VALUES ('lease',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE CAST(value AS INTEGER) < ?";
    const stamp = () => Date.now() + 600000 + ":" + id;
    let token = stamp();
    if (!this.db.run(sql, [token, Date.now()]).changes)
      throw Error("Workspace busy");
    const timer = setInterval(() => {
      const next = stamp();
      this.db.run("UPDATE state SET value=? WHERE key='lease' AND value=?", [
        next,
        token,
      ]);
      token = next;
    }, 60000);
    try {
      return await job();
    } finally {
      clearInterval(timer);
      this.db.run("DELETE FROM state WHERE key='lease' AND value=?", [token]);
    }
  }
}
