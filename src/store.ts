import { Database, SQLiteError } from "bun:sqlite";
import { join } from "node:path";
import { directory, type Config, type Report } from "./policy";
import { collect, targets } from "./collect";
import { connect, type Api } from "./github";
import { managedConfig, refreshRepositories } from "./discovery";

export class WorkspaceBusyError extends Error {
  constructor() {
    super("Workspace busy. Another job holds the workspace lock.");
  }
}

export class Store {
  db: Database;
  constructor(
    public config: Config,
    dir = directory(config.workspace),
    private readonly readOnly = false,
  ) {
    this.db = new Database(
      join(dir, "gsm.sqlite"),
      readOnly ? { readonly: true } : { create: true },
    );
    if (!readOnly)
      this.db.exec(
        "PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, scope TEXT NOT NULL, report TEXT NOT NULL)",
      );
    const identity = JSON.stringify([
      config.workspace,
      config.github?.ownerId ?? null,
    ]);
    if (!readOnly)
      this.db.run("INSERT OR IGNORE INTO state VALUES ('identity',?)", [
        identity,
      ]);
    if (this.get("identity") !== identity) {
      this.db.close();
      throw Error("Database belongs to a different workspace or GitHub owner");
    }
  }
  scope() {
    return JSON.stringify(targets(managedConfig(this.config)));
  }
  // The caller holds the workspace lock during discovery, collection and save.
  async scan(run = collect, initialApi?: Api) {
    if (this.readOnly) throw Error("Read-only workspace");
    let api = initialApi;
    if (this.config.github?.activeDays && !api) {
      api = await connect(this.config.github);
      this.config = await refreshRepositories(managedConfig(this.config), api);
    }
    const report = await run(this.config, { api });
    this.save(report);
    return report;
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
    const scope = this.scope();
    if (
      r.workspace !== this.config.workspace ||
      JSON.stringify(
        r.projects.map(({ name, origin }) => ({ name, origin })),
      ) !== scope
    )
      throw Error("Scan scope mismatch");
    this.db.transaction(() => {
      this.db.run("INSERT INTO scans(scope,report) VALUES(?,?)", [
        scope,
        JSON.stringify(r),
      ]);
      this.db.run(
        "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT 30)",
      );
    })();
  }
  async exclusive<T>(job: () => Promise<T>) {
    if (this.readOnly) throw Error("Read-only workspace");
    // Reserve a separate SQLite file so the lock survives awaits without holding
    // a transaction on scan data. The OS releases it even on abrupt process exit.
    const lock = new Database(this.db.filename + ".lock", { create: true });
    try {
      try {
        lock.exec("BEGIN IMMEDIATE");
      } catch (error) {
        if (error instanceof SQLiteError && error.code === "SQLITE_BUSY")
          throw new WorkspaceBusyError();
        throw error;
      }
      // Respect any unexpired lease left by a pre-upgrade worker.
      if (this.get("lease") !== undefined) {
        this.db.run(
          "DELETE FROM state WHERE key='lease' AND CAST(value AS INTEGER) <= ?",
          [Date.now()],
        );
        if (this.get("lease") !== undefined) throw new WorkspaceBusyError();
      }
      return await job();
    } finally {
      // Closing rolls back the empty transaction. Keep the file at a stable path.
      lock.close();
    }
  }
}
