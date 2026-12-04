/**
 * Applies KarryGo's media-file-service migrations (compat/karrygo/migrations, verbatim) inside the
 * `karrygo` schema, with the same bookkeeping table the Go runner uses.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import postgres from "postgres";

export async function migrateKarrygo(databaseUrl: string, dir = join(process.cwd(), "compat/karrygo/migrations")) {
  const admin = postgres(databaseUrl, { max: 1 });
  await admin`CREATE SCHEMA IF NOT EXISTS karrygo`;
  await admin.end();
  const sql = postgres(databaseUrl, { max: 1, connection: { search_path: "karrygo" }, onnotice: () => {} });
  try {
    await sql`CREATE TABLE IF NOT EXISTS media_file_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`;
    const files = readdirSync(dir);
    const ordered = [
      ...files.filter((f) => f === "001_media_assets.sql").map((f) => ({ version: "001_media_assets", file: f })),
      ...files.filter((f) => /^\d{6}_.+\.up\.sql$/.test(f)).sort()
        .map((f) => ({ version: f.replace(/\.up\.sql$/, ""), file: f })),
    ];
    const done = new Set((await sql`SELECT version FROM media_file_schema_migrations`).map((r) => r.version as string));
    for (const m of ordered) {
      if (done.has(m.version)) continue;
      const text = readFileSync(join(dir, m.file), "utf8");
      await sql.begin(async (tx) => {
        await tx.unsafe(text);
        await tx`INSERT INTO media_file_schema_migrations(version) VALUES (${m.version})`;
      });
    }
    return ordered.length;
  } finally {
    await sql.end();
  }
}
