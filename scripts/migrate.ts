import { migrate } from "drizzle-orm/postgres-js/migrator";
import { db, sql } from "../src/db/client.js";

await migrate(db, { migrationsFolder: "./drizzle" });
if (["true", "1"].includes(process.env.KARRYGO_COMPAT_ENABLED ?? "")) {
  const { migrateKarrygo } = await import("../src/compat/karrygo/migrate.js");
  console.log(`karrygo schema: ${await migrateKarrygo(process.env.DATABASE_URL!)} migrations checked`);
}
await sql.end();
console.log("migrations applied");
