import { migrate } from "drizzle-orm/postgres-js/migrator";
import { db, sql } from "../src/db/client.js";

await migrate(db, { migrationsFolder: "./drizzle" });
await sql.end();
console.log("migrations applied");
