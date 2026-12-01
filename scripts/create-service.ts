// Usage: npm run create-service -- "Log" [slug]
import { createService } from "../src/routes/admin.js";
import { sql } from "../src/db/client.js";

const [name, slug] = process.argv.slice(2);
if (!name) { console.error('usage: npm run create-service -- "<name>" [slug]'); process.exit(1); }
const { service, apiKey } = await createService(name, slug);
console.log(`service: ${service.name} (slug: ${service.slug})\nfiles stored under: ${service.slug}/...\napi key (save it, shown once): ${apiKey}`);
await sql.end();
