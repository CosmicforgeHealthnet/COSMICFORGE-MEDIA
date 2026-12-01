import "dotenv/config";
import { z } from "zod";

const schema = z.object({
  PORT: z.coerce.number().default(8080),
  PUBLIC_BASE_URL: z.string().url().default("http://localhost:8080"),
  DATABASE_URL: z.string().min(1),
  R2_ENDPOINT: z.string().url(),
  R2_ACCESS_KEY_ID: z.string().min(1),
  R2_SECRET_ACCESS_KEY: z.string().min(1),
  R2_BUCKET: z.string().min(1),
  SIGNING_SECRET: z.string().min(16),
  ADMIN_API_KEY: z.string().min(8),
  MAX_UPLOAD_MB: z.coerce.number().default(100),
  RATE_LIMIT_PER_MIN: z.coerce.number().default(600),
});

export type Config = z.infer<typeof schema>;
let cached: Config | undefined;
export function config(): Config {
  return (cached ??= schema.parse(process.env));
}
