import Fastify from "fastify";
import multipart from "@fastify/multipart";
import rateLimit from "@fastify/rate-limit";
import { ZodError } from "zod";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { config } from "./config.js";
import { fileRoutes } from "./routes/files.js";
import { mediaRoutes } from "./routes/media.js";
import { adminRoutes } from "./routes/admin.js";
import { loadKarrygoConfig } from "./compat/karrygo/config.js";

export async function buildApp() {
  const c = config();
  const app = Fastify({ logger: { level: process.env.LOG_LEVEL ?? "info" }, bodyLimit: 1024 * 1024, trustProxy: true });

  await app.register(multipart, { limits: { fileSize: c.MAX_UPLOAD_MB * 1024 * 1024, files: 1, fields: 10 } });
  await app.register(rateLimit, {
    max: c.RATE_LIMIT_PER_MIN, timeWindow: "1 minute",
    keyGenerator: (req) => (req.headers.authorization ?? req.headers["x-api-key"] ?? req.ip) as string,
  });

  app.setErrorHandler((err: any, req, reply) => {
    if (err instanceof ZodError) return reply.code(400).send({ error: "validation failed", details: err.issues });
    if ((err as any).statusCode && (err as any).statusCode < 500) return reply.code((err as any).statusCode).send({ error: err.message });
    if (/Input image exceeds pixel limit|unsupported image format/i.test(err.message)) return reply.code(422).send({ error: err.message });
    req.log.error(err);
    return reply.code(500).send({ error: "internal error" });
  });

  app.get("/health", async () => ({ ok: true }));
  // Admin dashboard (static page; every API call it makes requires the admin key).
  const adminHtml = readFileSync(join(process.cwd(), "public", "admin.html"));
  app.get("/admin", async (_req, reply) =>
    reply.type("text/html").header("Cache-Control", "no-store").header("X-Frame-Options", "DENY").send(adminHtml));
  await app.register(fileRoutes);
  await app.register(mediaRoutes);
  await app.register(adminRoutes);
  // KarryGo compatibility layer (same paths/contract as the old media-file-service).
  if (loadKarrygoConfig().enabled) {
    const { karrygoLegacyRoutes } = await import("./compat/karrygo/legacy.js");
    await app.register(karrygoLegacyRoutes);
    const { karrygoPrivateRoutes } = await import("./compat/karrygo/private.js");
    await app.register(karrygoPrivateRoutes);
    app.get("/ready", async () => ({ ok: true }));
  }
  return app;
}
