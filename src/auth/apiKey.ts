import { createHash, randomBytes } from "node:crypto";
import { and, eq, isNull } from "drizzle-orm";
import type { FastifyReply, FastifyRequest } from "fastify";
import { db } from "../db/client.js";
import { apiKeys, services, type Service } from "../db/schema.js";
import { config } from "../config.js";

declare module "fastify" {
  interface FastifyRequest { service?: Service }
}

export const hashKey = (k: string) => createHash("sha256").update(k).digest("hex");

export function generateKey(slug: string) {
  const raw = `cm_${slug}_${randomBytes(24).toString("base64url")}`;
  return { raw, hash: hashKey(raw), prefix: raw.slice(0, slug.length + 8) };
}

function bearer(req: FastifyRequest): string | undefined {
  const h = req.headers.authorization;
  if (h?.startsWith("Bearer ")) return h.slice(7).trim();
  const x = req.headers["x-api-key"];
  return typeof x === "string" ? x : undefined;
}

export async function requireService(req: FastifyRequest, reply: FastifyReply) {
  const key = bearer(req);
  if (!key) return reply.code(401).send({ error: "missing api key" });
  const [row] = await db
    .select({ service: services, keyId: apiKeys.id })
    .from(apiKeys)
    .innerJoin(services, eq(apiKeys.serviceId, services.id))
    .where(and(eq(apiKeys.keyHash, hashKey(key)), isNull(apiKeys.revokedAt)))
    .limit(1);
  if (!row) return reply.code(401).send({ error: "invalid api key" });
  req.service = row.service;
  db.update(apiKeys).set({ lastUsedAt: new Date() }).where(eq(apiKeys.id, row.keyId)).catch(() => {});
}

export async function requireAdmin(req: FastifyRequest, reply: FastifyReply) {
  if (bearer(req) !== config().ADMIN_API_KEY) return reply.code(401).send({ error: "admin only" });
}
