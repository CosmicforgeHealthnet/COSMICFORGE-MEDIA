import type { FastifyInstance, FastifyReply } from "fastify";
import { and, desc, eq, isNull, like, lt, or, sql as dsql, ilike } from "drizzle-orm";
import { z } from "zod";
import { db } from "../db/client.js";
import { apiKeys, defaultSettings, files, services, type Service } from "../db/schema.js";
import { generateKey, requireAdmin } from "../auth/apiKey.js";
import { sanitizeFolder, slugify } from "../lib/paths.js";
import { serializeFile, deliveryPath } from "../lib/serialize.js";
import { handleUpload, removeFile } from "../lib/fileOps.js";
import { deletePrefix } from "../storage/r2.js";
import { signUrl } from "../lib/signing.js";
import { config } from "../config.js";

const settingsSchema = z.object({
  compressImages: z.boolean(), imageFormat: z.enum(["webp", "avif", "jpeg"]),
  quality: z.number().int().min(1).max(100), maxDimension: z.number().int().min(64).max(8192),
  keepOriginal: z.boolean(), maxUploadMb: z.number().positive().optional(), allowedMimes: z.array(z.string()).optional(),
}).partial();

export async function createService(name: string, slugInput?: string, settings: z.infer<typeof settingsSchema> = {}) {
  const slug = slugify(slugInput ?? name);
  if (!slug) throw new Error("invalid name/slug");
  const [svc] = await db.insert(services).values({ name, slug, settings: { ...defaultSettings, ...settings } }).returning();
  const key = generateKey(slug);
  await db.insert(apiKeys).values({ serviceId: svc.id, keyHash: key.hash, prefix: key.prefix });
  return { service: svc, apiKey: key.raw };
}

async function serviceBySlug(slug: string, reply: FastifyReply): Promise<Service | undefined> {
  const [svc] = await db.select().from(services).where(eq(services.slug, slug));
  if (!svc) reply.code(404).send({ error: "service not found" });
  return svc;
}

async function fileWithService(id: string) {
  if (!z.string().uuid().safeParse(id).success) return undefined;
  const [r] = await db.select({ f: files, s: services }).from(files)
    .innerJoin(services, eq(files.serviceId, services.id))
    .where(and(eq(files.id, id), isNull(files.deletedAt))).limit(1);
  return r;
}

const bool = z.enum(["true", "false"]).transform((v) => v === "true");

export async function adminRoutes(app: FastifyInstance) {
  app.addHook("preHandler", requireAdmin);

  // ---------- overview ----------
  app.get("/admin/api/stats", async () => {
    const [t] = await db.select({
      files: dsql<number>`count(*)::int`,
      storedBytes: dsql<string>`coalesce(sum(${files.storedSize}),0)`,
      originalBytes: dsql<string>`coalesce(sum(${files.originalSize}),0)`,
    }).from(files).where(isNull(files.deletedAt));
    const per = await db.select({
      slug: services.slug, name: services.name,
      files: dsql<number>`count(${files.id})::int`,
      storedBytes: dsql<string>`coalesce(sum(${files.storedSize}),0)`,
    }).from(services).leftJoin(files, and(eq(files.serviceId, services.id), isNull(files.deletedAt)))
      .groupBy(services.id).orderBy(services.slug);
    const stored = Number(t.storedBytes), orig = Number(t.originalBytes);
    return {
      services: per.length, files: t.files, storedBytes: stored, originalBytes: orig,
      savedPercent: orig ? Math.round((1 - stored / orig) * 100) : 0,
      perService: per.map((p) => ({ ...p, storedBytes: Number(p.storedBytes) })),
    };
  });

  // ---------- services ----------
  app.get("/admin/api/services", async () => db.select().from(services).orderBy(services.slug));

  app.post("/admin/api/services", async (req, reply) => {
    const b = z.object({ name: z.string().min(1).max(80), slug: z.string().optional(), settings: settingsSchema.optional() }).parse(req.body);
    const slug = slugify(b.slug ?? b.name);
    if (!slug) return reply.code(400).send({ error: "invalid name/slug" });
    if ((await db.select().from(services).where(eq(services.slug, slug))).length) return reply.code(409).send({ error: "slug already taken" });
    const r = await createService(b.name, b.slug, b.settings);
    return reply.code(201).send({ ...r, note: "Store apiKey now; it is not shown again." });
  });

  app.get<{ Params: { slug: string } }>("/admin/api/services/:slug", async (req, reply) => {
    const svc = await serviceBySlug(req.params.slug, reply); if (!svc) return;
    const keys = await db.select({ id: apiKeys.id, prefix: apiKeys.prefix, createdAt: apiKeys.createdAt, lastUsedAt: apiKeys.lastUsedAt, revokedAt: apiKeys.revokedAt })
      .from(apiKeys).where(eq(apiKeys.serviceId, svc.id)).orderBy(desc(apiKeys.createdAt));
    const folders = await db.select({ folder: files.folder, count: dsql<number>`count(*)::int`, bytes: dsql<string>`coalesce(sum(${files.storedSize}),0)` })
      .from(files).where(and(eq(files.serviceId, svc.id), isNull(files.deletedAt))).groupBy(files.folder).orderBy(files.folder);
    return { ...svc, keys, folders: folders.map((f) => ({ ...f, bytes: Number(f.bytes) })) };
  });

  app.patch<{ Params: { slug: string } }>("/admin/api/services/:slug", async (req, reply) => {
    const b = z.object({ name: z.string().min(1).optional(), settings: settingsSchema.optional() }).parse(req.body);
    const svc = await serviceBySlug(req.params.slug, reply); if (!svc) return;
    const [u] = await db.update(services).set({ name: b.name ?? svc.name, settings: { ...svc.settings, ...b.settings } })
      .where(eq(services.id, svc.id)).returning();
    return u;
  });

  // Deletes the service, its keys, its DB rows and EVERY object under {slug}/ in R2. Requires ?confirm=<slug>.
  app.delete<{ Params: { slug: string }; Querystring: { confirm?: string } }>("/admin/api/services/:slug", async (req, reply) => {
    if (req.query.confirm !== req.params.slug) return reply.code(400).send({ error: "add ?confirm=<slug> to delete a service and all its files" });
    const svc = await serviceBySlug(req.params.slug, reply); if (!svc) return;
    const removed = await deletePrefix(`${svc.slug}/`);
    await db.delete(services).where(eq(services.id, svc.id)); // cascades keys + file rows
    return { deleted: svc.slug, objectsRemoved: removed };
  });

  // ---------- keys ----------
  app.post<{ Params: { slug: string } }>("/admin/api/services/:slug/keys", async (req, reply) => {
    const svc = await serviceBySlug(req.params.slug, reply); if (!svc) return;
    const { revokeExisting } = z.object({ revokeExisting: z.boolean().default(false) }).parse(req.body ?? {});
    if (revokeExisting) await db.update(apiKeys).set({ revokedAt: new Date() }).where(and(eq(apiKeys.serviceId, svc.id), isNull(apiKeys.revokedAt)));
    const key = generateKey(svc.slug);
    await db.insert(apiKeys).values({ serviceId: svc.id, keyHash: key.hash, prefix: key.prefix });
    return reply.code(201).send({ apiKey: key.raw, note: "Store apiKey now; it is not shown again." });
  });

  app.delete<{ Params: { id: string } }>("/admin/api/keys/:id", async (req, reply) => {
    if (!z.string().uuid().safeParse(req.params.id).success) return reply.code(404).send({ error: "not found" });
    const [k] = await db.update(apiKeys).set({ revokedAt: new Date() }).where(and(eq(apiKeys.id, req.params.id), isNull(apiKeys.revokedAt))).returning();
    return k ? { revoked: k.id } : reply.code(404).send({ error: "key not found or already revoked" });
  });

  // ---------- files ----------
  // List files across all services or one (?service=log), with folder / mime / search / pagination.
  app.get("/admin/api/files", async (req) => {
    const q = z.object({
      service: z.string().optional(), folder: z.string().optional(), recursive: bool.optional(),
      mime: z.string().optional(), search: z.string().max(100).optional(),
      limit: z.coerce.number().int().min(1).max(200).default(50), cursor: z.string().optional(),
    }).parse(req.query);
    const conds = [isNull(files.deletedAt)];
    if (q.service) conds.push(eq(services.slug, q.service));
    if (q.folder !== undefined) {
      const f = sanitizeFolder(q.folder);
      conds.push(q.recursive ? (f ? or(eq(files.folder, f), like(files.folder, `${f}/%`))! : dsql`true`) : eq(files.folder, f));
    }
    if (q.mime) conds.push(q.mime.endsWith("/*") ? like(files.mime, `${q.mime.slice(0, -1)}%`) : eq(files.mime, q.mime));
    if (q.search) conds.push(or(ilike(files.originalName, `%${q.search}%`), ilike(files.r2Key, `%${q.search}%`))!);
    if (q.cursor) conds.push(lt(files.createdAt, new Date(q.cursor)));
    const rows = await db.select({ f: files, s: services }).from(files).innerJoin(services, eq(files.serviceId, services.id))
      .where(and(...conds)).orderBy(desc(files.createdAt)).limit(q.limit + 1);
    const page = rows.slice(0, q.limit);
    return {
      items: page.map((r) => serializeFile(r.s, r.f)),
      nextCursor: rows.length > q.limit ? page.at(-1)!.f.createdAt.toISOString() : null,
    };
  });

  // Upload into any service (same fields as /v1/files).
  app.post<{ Params: { slug: string } }>("/admin/api/services/:slug/files", async (req, reply) => {
    const svc = await serviceBySlug(req.params.slug, reply); if (!svc) return;
    return handleUpload(svc, req, reply);
  });

  app.get<{ Params: { id: string } }>("/admin/api/files/:id", async (req, reply) => {
    const r = await fileWithService(req.params.id);
    if (!r) return reply.code(404).send({ error: "not found" });
    // Always include a short-lived viewing link so admins can preview private files.
    const preview = config().PUBLIC_BASE_URL + signUrl(config().SIGNING_SECRET, deliveryPath(r.s.slug, r.f), {}, 900);
    return { ...serializeFile(r.s, r.f), previewUrl: preview };
  });

  app.patch<{ Params: { id: string } }>("/admin/api/files/:id", async (req, reply) => {
    const r = await fileWithService(req.params.id);
    if (!r) return reply.code(404).send({ error: "not found" });
    const b = z.object({ visibility: z.enum(["public", "private"]).optional(), metadata: z.record(z.string(), z.unknown()).optional() }).parse(req.body);
    const [u] = await db.update(files).set(b).where(eq(files.id, r.f.id)).returning();
    return serializeFile(r.s, u);
  });

  app.delete<{ Params: { id: string } }>("/admin/api/files/:id", async (req, reply) => {
    const r = await fileWithService(req.params.id);
    if (!r) return reply.code(404).send({ error: "not found" });
    await removeFile(r.s.slug, r.f);
    return reply.code(204).send();
  });

  app.post("/admin/api/files/bulk-delete", async (req) => {
    const { ids } = z.object({ ids: z.array(z.string().uuid()).min(1).max(200) }).parse(req.body);
    let deleted = 0;
    for (const id of ids) {
      const r = await fileWithService(id);
      if (r) { await removeFile(r.s.slug, r.f); deleted++; }
    }
    return { deleted };
  });

  // Clear cached image variants (all, or one service) — they regenerate on demand.
  app.post("/admin/api/cache/purge", async (req, reply) => {
    const { service } = z.object({ service: z.string().optional() }).parse(req.body ?? {});
    const slugs = service ? [service] : (await db.select({ slug: services.slug }).from(services)).map((s) => s.slug);
    let removed = 0;
    for (const s of slugs) removed += await deletePrefix(`${s}/_cache/`);
    return reply.send({ removed });
  });
}
