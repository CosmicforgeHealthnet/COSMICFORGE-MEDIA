import type { FastifyInstance } from "fastify";
import { and, desc, eq, isNull, like, lt, or, sql as dsql } from "drizzle-orm";
import { z } from "zod";
import { db } from "../db/client.js";
import { files, type FileRow } from "../db/schema.js";
import { requireService } from "../auth/apiKey.js";
import { sanitizeFolder, objectKey, extFor } from "../lib/paths.js";
import { prepareUpload } from "../processing/ingest.js";
import { mimeAllowed } from "../processing/sniff.js";
import { putObject, deleteObjects, presignPut, headObject } from "../storage/r2.js";
import { serializeFile, deliveryPath } from "../lib/serialize.js";
import { handleUpload, removeFile } from "../lib/fileOps.js";
import { signUrl } from "../lib/signing.js";
import { config } from "../config.js";
import { randomUUID } from "node:crypto";

const bool = z.enum(["true", "false"]).transform((v) => v === "true");

export async function fileRoutes(app: FastifyInstance) {
  app.addHook("preHandler", requireService);

  const owned = async (serviceId: string, id: string): Promise<FileRow | undefined> => {
    if (!z.string().uuid().safeParse(id).success) return undefined;
    const [row] = await db.select().from(files)
      .where(and(eq(files.id, id), eq(files.serviceId, serviceId), isNull(files.deletedAt))).limit(1);
    return row;
  };

  // Upload (multipart). Fields: file (required), folder, visibility, metadata (JSON string). Query: compress=true|false
  app.post("/v1/files", (req, reply) => handleUpload(req.service!, req, reply));

  // Large files: get a presigned PUT URL straight to R2, then call /complete.
  app.post("/v1/files/presign", async (req, reply) => {
    const service = req.service!;
    const body = z.object({
      filename: z.string().max(255).optional(),
      contentType: z.string().min(3),
      size: z.number().int().positive(),
      folder: z.string().optional(),
      visibility: z.enum(["public", "private"]).default("public"),
      metadata: z.record(z.string(), z.unknown()).default({}),
    }).parse(req.body);
    if (!mimeAllowed(body.contentType, service.settings.allowedMimes)) return reply.code(415).send({ error: "type not allowed" });
    let folder: string;
    try { folder = sanitizeFolder(body.folder); } catch (e: any) { return reply.code(400).send({ error: e.message }); }
    const id = randomUUID();
    const ext = extFor[body.contentType] ?? body.filename?.match(/\.[a-z0-9]{1,8}$/i)?.[0].toLowerCase() ?? "";
    const key = objectKey(service.slug, folder, `${id}${ext}`);
    await db.insert(files).values({
      id, serviceId: service.id, folder, r2Key: key, originalName: body.filename ?? null, mime: body.contentType,
      originalSize: body.size, storedSize: body.size, visibility: body.visibility, metadata: body.metadata, status: "pending",
    });
    const uploadUrl = await presignPut(key, body.contentType, 3600);
    return reply.code(201).send({ id, uploadUrl, method: "PUT", headers: { "Content-Type": body.contentType }, expiresIn: 3600 });
  });

  app.post<{ Params: { id: string } }>("/v1/files/:id/complete", async (req, reply) => {
    const service = req.service!;
    const row = await owned(service.id, req.params.id);
    if (!row) return reply.code(404).send({ error: "not found" });
    const head = await headObject(row.r2Key);
    if (!head) return reply.code(409).send({ error: "object not uploaded yet" });
    const [updated] = await db.update(files)
      .set({ status: "ready", storedSize: head.ContentLength ?? row.storedSize, originalSize: head.ContentLength ?? row.originalSize })
      .where(eq(files.id, row.id)).returning();
    return serializeFile(service, updated);
  });

  app.get("/v1/files", async (req) => {
    const service = req.service!;
    const q = z.object({
      folder: z.string().optional(),
      recursive: bool.optional(),
      mime: z.string().optional(), // "image/*" or exact
      limit: z.coerce.number().int().min(1).max(200).default(50),
      cursor: z.string().optional(), // ISO createdAt of last item
    }).parse(req.query);
    const conds = [eq(files.serviceId, service.id), isNull(files.deletedAt)];
    if (q.folder !== undefined) {
      const f = sanitizeFolder(q.folder);
      conds.push(q.recursive ? (f ? or(eq(files.folder, f), like(files.folder, `${f}/%`))! : dsql`true`) : eq(files.folder, f));
    }
    if (q.mime) conds.push(q.mime.endsWith("/*") ? like(files.mime, `${q.mime.slice(0, -1)}%`) : eq(files.mime, q.mime));
    if (q.cursor) conds.push(lt(files.createdAt, new Date(q.cursor)));
    const rows = await db.select().from(files).where(and(...conds)).orderBy(desc(files.createdAt)).limit(q.limit + 1);
    const page = rows.slice(0, q.limit);
    return {
      items: page.map((r) => serializeFile(service, r)),
      nextCursor: rows.length > q.limit ? page.at(-1)!.createdAt.toISOString() : null,
    };
  });

  app.get("/v1/folders", async (req) => {
    const service = req.service!;
    const rows = await db.select({ folder: files.folder, count: dsql<number>`count(*)::int`, bytes: dsql<number>`coalesce(sum(${files.storedSize}),0)::bigint` })
      .from(files).where(and(eq(files.serviceId, service.id), isNull(files.deletedAt)))
      .groupBy(files.folder).orderBy(files.folder);
    return { service: service.slug, folders: rows.map((r) => ({ ...r, bytes: Number(r.bytes) })) };
  });

  app.get<{ Params: { id: string } }>("/v1/files/:id", async (req, reply) => {
    const row = await owned(req.service!.id, req.params.id);
    return row ? serializeFile(req.service!, row) : reply.code(404).send({ error: "not found" });
  });

  app.patch<{ Params: { id: string } }>("/v1/files/:id", async (req, reply) => {
    const row = await owned(req.service!.id, req.params.id);
    if (!row) return reply.code(404).send({ error: "not found" });
    const body = z.object({ visibility: z.enum(["public", "private"]).optional(), metadata: z.record(z.string(), z.unknown()).optional() }).parse(req.body);
    const [u] = await db.update(files).set(body).where(eq(files.id, row.id)).returning();
    return serializeFile(req.service!, u);
  });

  app.delete<{ Params: { id: string } }>("/v1/files/:id", async (req, reply) => {
    const row = await owned(req.service!.id, req.params.id);
    if (!row) return reply.code(404).send({ error: "not found" });
    await removeFile(req.service!.slug, row);
    return reply.code(204).send();
  });

  app.get<{ Params: { id: string } }>("/v1/files/:id/signed-url", async (req, reply) => {
    const row = await owned(req.service!.id, req.params.id);
    if (!row) return reply.code(404).send({ error: "not found" });
    const { expires, ...rest } = z.object({ expires: z.coerce.number().int().min(60).max(604800).default(3600) })
      .passthrough().parse(req.query) as { expires: number } & Record<string, string>;
    const path = deliveryPath(req.service!.slug, row);
    const url = config().PUBLIC_BASE_URL + signUrl(config().SIGNING_SECRET, path, rest, expires);
    return { url, expiresIn: expires };
  });
}
