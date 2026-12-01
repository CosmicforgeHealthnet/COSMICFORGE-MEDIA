import type { FastifyReply, FastifyRequest } from "fastify";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { db } from "../db/client.js";
import { files, type FileRow, type Service } from "../db/schema.js";
import { sanitizeFolder } from "./paths.js";
import { prepareUpload } from "../processing/ingest.js";
import { mimeAllowed } from "../processing/sniff.js";
import { putObject, deleteObjects, deletePrefix } from "../storage/r2.js";
import { serializeFile } from "./serialize.js";
import { config } from "../config.js";

const bool = z.enum(["true", "false"]).transform((v) => v === "true");

/** Multipart upload for a given service. Fields: file, folder, visibility, metadata (JSON). Query: compress. */
export async function handleUpload(service: Service, req: FastifyRequest, reply: FastifyReply) {
  const q = z.object({ compress: bool.optional() }).parse(req.query);
  const maxBytes = (service.settings.maxUploadMb ?? config().MAX_UPLOAD_MB) * 1024 * 1024;

  let buf: Buffer | undefined, filename: string | undefined;
  const fields: Record<string, string> = {};
  for await (const part of req.parts({ limits: { fileSize: maxBytes } })) {
    if (part.type === "file") {
      if (buf) { await part.toBuffer(); continue; }
      buf = await part.toBuffer();
      if (part.file.truncated) return reply.code(413).send({ error: `file exceeds ${maxBytes / 1048576}MB` });
      filename = part.filename;
    } else fields[part.fieldname] = String(part.value);
  }
  if (!buf?.length) return reply.code(400).send({ error: "file field required" });

  let folder: string;
  try { folder = sanitizeFolder(fields.folder); } catch (e: any) { return reply.code(400).send({ error: e.message }); }
  const visibility = fields.visibility === "private" ? "private" : "public";
  let metadata: Record<string, unknown> = {};
  if (fields.metadata) {
    try { metadata = z.record(z.string(), z.unknown()).parse(JSON.parse(fields.metadata)); }
    catch { return reply.code(400).send({ error: "metadata must be a JSON object" }); }
  }

  const p = await prepareUpload(service, folder, buf, filename, { compress: q.compress });
  if (!mimeAllowed(p.sourceMime, service.settings.allowedMimes)) {
    return reply.code(415).send({ error: `type ${p.sourceMime} not allowed for this service` });
  }

  await putObject(p.key, p.data, { contentType: p.mime, contentEncoding: p.contentEncoding });
  if (p.original) await putObject(p.original.key, p.original.data, { contentType: p.original.mime });

  const [row] = await db.insert(files).values({
    id: p.id, serviceId: service.id, folder, r2Key: p.key, originalKey: p.original?.key ?? null,
    originalName: filename ?? null, mime: p.mime, contentEncoding: p.contentEncoding ?? null,
    originalSize: p.originalSize, storedSize: p.data.length, width: p.width, height: p.height,
    checksum: p.checksum, visibility, metadata,
  }).returning();
  return reply.code(201).send(serializeFile(service, row));
}

/** Soft-delete the row and remove the object, its original and its cached variants from R2. */
export async function removeFile(slug: string, row: FileRow) {
  await db.update(files).set({ deletedAt: new Date() }).where(eq(files.id, row.id));
  await deleteObjects([row.r2Key, ...(row.originalKey ? [row.originalKey] : [])]);
  await deletePrefix(`${slug}/_cache/${row.id}/`);
}
