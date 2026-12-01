import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { and, eq, isNull } from "drizzle-orm";
import { createHash } from "node:crypto";
import { brotliDecompressSync } from "node:zlib";
import { Readable } from "node:stream";
import { z } from "zod";
import { db } from "../db/client.js";
import { files, services } from "../db/schema.js";
import { getObject, getObjectBuffer, putObject } from "../storage/r2.js";
import { isRasterImage } from "../processing/sniff.js";
import { negotiateFormat, paramsKey, parseTransform, transformImage, mimeOf } from "../processing/image.js";
import { verify } from "../lib/signing.js";
import { config } from "../config.js";

const YEAR = 31536000;

async function deliver(req: FastifyRequest, reply: FastifyReply, fileId: string, slug?: string, folder?: string) {
  if (!z.string().uuid().safeParse(fileId).success) return reply.code(404).send({ error: "not found" });
  const [row] = await db.select({ f: files, slug: services.slug }).from(files)
    .innerJoin(services, eq(files.serviceId, services.id))
    .where(and(eq(files.id, fileId), isNull(files.deletedAt), eq(files.status, "ready"))).limit(1);
  // Path segments must match exactly when the readable URL form is used.
  if (!row || (slug !== undefined && (row.slug !== slug || row.f.folder !== (folder ?? "")))) {
    return reply.code(404).send({ error: "not found" });
  }
  const f = row.f;
  const query = req.query as Record<string, string>;

  if (f.visibility === "private") {
    const path = req.url.split("?")[0];
    if (!verify(config().SIGNING_SECRET, path, query)) return reply.code(403).send({ error: "signature required or expired" });
  }
  const cacheControl = f.visibility === "public" ? `public, max-age=${YEAR}, immutable` : "private, max-age=300";

  let t;
  try { t = isRasterImage(f.mime) ? parseTransform(query) : null; }
  catch (e: any) { return reply.code(400).send({ error: "invalid transform params", details: e.issues ?? e.message }); }

  // --- image transform path ---
  if (t) {
    const format = negotiateFormat(t.fmt, req.headers.accept);
    const vkey = paramsKey(t, format);
    const etag = `"${createHash("sha1").update(f.id + vkey).digest("hex")}"`;
    if (req.headers["if-none-match"] === etag) return reply.code(304).send();
    const cacheKey = `${row.slug}/_cache/${f.id}/${vkey}`;
    let out = await getObjectBuffer(cacheKey);
    let mime = format ? mimeOf(format) : f.mime;
    if (!out) {
      const src = await getObjectBuffer(f.originalKey ?? f.r2Key);
      if (!src) return reply.code(404).send({ error: "object missing" });
      const r = await transformImage(src, t, format);
      out = r.data; mime = mimeOf(format ?? r.format);
      putObject(cacheKey, out, { contentType: mime }).catch((e) => req.log.warn(e, "variant cache write failed"));
    }
    return reply.header("Content-Type", mime).header("Cache-Control", cacheControl).header("ETag", etag)
      .header("Vary", t.fmt === "auto" ? "Accept" : undefined as any).send(out);
  }

  // --- raw stream path (any file type, with Range support) ---
  const etag = `"${f.checksum ?? f.id}"`;
  if (req.headers["if-none-match"] === etag) return reply.code(304).send();
  const range = f.contentEncoding ? undefined : req.headers.range;
  const obj = await getObject(f.r2Key, range);
  reply.header("Content-Type", f.mime).header("Cache-Control", cacheControl).header("ETag", etag).header("Accept-Ranges", f.contentEncoding ? "none" : "bytes");
  if (f.mime === "image/svg+xml") reply.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
  reply.header("X-Content-Type-Options", "nosniff");
  if (query.download != null) {
    reply.header("Content-Disposition", `attachment; filename="${(f.originalName ?? f.id).replace(/["\\\r\n]/g, "_")}"`);
  }

  if (f.contentEncoding === "br") {
    const acceptsBr = /\bbr\b/.test(String(req.headers["accept-encoding"] ?? ""));
    const buf = Buffer.from(await obj.Body!.transformToByteArray());
    reply.header("Vary", "Accept-Encoding");
    if (acceptsBr) return reply.header("Content-Encoding", "br").send(buf);
    return reply.send(brotliDecompressSync(buf));
  }

  if (obj.ContentRange) reply.code(206).header("Content-Range", obj.ContentRange);
  if (obj.ContentLength != null) reply.header("Content-Length", obj.ContentLength);
  return reply.send(obj.Body as Readable);
}

export async function mediaRoutes(app: FastifyInstance) {
  // /m/:id  or  /m/:slug/:folder.../:id
  app.get("/m/*", async (req, reply) => {
    const parts = ((req.params as { "*": string })["*"] ?? "").split("/").filter(Boolean);
    if (!parts.length) return reply.code(404).send({ error: "not found" });
    const id = parts.pop()!;
    if (!parts.length) return deliver(req, reply, id);
    const [slug, ...folder] = parts;
    return deliver(req, reply, id, slug, folder.join("/"));
  });
}
