/**
 * KarryGo legacy media API — port of services/media-file-service/internal/features/uploads
 * (http/handler.go, http/routes.go, usecases/upload_service.go, file_metadata repositories).
 *
 * Routes (prefix /api/v1/media-files):
 *   POST /uploads   (+ alias POST /api/v1/media/upload)
 *   GET  /files/:id   GET /files/:id/content   GET /files   DELETE /files/:id
 *   GET  /:id/download   (unauthenticated; profile photos only)
 *
 * Upgrades over the Go service (documented in docs/adr/0002):
 *   - non-public legacy objects are AES-256-GCM encrypted at rest (key ring CFMEDIA_ENCRYPTION_KEYS);
 *   - uploads are malware-scanned when a scanner is configured (a FOUND verdict is refused);
 *   - an upload whose bytes cannot be sniffed as the allowed type is refused (the Go code fell back to the declared type).
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { ksql } from "./db.js";
import { kcfg, keyRing, scanner } from "./runtime.js";
import { kstorage, bucketName } from "./storage.js";
import { AppError, E, ok, sendHttpxError, requestId, type FieldViolation } from "./errors.js";
import { detectContentType, normalizeContentType, looksLikeSVG } from "./sniff.js";

const PURPOSES = ["profile_photo", "document_file", "proof_image", "signature"] as const;
const PARTNER = "partner-service";
const isPublicPurpose = (p: string) => p === "profile_photo";
const isAllowedPurpose = (p: string) => (PURPOSES as readonly string[]).includes(p);
const PATH_TOKEN = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/;
const validPathToken = (v: string) => PATH_TOKEN.test(v) && !v.includes("..");
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type Caller = { service: string; partnerId?: string };
declare module "fastify" { interface FastifyRequest { karrygoCaller?: Caller } }

// ---------------------------------------------------------------- auth
export function verifyPartnerSessionJWT(secret: string, token: string, nowSec = Math.floor(Date.now() / 1000)): string | null {
  if (!secret || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const expected = createHmac("sha256", secret).update(`${parts[0]}.${parts[1]}`).digest("base64url");
  const a = Buffer.from(expected), b = Buffer.from(parts[2]);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  let claims: any;
  try { claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")); } catch { return null; }
  const pid = typeof claims?.partner_id === "string" && claims.partner_id ? claims.partner_id : typeof claims?.sub === "string" ? claims.sub : "";
  const exp = typeof claims?.exp === "number" ? claims.exp : 0;
  if (!pid || !exp || nowSec >= exp) return null;
  return pid;
}

function bearer(h: string | undefined): string {
  const v = (h ?? "").trim();
  return v.startsWith("Bearer ") ? v.slice(7).trim() : "";
}

function safeEq(a: string, b: string) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

async function authenticate(req: FastifyRequest, reply: FastifyReply) {
  requestId(req, reply);
  const service = String(req.headers["x-karrygo-service"] ?? "").trim();
  const token = bearer(req.headers.authorization);
  const expected = kcfg.serviceTokens.get(service);
  if (service && token && expected !== undefined && safeEq(token, expected)) { req.karrygoCaller = { service }; return; }
  const pid = verifyPartnerSessionJWT(kcfg.partnerJwtSecret, token);
  if (pid) { req.karrygoCaller = { service: PARTNER, partnerId: pid }; return; }
  return sendHttpxError(req, reply, E.unauthorized("Service authentication is required."));
}

// ---------------------------------------------------------------- data
type Row = Record<string, any>;
function toAsset(r: Row) {
  const a: Record<string, unknown> = {
    id: r.id, owner_service: r.owner_service, owner_id: r.owner_id, purpose: r.purpose,
    original_filename: r.original_filename, content_type: r.content_type, size_bytes: Number(r.size_bytes),
    checksum_sha256: r.checksum_sha256, bucket: r.storage_bucket, path: r.storage_path, url: r.public_url, status: r.status,
  };
  if (r.metadata && Object.keys(r.metadata).length) a.metadata = r.metadata;          // omitempty
  if (r.uploaded_by_service) a.uploaded_by_service = r.uploaded_by_service;          // omitempty
  a.created_at = new Date(r.created_at).toISOString();
  a.updated_at = new Date(r.updated_at).toISOString();
  if (r.deleted_at) a.deleted_at = new Date(r.deleted_at).toISOString();             // omitempty
  return a;
}

const COLS = ksql`id::text, owner_service, owner_id, purpose, original_filename, content_type, size_bytes, checksum_sha256,
  storage_bucket, storage_path, public_url, status, metadata, uploaded_by_service, created_at, updated_at, deleted_at`;

async function getById(id: string): Promise<Row> {
  if (!UUID_RE.test(id)) throw E.notFound("Media file could not be found.");
  const [r] = await ksql`SELECT ${COLS} FROM media_assets WHERE id = ${id}::uuid AND deleted_at IS NULL`;
  if (!r) throw E.notFound("Media file could not be found.");
  return r;
}

// ---------------------------------------------------------------- storage (encrypt non-public at rest)
async function storePut(path: string, purpose: string, content: Buffer, contentType: string) {
  const body = !isPublicPurpose(purpose) && keyRing ? keyRing.seal(path, content) : content;
  await kstorage.put(path, body, isPublicPurpose(purpose) ? contentType : "application/octet-stream");
}
async function storeGet(path: string): Promise<Buffer | null> {
  const raw = await kstorage.get(path);
  if (!raw) return null;
  if (!keyRing) return raw;
  return keyRing.open(path, raw).plaintext;
}

// ---------------------------------------------------------------- helpers from upload_service.go
const validationError = (field: string, message: string) => E.validation("Check your upload details.", [{ field, message }]);

function sanitizeFilename(name: string): string {
  let f = name.replaceAll("\\", "/");
  f = f.slice(f.lastIndexOf("/") + 1).trim();
  f = f.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "");
  return f || "upload";
}

function isAllowedContentType(purpose: string, ct: string) {
  const image = ct === "image/jpeg" || ct === "image/png" || ct === "image/webp";
  if (purpose === "document_file") return image || ct === "application/pdf";
  return isAllowedPurpose(purpose) && image;
}

function contentMatchesRecordedType(recorded: string, head: Buffer) {
  if (recorded === "image/svg+xml") return looksLikeSVG(head);
  const detected = detectContentType(head);
  return ["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(recorded) && detected === recorded;
}

// ---------------------------------------------------------------- legacy governance (legacy_governance.go)
async function adoptedObject(assetId: string): Promise<boolean> {
  const [r] = await ksql`SELECT media_object_id FROM media_legacy_adoptions WHERE legacy_asset_id = ${assetId}::uuid`;
  return !!r;
}
async function quarantine(assetId: string) {
  await ksql`UPDATE media_assets SET status='quarantined', updated_at=now() WHERE id=${assetId}::uuid AND deleted_at IS NULL`;
}
async function tombstone(assetId: string, actor: string, reason: string) {
  const outcome = await ksql.begin(async (tx) => {
    const [r] = await tx`SELECT storage_path, legal_hold, retention_until, deleted_at FROM media_assets WHERE id=${assetId}::uuid FOR UPDATE`;
    if (!r || r.deleted_at) throw E.notFound("Media file could not be found.");
    const blocked = r.legal_hold ? "LEGAL_HOLD" : r.retention_until && new Date(r.retention_until) > new Date() ? "RETENTION_UNEXPIRED" : "";
    if (blocked) {
      await tx`INSERT INTO media_legacy_asset_events(asset_id,event_type,actor_service,reason_code) VALUES(${assetId}::uuid,'DELETION_BLOCKED',${actor},${blocked})`;
      return "blocked" as const;
    }
    try { await kstorage.del(r.storage_path); } catch { throw E.unavailable("File storage is temporarily unavailable."); }
    await tx`UPDATE media_assets SET status='deleted', deleted_at=COALESCE(deleted_at, now()), tombstoned_at=now(),
      original_filename='', metadata='{}'::jsonb, public_url='', storage_path='tombstoned/' || id::text, updated_at=now() WHERE id=${assetId}::uuid`;
    await tx`INSERT INTO media_legacy_asset_events(asset_id,event_type,actor_service,reason_code) VALUES(${assetId}::uuid,'TOMBSTONED',${actor},${reason})`;
    return "done" as const;
  });
  if (outcome === "blocked") {
    throw new AppError(409, "deletion_blocked", "This file is under a legal hold or retention period and cannot be deleted.");
  }
}

// ---------------------------------------------------------------- serveLegacy (Section 19 floor)
const notDownloadable = () => new AppError(403, "not_downloadable", "This file cannot be released.");

async function legacyAsset(id: string): Promise<Row> {
  if (!UUID_RE.test(id)) throw E.notFound("Media file could not be found.");
  const r = await getById(id);
  if (r.status !== "active") throw E.notFound("Media file could not be found.");
  return r;
}

async function serveLegacy(req: FastifyRequest, reply: FastifyReply, asset: Row) {
  const pub = isPublicPurpose(asset.purpose);
  let adopted: boolean;
  try { adopted = await adoptedObject(asset.id); } catch { throw E.unavailable("File metadata is temporarily unavailable."); }
  if (adopted) {
    throw new AppError(410, "legacy_asset_adopted", "This file is now held as private evidence and is only available through an authorized private grant.");
  }
  let content: Buffer | null;
  try { content = await storeGet(asset.storage_path); } catch { throw E.unavailable("File storage is temporarily unavailable."); }
  if (!content) throw E.unavailable("File storage is temporarily unavailable.");
  const sum = createHash("sha256").update(content).digest("hex");
  if (content.length !== Number(asset.size_bytes) || sum.toLowerCase() !== String(asset.checksum_sha256).toLowerCase()) {
    throw new AppError(409, "integrity_check_failed", "This file failed an integrity check.");
  }
  const recorded = normalizeContentType(asset.content_type);
  if (!contentMatchesRecordedType(recorded, content.subarray(0, 512))) {
    throw new AppError(409, "integrity_check_failed", "This file failed an integrity check.");
  }
  if (!pub) {
    if (!scanner) throw notDownloadable();
    let verdict;
    try { verdict = await scanner.scan(content); } catch { throw notDownloadable(); }
    if (!verdict.safe) { await quarantine(asset.id).catch(() => {}); throw notDownloadable(); }
  }
  const inline = pub && ["image/jpeg", "image/png", "image/webp"].includes(recorded);
  reply.header("Content-Type", recorded === "image/svg+xml" ? "application/octet-stream" : recorded);
  reply.header("Content-Length", String(content.length));
  reply.header("Cache-Control", inline ? "public, max-age=300" : "private, no-store");
  reply.header("Content-Disposition", inline ? "inline" : "attachment");
  if (!inline) reply.header("Pragma", "no-cache");
  return reply.send(content);
}

function legacySecurityHeaders(reply: FastifyReply) {
  reply.header("X-Content-Type-Options", "nosniff");
  reply.header("Content-Security-Policy", "sandbox; default-src 'none'");
  reply.header("Cache-Control", "private, no-store");
}

// ---------------------------------------------------------------- handlers
async function upload(req: FastifyRequest, reply: FastifyReply) {
  const caller = req.karrygoCaller!;
  const max = kcfg.maxUploadBytes;
  let file: Buffer | undefined, filename = "", declared = "", tooBig = false;
  const fields: Record<string, string> = {};
  try {
    for await (const part of req.parts({ limits: { fileSize: max + 1, files: 1, fields: 20 } })) {
      if (part.type === "file") {
        if (part.fieldname !== "file" || file) { await part.toBuffer().catch(() => {}); continue; }
        file = await part.toBuffer();
        tooBig = part.file.truncated || file.length > max;
        filename = part.filename ?? ""; declared = part.mimetype ?? "";
      } else fields[part.fieldname] = String(part.value);
    }
  } catch { throw E.badRequest("File is required."); }
  if (!file) throw E.badRequest("File is required.");

  let metadata: Record<string, unknown> = {};
  if ((fields.metadata ?? "").trim()) {
    try { const p = JSON.parse(fields.metadata); if (p === null) metadata = {}; else if (typeof p === "object" && !Array.isArray(p)) metadata = p; else throw 0; }
    catch { throw E.badRequest("Metadata must be a JSON object."); }
  }
  let ownerService = fields.owner_service ?? "", ownerId = fields.owner_id ?? "";
  if (caller.service === PARTNER) { ownerService ||= PARTNER; ownerId ||= caller.partnerId!; }
  const purpose = fields.purpose ?? "";

  // validateUploadInput
  const v: FieldViolation[] = [];
  if (!ownerService.trim()) v.push({ field: "owner_service", message: "Owner service is required." });
  if (ownerService && caller.service !== ownerService) v.push({ field: "owner_service", message: "Owner service must match the calling service." });
  if (!ownerId.trim()) v.push({ field: "owner_id", message: "Owner id is required." });
  else if (!validPathToken(ownerId)) v.push({ field: "owner_id", message: "Owner id must be an opaque identifier." });
  if (ownerService.trim() && !validPathToken(ownerService)) v.push({ field: "owner_service", message: "Owner service must be an opaque identifier." });
  if (!isAllowedPurpose(purpose)) v.push({ field: "purpose", message: "File purpose is not supported." });
  if (tooBig) v.push({ field: "file", message: `File must be ${max} bytes or smaller.` });
  if (v.length) throw E.validation("Check your upload details.", v);
  if (!file.length) throw validationError("file", "File is required.");

  const head = file.subarray(0, 512);
  const detected = detectContentType(head);
  const contentType = detected === "application/octet-stream" || detected === "text/plain" ? normalizeContentType(declared) : detected;
  if (!isAllowedContentType(purpose, contentType) || detectContentType(head) !== contentType) {
    throw validationError("file", "File type is not supported for this purpose.");
  }
  if (scanner) {
    const verdict = await scanner.scan(file).catch(() => null); // unavailable: read-time scan still fails closed
    if (verdict && !verdict.safe) throw validationError("file", "File failed a security check.");
  }

  const id = randomUUID();
  const name = sanitizeFilename(filename);
  const storagePath = ["media", ownerService, purpose, ownerId, id, name].join("/");
  const checksum = createHash("sha256").update(file).digest("hex");
  try { await storePut(storagePath, purpose, file, contentType); }
  catch { throw E.unavailable("File storage is temporarily unavailable."); }

  const url = isPublicPurpose(purpose)
    ? (kcfg.publicBaseUrl ? `${kcfg.publicBaseUrl}/${id}/download` : `/${id}/download`)
    : `/files/${id}/content`;
  try {
    const [row] = await ksql`INSERT INTO media_assets (id, owner_service, owner_id, purpose, original_filename, content_type, size_bytes,
        checksum_sha256, storage_bucket, storage_path, public_url, metadata, uploaded_by_service)
      VALUES (${id}::uuid, ${ownerService}, ${ownerId}, ${purpose}, ${name}, ${contentType}, ${file.length}, ${checksum},
        ${bucketName()}, ${storagePath}, ${url}, ${ksql.json(metadata as any)}, ${caller.service})
      RETURNING ${COLS}`;
    return ok(reply, toAsset(row), 201);
  } catch (e) {
    await kstorage.del(storagePath).catch(() => {});
    throw e;
  }
}

export async function karrygoLegacyRoutes(app: FastifyInstance) {
  const wrap = (fn: (req: any, reply: FastifyReply) => Promise<unknown>) =>
    async (req: FastifyRequest, reply: FastifyReply) => { try { return await fn(req, reply); } catch (e) { return sendHttpxError(req, reply, e); } };
  const authed = { preHandler: authenticate };
  const P = "/api/v1/media-files";

  for (const path of [`${P}/uploads`, "/api/v1/media/upload"]) app.post(path, authed, wrap(upload));

  app.get<{ Params: { id: string } }>(`${P}/files/:id`, authed, wrap(async (req, reply) => {
    const a = await getById(req.params.id);
    if (a.owner_service !== req.karrygoCaller!.service) throw E.forbidden("You do not have access to this file.");
    return ok(reply, toAsset(a));
  }));

  app.get<{ Querystring: Record<string, string> }>(`${P}/files`, authed, wrap(async (req, reply) => {
    const caller = req.karrygoCaller!.service;
    const ownerService = req.query.owner_service || caller;
    if (ownerService !== caller) throw E.forbidden("You do not have access to these files.");
    const ownerId = req.query.owner_id ?? "", purpose = req.query.purpose ?? "";
    if (purpose && !isAllowedPurpose(purpose)) throw validationError("purpose", "File purpose is not supported.");
    const rows = await ksql`SELECT ${COLS} FROM media_assets WHERE deleted_at IS NULL
      AND (${ownerService} = '' OR owner_service = ${ownerService}) AND (${ownerId} = '' OR owner_id = ${ownerId})
      AND (${purpose} = '' OR purpose = ${purpose}) ORDER BY created_at DESC LIMIT 100`;
    return ok(reply, { files: rows.map(toAsset) });
  }));

  app.delete<{ Params: { id: string } }>(`${P}/files/:id`, authed, wrap(async (req, reply) => {
    const a = await getById(req.params.id);
    if (a.owner_service !== req.karrygoCaller!.service) throw E.forbidden("You do not have access to this file.");
    await tombstone(a.id, req.karrygoCaller!.service, "OWNER_DELETION");
    return ok(reply, { deleted: true });
  }));

  app.get<{ Params: { id: string } }>(`${P}/files/:id/content`, authed, wrap(async (req, reply) => {
    legacySecurityHeaders(reply);
    const caller = req.karrygoCaller!;
    const a = await legacyAsset(req.params.id);
    // A configured document reviewer (Verification) may read onboarding
    // documents it is asked to review; nothing else, and never write.
    const reviewer = !caller.partnerId && kcfg.documentReviewers.has(caller.service) && a.purpose === "document_file";
    if (!reviewer && (a.owner_service !== caller.service || (caller.partnerId && a.owner_id !== caller.partnerId))) {
      throw E.forbidden("You do not have access to this file.");
    }
    if (reviewer) req.log.info({ event: "document_review_read", asset: a.id, reviewer: caller.service, owner: a.owner_service }, "document review read");
    return serveLegacy(req, reply, a);
  }));

  app.get<{ Params: { id: string } }>(`${P}/:id/download`, wrap(async (req, reply) => {
    requestId(req, reply);
    legacySecurityHeaders(reply);
    const a = await legacyAsset(req.params.id);
    if (!isPublicPurpose(a.purpose) && !kcfg.publicSensitiveDownload) throw E.notFound("Media file could not be found.");
    return serveLegacy(req, reply, a);
  }));
}
