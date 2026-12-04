/**
 * Port of mediaobjects/http/private.go, customer_upload.go, vendor_upload.go.
 * Mounted at /api/v1/media-files/internal/media/* behind: HMAC serviceauth v2 → caller allowlist → single-use nonce → owner scope.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { createHash } from "node:crypto";
import { kcfg, keyRing } from "./runtime.js";
import { verifyRequest, isFailure } from "../../auth/serviceAuth.js";
import { repo, VersionMismatch } from "./repo.js";
import * as S from "./service.js";
import type { MediaObject } from "./models.js";
import { effectiveStatus } from "./models.js";

const P = "/api/v1/media-files";
const errorBody = (code: string) => ({ success: false, error: { code } });
const respond = (reply: FastifyReply, data: unknown) => reply.code(200).send({ success: true, data });
const rfc = (d: Date | null | undefined) => (d ? d.toISOString().replace(/\.\d{3}Z$/, "Z") : "");

function fail(reply: FastifyReply, e: unknown, req?: FastifyRequest) {
  let status = 500, code = "internal_error";
  if (e instanceof S.ValidationError) { status = 422; code = e.code.toLowerCase(); }
  else if (e instanceof VersionMismatch) { status = 409; code = "version_conflict"; }
  else if (e instanceof S.UseCaseError) {
    const map: Record<string, [number, string]> = {
      not_found: [404, "not_found"], authorization_used: [409, "authorization_already_used"], authorization_gone: [410, "authorization_expired"],
      conflict: [409, "conflict"], not_downloadable: [403, "not_downloadable"], deletion_blocked: [409, "deletion_blocked"],
      unavailable: [503, "storage_unavailable"], invalid: [422, "validation_failed"],
    };
    [status, code] = map[e.kind] ?? [500, "internal_error"];
  } else req?.log.error(e);
  return reply.code(status).send(errorBody(code));
}

// ---- Go ShouldBindJSON-like decoding: wrong types are an error, unknown fields ignored.
class BindError extends Error {}
function bindJson(body: Buffer | undefined): Record<string, any> {
  if (!body?.length) throw new BindError();
  let v: any;
  try { v = JSON.parse(body.toString("utf8")); } catch { throw new BindError(); }
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new BindError();
  return v;
}
const str = (o: any, k: string) => { const v = o[k]; if (v == null) return ""; if (typeof v !== "string") throw new BindError(); return v; };
const int = (o: any, k: string) => { const v = o[k]; if (v == null) return 0; if (typeof v !== "number" || !Number.isInteger(v)) throw new BindError(); return v; };
const strArr = (o: any, k: string) => { const v = o[k]; if (v == null) return []; if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new BindError(); return v as string[]; };

export function objectView(o: MediaObject) {
  const v: Record<string, unknown> = {
    mediaObjectId: o.id, organizationId: o.organizationId, ownerService: o.ownerService, ownerType: o.ownerType, ownerReference: o.ownerReference,
    uploadPurpose: o.uploadPurpose, visibility: o.visibility, fileName: o.fileName, declaredMime: o.declaredMime, detectedMime: o.detectedMime,
    sizeBytes: o.sizeBytes, checksumSha256: o.checksumSha256, capturedAt: rfc(o.capturedAt), sourceTimestamp: rfc(o.sourceTimestamp),
    captureMethod: o.captureMethod, deviceReference: o.deviceReference, actorReference: o.actorReference, originalMimeType: o.originalMimeType,
    originalSizeBytes: o.originalSizeBytes, integrityHash: o.integrityHash, signatureValidation: o.signatureValidation, uploadStatus: o.uploadStatus,
    safetyStatus: o.safetyStatus, safetyReason: o.safetyReason, deletionState: o.deletionState, retentionClass: o.retentionClass, legalHold: o.legalHold,
    validationFailureCode: o.validationFailureCode, bindingType: o.bindingType, bindingId: o.bindingId, secondaryBindings: o.secondaryBindings ?? [],
    status: effectiveStatus(o), evidenceState: o.evidenceState, revocationReason: o.revocationReason, sourceVersion: o.version,
    createdAt: rfc(o.createdAt), updatedAt: rfc(o.updatedAt),
  };
  if (o.retentionUntil) v.retentionUntil = rfc(o.retentionUntil);
  if (o.scannedAt) v.scannedAt = rfc(o.scannedAt);
  if (o.deletedAt) v.deletedAt = rfc(o.deletedAt);
  if (o.revokedAt) v.revokedAt = rfc(o.revokedAt);
  return v;
}
function deletionView(r: any) {
  const v: Record<string, unknown> = { deletionRequestId: r.id, mediaObjectId: r.media_object_id, status: r.status, blockReason: r.block_reason ?? "",
    attempts: Number(r.attempts), createdAt: rfc(new Date(r.created_at)) };
  if (r.completed_at) v.completedAt = rfc(new Date(r.completed_at));
  return v;
}
function sanitizeDownloadName(name: string) {
  const n = name.trim();
  if (!n || n.length > 128) return "";
  return n.replace(/[^A-Za-z0-9._-]/g, "");
}

const h = (req: FastifyRequest, k: string) => String(req.headers[k.toLowerCase()] ?? "");
function callerFrom(req: FastifyRequest): S.Caller {
  return { service: (req as any).serviceName, organizationId: h(req, "x-organization-id").trim(), correlationId: h(req, "x-correlation-id"),
    causationId: h(req, "x-causation-id"), requestId: h(req, "x-request-id") };
}

function rawBodyParser(app: FastifyInstance, bodyLimit: number) {
  app.removeAllContentTypeParsers();
  app.addContentTypeParser("*", { parseAs: "buffer", bodyLimit }, (_req, body, done) => done(null, body));
}

/** HMAC-gated private contract. */
async function privateRoutes(app: FastifyInstance) {
  const maxUpload = S.policy.rawMaxUploadBytes;
  rawBodyParser(app, Math.max(maxUpload, 0) + (1 << 20));
  app.addHook("preHandler", async (req, reply) => {
    const body = (req.body as Buffer | undefined) ?? Buffer.alloc(0);
    const v = verifyRequest(kcfg.serviceSecrets, req.headers as any, req.method, req.raw.url ?? req.url, body);
    if (isFailure(v)) return reply.code(v.status).send(errorBody(v.status === 403 ? "caller_not_allowed" : "service_authentication_required"));
    (req as any).serviceName = v.service;
    if (!kcfg.privateAllowedCallers.has(v.service)) return reply.code(403).send(errorBody("caller_not_allowed"));
    const nonce = h(req, "x-service-nonce").trim();
    if (!nonce || nonce.length > 128) return reply.code(401).send(errorBody("replay_nonce_required"));
    const path = (req.raw.url ?? req.url).split("?")[0];
    const fp = createHash("sha256").update(Buffer.concat([Buffer.from(`${req.method}\0${path}\0`), body])).digest("hex");
    if (!(await repo.claimNonce(v.service, nonce, fp, new Date(Date.now() + 10 * 60_000)))) return reply.code(409).send(errorBody("replayed_request"));
  });
  const G = `${P}/internal/media`;
  type R = FastifyRequest<{ Params: { id: string } }>;
  const guard = (fn: (req: R, reply: FastifyReply) => Promise<unknown>) => async (req: R, reply: FastifyReply) => {
    try { return await fn(req, reply); } catch (e) { return e instanceof BindError ? fail(reply, new S.UseCaseError("invalid")) : fail(reply, e, req); }
  };

  app.post(`${G}/upload-authorizations`, guard(async (req, reply) => {
    const b = bindJson(req.body as Buffer);
    const sb = b.secondaryBindings;
    if (sb != null && (!Array.isArray(sb) || sb.some((x: any) => x === null || typeof x !== "object"))) throw new BindError();
    const grant = await S.authorizeUpload({
      caller: callerFrom(req), ownerType: str(b, "ownerType"), ownerReference: str(b, "ownerReference"), documentCategory: str(b, "documentCategory"),
      uploadPurpose: str(b, "uploadPurpose"), allowedMimeTypes: strArr(b, "allowedMimeTypes"), maxSizeBytes: int(b, "maxSizeBytes"),
      retentionClass: str(b, "retentionClass"), visibility: str(b, "visibility"), fileName: str(b, "fileName"), bindingType: str(b, "bindingType"),
      bindingId: str(b, "bindingId"), secondaryBindings: (sb ?? []).map((x: any) => ({ bindingType: str(x, "bindingType"), bindingId: str(x, "bindingId") })),
      idempotencyKey: h(req, "idempotency-key").trim(), requestFingerprint: h(req, "x-request-fingerprint").trim(),
      payloadVersion: Number.parseInt(h(req, "x-payload-version"), 10) || 0,
    });
    return respond(reply, { uploadAuthorizationId: grant.authorizationId, mediaObjectId: grant.mediaObjectId, uploadToken: grant.uploadToken,
      uploadPath: grant.uploadPath, expiresAt: rfc(grant.expiresAt), maxSizeBytes: grant.maxSizeBytes, allowedMimeTypes: grant.allowedMimeTypes, replayed: grant.replayed });
  }));

  app.post(`${G}/objects/:id/content`, guard(async (req, reply) => {
    const o = await S.completeUpload({ caller: callerFrom(req), mediaObjectId: req.params.id, authorizationId: h(req, "x-upload-authorization-id").trim(),
      uploadToken: h(req, "x-upload-token").trim(), declaredMime: h(req, "x-declared-content-type"),
      declaredSize: Number.parseInt(h(req, "x-declared-size"), 10) || 0, declaredChecksum: h(req, "x-declared-checksum-sha256").trim(),
      content: (req.body as Buffer) ?? Buffer.alloc(0) });
    return respond(reply, objectView(o));
  }));

  app.get(`${G}/objects/:id`, guard(async (req, reply) => respond(reply, objectView(await S.getObject(callerFrom(req), req.params.id)))));

  app.get(`${G}/objects/:id/history`, guard(async (req, reply) => {
    const rows = await S.history(callerFrom(req), req.params.id);
    return respond(reply, { history: rows.map((e: any) => ({ action: e.action, fromState: e.from_state ?? "", toState: e.to_state ?? "",
      actorType: e.actor_type ?? "", actorId: e.actor_id ?? "", occurredAt: rfc(new Date(e.occurred_at)) })) });
  }));

  app.post(`${G}/objects/:id/download-authorizations`, guard(async (req, reply) => {
    const g = await S.authorizeDownload(callerFrom(req), req.params.id);
    return respond(reply, { mediaObjectId: g.mediaObjectId, downloadToken: g.token, downloadPath: g.path, expiresAt: rfc(g.expiresAt),
      contentType: g.contentType, sizeBytes: g.sizeBytes });
  }));

  app.get(`${G}/objects/:id/content`, guard(async (req, reply) => {
    const { content, object } = await S.readContent(req.params.id, h(req, "x-download-token").trim());
    const name = sanitizeDownloadName(object.fileName);
    reply.header("Content-Disposition", name ? `attachment; filename="${name}"` : "attachment");
    reply.header("X-Content-Type-Options", "nosniff").header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer");
    return reply.code(200).type(object.detectedMime || "application/octet-stream").send(content);
  }));

  app.post(`${G}/objects/:id/deletions`, guard(async (req, reply) => {
    let reason = "";
    try { reason = str(bindJson(req.body as Buffer), "reason"); } catch { /* Go ignores bind errors here */ }
    const r = await S.requestDeletion({ caller: callerFrom(req), mediaObjectId: req.params.id, reason,
      idempotencyKey: h(req, "idempotency-key").trim(), requestFingerprint: h(req, "x-request-fingerprint").trim() });
    return respond(reply, deletionView(r));
  }));

  app.get(`${G}/objects/:id/deletion`, guard(async (req, reply) => {
    const { object, request } = await S.deletionStatus(callerFrom(req), req.params.id);
    const payload: Record<string, unknown> = { mediaObjectId: object.id, deletionState: object.deletionState, sourceVersion: object.version };
    if (request) payload.request = deletionView(request);
    return respond(reply, payload);
  }));

  app.post(`${G}/objects/:id/retention`, guard(async (req, reply) => {
    const b = bindJson(req.body as Buffer);
    const untilRaw = str(b, "retentionUntil").trim();
    let until: Date | null = null;
    if (untilRaw) {
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(untilRaw) || Number.isNaN(Date.parse(untilRaw))) throw new BindError();
      until = new Date(untilRaw);
    }
    if (b.legalHold != null && typeof b.legalHold !== "boolean") throw new BindError();
    str(b, "reason");
    const o = await S.setRetention(callerFrom(req), req.params.id, str(b, "retentionClass"), until, b.legalHold ?? null);
    return respond(reply, objectView(o));
  }));

  app.post(`${G}/objects/:id/revocations`, guard(async (req, reply) => {
    const b = bindJson(req.body as Buffer);
    return respond(reply, objectView(await S.revokeEvidence(callerFrom(req), req.params.id, int(b, "expectedVersion"), str(b, "reason"))));
  }));

  app.post(`${G}/evidence-validations`, guard(async (req, reply) => {
    const b = bindJson(req.body as Buffer);
    return respond(reply, await S.validateEvidence(callerFrom(req), { mediaObjectId: str(b, "mediaObjectId"), ownerService: str(b, "ownerService"),
      ownerType: str(b, "ownerType"), ownerRef: str(b, "ownerReference"), purposes: strArr(b, "purposes"), bindingType: str(b, "bindingType"), bindingId: str(b, "bindingId") }));
  }));
}

/** Browser grant-redemption uploads (no service auth; the single-use upload token is the credential). */
async function browserUploadRoutes(app: FastifyInstance) {
  const maxBytes = S.policy.rawMaxUploadBytes;
  rawBodyParser(app, Math.max(maxBytes, 0) + (1 << 20));
  for (const [path, complete] of [["customer-uploads", S.completeCustomerUpload], ["vendor-uploads", S.completeVendorUpload]] as const) {
    app.post<{ Params: { id: string } }>(`${P}/${path}/:id/content`, async (req, reply) => {
      try {
        if (maxBytes <= 0) return reply.code(503).send(errorBody("upload_unavailable"));
        const content = (req.body as Buffer | undefined) ?? Buffer.alloc(0);
        if (content.length > maxBytes) return fail(reply, new S.UseCaseError("invalid"));
        const ds = h(req, "x-declared-size");
        const declaredSize = /^-?\d+$/.test(ds) ? Number(ds) : NaN;
        if (!(declaredSize > 0)) return fail(reply, new S.UseCaseError("invalid"));
        const o = await complete({ mediaObjectId: req.params.id, authorizationId: h(req, "x-upload-authorization-id").trim(),
          uploadToken: h(req, "x-upload-token").trim(), declaredMime: h(req, "content-type"), declaredSize,
          declaredChecksum: h(req, "x-declared-checksum-sha256").trim(), content });
        return respond(reply, objectView(o));
      } catch (e) { return fail(reply, e, req); }
    });
  }
}

export async function karrygoPrivateRoutes(app: FastifyInstance) {
  if (!kcfg.privateApiEnabled) return;
  // Same boot refusals as the Go service: no grants without a signing secret, no private storage without encryption.
  if (!kcfg.downloadSigningSecret) throw new Error("MEDIA_FILE_DOWNLOAD_SIGNING_SECRET is required when MEDIA_FILE_PRIVATE_API_ENABLED");
  if (!keyRing) throw new Error("CFMEDIA_ENCRYPTION_KEYS is required when MEDIA_FILE_PRIVATE_API_ENABLED");
  await app.register(privateRoutes);
  await app.register(browserUploadRoutes);
  const { startKarrygoWorkers } = await import("./workers.js");
  startKarrygoWorkers(app.log);
}
