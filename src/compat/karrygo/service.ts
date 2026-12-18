/**
 * Port of media-file-service internal/features/mediaobjects/usecases/service.go.
 * Same rules, same state machines, same history/audit/outbox writes, same error taxonomy.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { ksql } from "./db.js";
import { kcfg, keyRing, scanner } from "./runtime.js";
import { kstorage, bucketName } from "./storage.js";
import { loadPrivatePolicy } from "./config.js";
import { repo, newId, NotFound, Conflict, VersionMismatch, type Q } from "./repo.js";
import * as M from "./models.js";
import * as V from "./validation.js";
import { newEnvelope, EventTypes } from "../../events/envelope.js";

export const policy = loadPrivatePolicy();

// ----------------------------------------------------------------- errors (usecases sentinels)
export class UseCaseError extends Error { constructor(public kind: string, msg = kind) { super(msg); } }
export class ValidationError extends UseCaseError { constructor(public code: string, message: string) { super("invalid", message); } }
const err = {
  invalid: () => new UseCaseError("invalid"), notFound: () => new UseCaseError("not_found"), conflict: () => new UseCaseError("conflict"),
  used: () => new UseCaseError("authorization_used"), gone: () => new UseCaseError("authorization_gone"),
  unavailable: () => new UseCaseError("unavailable"), notDownloadable: () => new UseCaseError("not_downloadable"),
};
const invalid = (code: string, message: string) => new ValidationError(code, message);
async function mapNotFound<T>(p: Promise<T>): Promise<T> { try { return await p; } catch (e) { if (e instanceof NotFound) throw err.notFound(); throw e; } }

export type Caller = { service: string; organizationId: string; correlationId: string; causationId: string; requestId: string };

// ----------------------------------------------------------------- storage (encrypted at rest)
const sk = (key: string) => key; // storage key is the object's storage_object_key under the karrygo/ prefix
async function storagePut(key: string, contentType: string, content: Buffer) {
  if (!keyRing) throw new Error("encryption keys not configured");
  await kstorage.put(sk(key), keyRing.seal(key, content), "application/octet-stream");
  void contentType;
}
async function storageGet(key: string): Promise<Buffer | null> {
  const raw = await kstorage.get(sk(key));
  if (!raw) return null;
  return keyRing!.open(key, raw).plaintext;
}
const storageDelete = (key: string) => kstorage.del(sk(key));

// ----------------------------------------------------------------- helpers
const sha256hex = (v: string | Buffer) => createHash("sha256").update(v).digest("hex");
function mintUploadToken() { const token = randomBytes(32).toString("base64url"); return { token, hash: sha256hex(token) }; }
function ctEq(a: string, b: string) { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); }
const verifyUploadToken = (token: string, hash: string) => ctEq(sha256hex(token), hash);
const storageKeyFor = (org: string, purpose: string, id: string) => ["private", org, purpose.toLowerCase(), id].join("/");
const uploadPathFor = (id: string) => `/objects/${id}/content`;

function signDownloadToken(objectId: string, service: string, expiresAt: Date) {
  const expiry = String(Math.floor(expiresAt.getTime() / 1000));
  const mac = createHmac("sha256", kcfg.downloadSigningSecret).update(`${objectId}\x00${service}\x00${expiry}`).digest("base64url");
  return `${expiry}.${mac}`;
}
function verifyDownloadToken(o: M.MediaObject, token: string) {
  if (!kcfg.downloadSigningSecret || !token) return false;
  const i = token.indexOf(".");
  if (i < 0) return false;
  const exp = token.slice(0, i), sig = token.slice(i + 1);
  if (!/^-?\d+$/.test(exp)) return false;
  const seconds = Number(exp);
  if (Math.floor(Date.now() / 1000) >= seconds) return false;
  const expected = signDownloadToken(o.id, o.ownerService, new Date(seconds * 1000)).split(".")[1];
  return ctEq(expected, sig);
}

async function loadBindings(o: M.MediaObject) { o.secondaryBindings = await repo.secondaryBindings(ksql, o.id); return o; }

const fmt = (d: Date | null) => (d ? d.toISOString().replace(/\.\d{3}Z$/, "Z") : "");

async function publish(q: Q, eventType: string, o: M.MediaObject, caller: Pick<Caller, "correlationId" | "causationId">, extra?: Record<string, unknown>) {
  const payload: Record<string, unknown> = {
    mediaObjectId: o.id, subjectReference: o.id, status: o.uploadStatus, organizationId: o.organizationId, ownerService: o.ownerService,
    ownerType: o.ownerType, ownerReference: o.ownerReference, uploadPurpose: o.uploadPurpose, uploadStatus: o.uploadStatus,
    safetyStatus: o.safetyStatus, deletionState: o.deletionState, signatureValidation: o.signatureValidation, detectedMime: o.detectedMime,
    sizeBytes: o.sizeBytes, checksumSha256: o.checksumSha256, capturedAt: fmt(o.capturedAt), sourceTimestamp: fmt(o.sourceTimestamp),
    captureMethod: o.captureMethod, deviceReference: o.deviceReference, actorReference: o.actorReference, originalMimeType: o.originalMimeType,
    originalSizeBytes: o.originalSizeBytes, integrityHash: o.integrityHash, sourceVersion: o.version,
  };
  if (o.validationFailureCode) payload.validationFailureCode = o.validationFailureCode;
  if (o.safetyReason) payload.safetyReason = o.safetyReason;
  Object.assign(payload, extra ?? {});
  await repo.appendOutbox(q, newEnvelope({ eventType, aggregateId: o.id, aggregateVersion: o.version, organizationId: o.organizationId,
    correlationId: caller.correlationId ?? "", causationId: caller.causationId || undefined, payload }));
}

// ----------------------------------------------------------------- AuthorizeUpload
export type AuthorizeUploadInput = {
  caller: Caller; ownerType: string; ownerReference: string; documentCategory: string; uploadPurpose: string; visibility: string;
  fileName: string; allowedMimeTypes: string[]; maxSizeBytes: number; retentionClass: string; idempotencyKey: string;
  requestFingerprint: string; payloadVersion: number; bindingType: string; bindingId: string; secondaryBindings: M.Binding[];
};

function validateBindings(input: AuthorizeUploadInput) {
  if ((input.bindingType === "") !== (input.bindingId === "")) throw invalid("BINDING_INCOMPLETE", "A binding needs both a type and an id.");
  if (input.bindingType && !M.validBindingType(input.bindingType)) throw invalid("BINDING_TYPE_UNSUPPORTED", "That binding type is not supported.");
  if (M.sensitiveEvidencePurpose(input.uploadPurpose) && !input.bindingType) throw invalid("BINDING_REQUIRED", "That evidence purpose must be bound to what it is evidence for.");
  const seen = new Set<string>(input.bindingType ? [`${input.bindingType}\0${input.bindingId}`] : []);
  input.secondaryBindings = input.secondaryBindings.map((raw) => {
    const b = { bindingType: String(raw.bindingType ?? "").trim().toUpperCase(), bindingId: String(raw.bindingId ?? "").trim() };
    if (!b.bindingType || !b.bindingId) throw invalid("BINDING_INCOMPLETE", "A secondary binding needs both a type and an id.");
    if (!M.validBindingType(b.bindingType)) throw invalid("BINDING_TYPE_UNSUPPORTED", "That secondary binding type is not supported.");
    const k = `${b.bindingType}\0${b.bindingId}`;
    if (seen.has(k)) throw invalid("BINDING_DUPLICATE", "A binding was declared more than once.");
    seen.add(k);
    return b;
  });
}

function validateAuthorizeInput(input: AuthorizeUploadInput) {
  input.uploadPurpose = input.uploadPurpose.trim().toUpperCase();
  input.ownerType = input.ownerType.trim().toUpperCase();
  input.retentionClass = input.retentionClass.trim().toUpperCase();
  input.visibility = input.visibility.trim().toUpperCase() || "PRIVATE";
  input.fileName = input.fileName.trim();
  if (!input.retentionClass) input.retentionClass = M.defaultRetentionFor(input.uploadPurpose);
  input.bindingType = input.bindingType.trim().toUpperCase();
  input.bindingId = input.bindingId.trim();
  if (input.payloadVersion <= 0) input.payloadVersion = 1;
  const c = input.caller;
  if (!c.service) throw invalid("CALLER_REQUIRED", "An authenticated caller is required.");
  if (!c.organizationId) throw invalid("ORGANIZATION_REQUIRED", "An organization id is required.");
  if (!M.validPurpose(input.uploadPurpose)) throw invalid("PURPOSE_UNSUPPORTED", "That upload purpose is not supported.");
  if (!input.ownerReference) throw invalid("OWNER_REQUIRED", "An owner reference is required.");
  if (!input.idempotencyKey) throw invalid("IDEMPOTENCY_KEY_REQUIRED", "An idempotency key is required.");
  if (!input.requestFingerprint) throw invalid("FINGERPRINT_REQUIRED", "A request fingerprint is required.");
  if (!M.validVisibility(input.visibility)) throw invalid("VISIBILITY_UNSUPPORTED", "That visibility is not supported.");
  if (!M.validRetentionClass(input.retentionClass)) throw invalid("RETENTION_UNSUPPORTED", "That retention class is not supported.");
  if (["PRODUCT_IMAGE", "BRAND_IMAGE", "PASTRY_REFERENCE"].includes(input.uploadPurpose)) {
    if (c.service !== "vendor-service" || input.ownerType !== "VENDOR_BUSINESS" || input.ownerReference !== c.organizationId || input.bindingType !== "ASSET" || !input.bindingId) {
      throw invalid("VENDOR_ASSET_SCOPE_REQUIRED", "Vendor assets require a scoped record binding.");
    }
    if (input.maxSizeBytes <= 0 || input.maxSizeBytes > 10 << 20) throw invalid("VENDOR_ASSET_SIZE", "Vendor assets must be at most 10 MB.");
    for (const m of input.allowedMimeTypes) {
      if (!["image/jpeg", "image/png", "image/webp"].includes(m) && !(input.uploadPurpose === "PASTRY_REFERENCE" && m === "application/pdf")) {
        throw invalid("VENDOR_ASSET_MIME", "Unsupported vendor asset type.");
      }
    }
  }
  validateBindings(input);
  if (M.requiresPrivateVisibility(input.uploadPurpose) && input.visibility !== "PRIVATE") {
    throw invalid("VISIBILITY_MUST_BE_PRIVATE", "That upload purpose may only be stored privately.");
  }
  if (input.visibility !== "PRIVATE") {
    const caseBound = M.caseOnlyBindingType(input.bindingType) || input.secondaryBindings.some((b) => M.caseOnlyBindingType(b.bindingType));
    if (caseBound) throw invalid("VISIBILITY_MUST_BE_PRIVATE", "Case evidence may only be stored privately.");
  }
  if (input.uploadPurpose === "DATA_EXPORT") {
    const [canonical, failure] = V.exportPairing(input.allowedMimeTypes.length === 1 ? input.allowedMimeTypes[0] : "", input.fileName);
    if (failure) throw invalid(failure, "That export type, content type and file name do not agree.");
    input.allowedMimeTypes = [canonical];
    if (input.maxSizeBytes <= 0 || input.maxSizeBytes > policy.dataExportMaxBytes) input.maxSizeBytes = policy.dataExportMaxBytes;
    return;
  }
  const normalized: string[] = [];
  for (const candidate of input.allowedMimeTypes) {
    const v = V.normalizeMime(candidate);
    if (!v) continue;
    if (!policy.allowedMimeTypes.includes(v)) throw invalid("MIME_NOT_PERMITTED", "One of the requested content types is not permitted by policy.");
    normalized.push(v);
  }
  if (!normalized.length) throw invalid("MIME_REQUIRED", "At least one permitted content type is required.");
  input.allowedMimeTypes = normalized;
  if (input.maxSizeBytes <= 0 || input.maxSizeBytes > policy.maxSizeBytes) input.maxSizeBytes = policy.maxSizeBytes;
}

const usable = (a: any, now: Date) => a.state === M.Auth.Issued && new Date(a.expires_at) > now;

export async function authorizeUpload(input: AuthorizeUploadInput) {
  validateAuthorizeInput(input);
  const c = input.caller;
  const existing = await repo.authorizationByIdempotencyKey(ksql, c.service, c.organizationId, input.idempotencyKey);
  if (existing) {
    if (existing.request_fingerprint !== input.requestFingerprint) throw err.conflict();
    const grantOf = (token?: string) => ({ authorizationId: existing.id as string, mediaObjectId: existing.media_object_id as string,
      uploadToken: token ?? "", uploadPath: uploadPathFor(existing.media_object_id), expiresAt: new Date(existing.expires_at),
      maxSizeBytes: Number(existing.max_size_bytes), allowedMimeTypes: existing.allowed_mime_types as string[], replayed: true });
    if (existing.upload_purpose === "DATA_EXPORT" && existing.state === M.Auth.Consumed) {
      try {
        const o = await repo.getObjectForOwner(ksql, c.service, c.organizationId, existing.media_object_id);
        if (o.uploadStatus === M.Upload.Completed && o.deletionState === M.Deletion.Active && o.uploadPurpose === "DATA_EXPORT" &&
          o.visibility === "PRIVATE" && o.checksumSha256) return grantOf();
      } catch (e) { if (!(e instanceof NotFound)) throw e; }
    }
    if (!usable(existing, new Date())) throw err.gone();
    const { token, hash } = mintUploadToken();
    await ksql`UPDATE media_upload_authorizations SET upload_token_hash=${hash}, updated_at=now() WHERE id=${existing.id} AND state='ISSUED'`;
    return grantOf(token);
  }
  const now = new Date();
  const objectId = newId("mobj");
  const { token, hash } = mintUploadToken();
  const authId = newId("mauz");
  const expiresAt = new Date(now.getTime() + policy.uploadAuthorizationTtlMs);
  await ksql.begin(async (tx) => {
    const o = await repo.createObject(tx, {
      id: objectId, organizationId: c.organizationId, ownerService: c.service, ownerType: input.ownerType, ownerReference: input.ownerReference,
      uploadPurpose: input.uploadPurpose, visibility: input.visibility, fileName: input.fileName, uploadStatus: M.Upload.Authorized,
      safetyStatus: M.Safety.Pending, storageBucket: bucketName(), storageObjectKey: storageKeyFor(c.organizationId, input.uploadPurpose, objectId),
      retentionClass: input.retentionClass, retentionUntil: policy.defaultRetentionMs > 0 ? new Date(now.getTime() + policy.defaultRetentionMs) : null,
      correlationId: c.correlationId, causationId: c.causationId, bindingType: input.bindingType, bindingId: input.bindingId,
    });
    await repo.addSecondaryBindings(tx, o.id, input.secondaryBindings);
    try {
      await repo.createAuthorization(tx, { id: authId, mediaObjectId: objectId, organizationId: c.organizationId, callerService: c.service,
        ownerService: c.service, ownerType: input.ownerType, ownerReference: input.ownerReference, documentCategory: input.documentCategory,
        uploadPurpose: input.uploadPurpose, visibility: input.visibility, fileName: input.fileName, allowedMimeTypes: input.allowedMimeTypes,
        maxSizeBytes: input.maxSizeBytes, uploadTokenHash: hash, state: M.Auth.Issued, expiresAt, idempotencyKey: input.idempotencyKey,
        requestFingerprint: input.requestFingerprint, correlationId: c.correlationId, causationId: c.causationId, payloadVersion: input.payloadVersion });
    } catch (e) { if (e instanceof Conflict) throw err.conflict(); throw e; }
    await repo.appendHistory(tx, { organizationId: c.organizationId, mediaObjectId: objectId, action: "UPLOAD_AUTHORIZED", toState: M.Upload.Authorized,
      actorType: "SERVICE", actorId: c.service, metadata: { purpose: input.uploadPurpose, maxSizeBytes: input.maxSizeBytes, category: input.documentCategory },
      correlationId: c.correlationId, causationId: c.causationId });
    await repo.audit(tx, { organizationId: c.organizationId, actorType: "SERVICE", actorId: c.service, action: "media.upload.authorized", resourceId: objectId,
      newValues: { purpose: input.uploadPurpose, ownerType: input.ownerType, maxSizeBytes: input.maxSizeBytes }, requestId: c.requestId, correlationId: c.correlationId });
  });
  return { authorizationId: authId, mediaObjectId: objectId, uploadToken: token, uploadPath: uploadPathFor(objectId), expiresAt,
    maxSizeBytes: input.maxSizeBytes, allowedMimeTypes: input.allowedMimeTypes, replayed: false };
}

// ----------------------------------------------------------------- CompleteUpload
export type CompleteUploadInput = { caller: Caller; mediaObjectId: string; authorizationId: string; uploadToken: string;
  declaredMime: string; declaredSize: number; declaredChecksum: string; content: Buffer };

const MESSAGES: Record<string, string> = {
  SIZE_EXCEEDED: "The file is larger than this upload permits.", MIME_MISMATCH: "The file's content does not match the declared content type.",
  SIGNATURE_MISMATCH: "The file's content could not be recognised.", CHECKSUM_MISMATCH: "The file's checksum does not match the uploaded bytes.",
  INCOMPLETE_UPLOAD: "The upload did not complete.", UNSUPPORTED_TYPE: "That file type is not supported for this upload.",
  EXECUTABLE_CONTENT: "Executable content is not permitted.", EMPTY_UPLOAD: "The file is empty.",
};
const validationMessage = (code: string) => MESSAGES[code] ?? "The file could not be accepted.";

function validateDataExport(a: any, input: CompleteUploadInput): [V.Detection, string] {
  const [canonical, failure] = V.exportPairing(input.declaredMime, a.file_name);
  if (failure) return [{ detectedMime: "", executable: false }, failure];
  let ceiling = policy.dataExportMaxBytes;
  if (Number(a.max_size_bytes) > 0 && Number(a.max_size_bytes) < ceiling) ceiling = Number(a.max_size_bytes);
  if (input.content.length > ceiling) return [{ detectedMime: "", executable: false }, V.ExportFailure.TooLarge];
  const h = V.head(input.content);
  if (V.exportExecutableSignature(h)) return [{ detectedMime: "", executable: true }, V.ExportFailure.Executable];
  if (V.exportBinarySignature(h) || V.exportMarkupSignature(h)) return [{ detectedMime: "", executable: false }, V.ExportFailure.UnsupportedType];
  const f = V.validateExportContent(input.content, canonical, ceiling);
  if (f) return [{ detectedMime: "", executable: false }, f];
  return [{ detectedMime: canonical, executable: false }, ""];
}

function validateContent(a: any, input: CompleteUploadInput): string {
  if (!input.content.length) return "EMPTY_UPLOAD";
  const size = input.content.length;
  if (size > Number(a.max_size_bytes) || size > policy.maxSizeBytes) return "SIZE_EXCEEDED";
  if (input.declaredSize > 0 && input.declaredSize !== size) return "INCOMPLETE_UPLOAD";
  if (input.declaredChecksum && !ctEq(input.declaredChecksum.toLowerCase(), V.checksum(input.content))) return "CHECKSUM_MISMATCH";
  if (a.upload_purpose === "DATA_EXPORT") {
    const [det, failure] = validateDataExport(a, input);
    if (det.executable && policy.prohibitExecutableContent) return "EXECUTABLE_CONTENT";
    return failure;
  }
  const det = V.detect(V.head(input.content));
  if (det.executable && policy.prohibitExecutableContent) return "EXECUTABLE_CONTENT";
  if (!det.detectedMime) return "SIGNATURE_MISMATCH";
  if (!policy.allowedMimeTypes.includes(det.detectedMime) || !(a.allowed_mime_types as string[]).includes(det.detectedMime)) return "UNSUPPORTED_TYPE";
  const declared = V.normalizeMime(input.declaredMime);
  if (declared && declared !== det.detectedMime) return "MIME_MISMATCH";
  return "";
}

async function runScan(content: Buffer): Promise<[string, string, Date | null]> {
  if (!scanner) return [M.Safety.Pending, "", null];
  try {
    const r = await scanner.scan(content);
    const at = new Date();
    return r.safe ? [M.Safety.Safe, "", at] : [M.Safety.Unsafe, r.reason || "SCANNER_FLAGGED", at];
  } catch { return [M.Safety.Unknown, "SCANNER_UNAVAILABLE", new Date()]; }
}

async function failUpload(o: M.MediaObject, code: string, caller: Caller) {
  const expected = o.version;
  Object.assign(o, { uploadStatus: M.Upload.Failed, signatureValidation: M.Sig.Failed, validationFailureCode: code, safetyStatus: M.Safety.Unknown });
  await ksql.begin(async (tx) => {
    const u = await repo.updateObject(tx, o, expected);
    Object.assign(o, u);
    await repo.appendHistory(tx, { organizationId: o.organizationId, mediaObjectId: o.id, action: "VALIDATION_FAILED", fromState: M.Upload.Uploading,
      toState: M.Upload.Failed, actorType: "SERVICE", actorId: caller.service, metadata: { failureCode: code }, correlationId: caller.correlationId, causationId: caller.causationId });
    await repo.audit(tx, { organizationId: o.organizationId, actorType: "SERVICE", actorId: caller.service, action: "media.upload.validation_failed",
      resourceId: o.id, newValues: { failureCode: code }, requestId: caller.requestId, correlationId: caller.correlationId });
    await publish(tx, EventTypes.validationFailed, o, caller, { failureCode: code });
    await publish(tx, EventTypes.assetStatusChanged, o, caller, { failureCode: code });
  });
}

export async function completeUpload(input: CompleteUploadInput): Promise<M.MediaObject> {
  if (!input.mediaObjectId || !input.authorizationId || !input.uploadToken) throw invalid("AUTHORIZATION_REQUIRED", "An upload authorization is required.");
  const now = new Date();
  const c = input.caller;
  let authorization: any, object!: M.MediaObject;
  await ksql.begin(async (tx) => {
    const found = await repo.lockAuthorization(tx, input.authorizationId);
    if (!found) throw err.notFound();
    if (found.media_object_id !== input.mediaObjectId || found.caller_service !== c.service || found.organization_id !== c.organizationId) throw err.notFound();
    if (found.state === M.Auth.Consumed) throw err.used();
    if (!usable(found, now)) throw err.gone();
    if (!verifyUploadToken(input.uploadToken, found.upload_token_hash)) throw err.notFound();
    const locked = await repo.lockObject(tx, found.media_object_id);
    if (locked.uploadStatus === M.Upload.Completed) throw err.used();
    await tx`UPDATE media_upload_authorizations SET state='CONSUMED', consumed_at=COALESCE(${now}, consumed_at), updated_at=now() WHERE id=${found.id}`;
    locked.uploadStatus = M.Upload.Uploading;
    object = await repo.updateObject(tx, locked, locked.version);
    await repo.appendHistory(tx, { organizationId: locked.organizationId, mediaObjectId: locked.id, action: "AUTHORIZATION_CONSUMED",
      fromState: M.Upload.Authorized, toState: M.Upload.Uploading, actorType: "SERVICE", actorId: c.service, correlationId: c.correlationId, causationId: c.causationId });
    authorization = found;
  });

  const failure = validateContent(authorization, input);
  if (failure) { await failUpload(object, failure, c); throw invalid(failure, validationMessage(failure)); }

  let detection = V.detect(V.head(input.content));
  if (authorization.upload_purpose === "DATA_EXPORT") detection = validateDataExport(authorization, input)[0];
  const sum = V.checksum(input.content);
  try { await storagePut(object.storageObjectKey, detection.detectedMime, input.content); }
  catch { await failUpload(object, "INCOMPLETE_UPLOAD", c); throw err.unavailable(); }
  let storedSize = -1;
  try { storedSize = (await storageGet(object.storageObjectKey))?.length ?? -1; } catch { /* treated as incomplete */ }
  if (storedSize !== input.content.length) {
    await storageDelete(object.storageObjectKey).catch(() => {});
    await failUpload(object, "INCOMPLETE_UPLOAD", c);
    throw invalid("INCOMPLETE_UPLOAD", validationMessage("INCOMPLETE_UPLOAD"));
  }
  const [safetyStatus, safetyReason, scannedAt] = await runScan(input.content);
  Object.assign(object, {
    detectedMime: detection.detectedMime, declaredMime: V.normalizeMime(input.declaredMime), sizeBytes: input.content.length, checksumSha256: sum,
    capturedAt: now, sourceTimestamp: now, captureMethod: "MEDIA_VALIDATED_UPLOAD", actorReference: c.service, deviceReference: "",
    originalSizeBytes: storedSize, integrityHash: sum, signatureValidation: M.Sig.Passed, uploadStatus: M.Upload.Completed,
    safetyStatus, safetyReason, scannedAt, validationFailureCode: "",
  });
  object.originalMimeType = object.declaredMime || object.detectedMime;
  const quarantined = safetyStatus === M.Safety.Unsafe;
  if (quarantined) { await storageDelete(object.storageObjectKey).catch(() => {}); object.safetyStatus = M.Safety.Quarantined; }
  const expected = object.version;
  await ksql.begin(async (tx) => {
    Object.assign(object, await repo.updateObject(tx, object, expected));
    await repo.appendHistory(tx, { organizationId: object.organizationId, mediaObjectId: object.id, action: "UPLOAD_COMPLETED", fromState: M.Upload.Uploading,
      toState: M.Upload.Completed, actorType: "SERVICE", actorId: c.service,
      metadata: { detectedMime: object.detectedMime, sizeBytes: object.sizeBytes, safetyStatus: object.safetyStatus }, correlationId: c.correlationId, causationId: c.causationId });
    await repo.audit(tx, { organizationId: object.organizationId, actorType: "SERVICE", actorId: c.service, action: "media.upload.completed", resourceId: object.id,
      newValues: { detectedMime: object.detectedMime, checksum: object.checksumSha256, sizeBytes: object.sizeBytes, safetyStatus: object.safetyStatus },
      requestId: c.requestId, correlationId: c.correlationId });
    await publish(tx, EventTypes.uploadCompleted, object, c);
    await publish(tx, EventTypes.assetStatusChanged, object, c);
    await publish(tx, EventTypes.validationPassed, object, c);
    if (object.scannedAt) await publish(tx, EventTypes.scanCompleted, object, c);
    if (quarantined) { await publish(tx, EventTypes.unsafeDetected, object, c); await publish(tx, EventTypes.quarantined, object, c); }
  });
  return loadBindings(object);
}

export async function completeCustomerUpload(input: Omit<CompleteUploadInput, "caller">) {
  const a = await repo.authorizationById(ksql, input.authorizationId);
  if (!a) throw err.notFound();
  if (a.caller_service !== "customer-service" || a.owner_service !== "customer-service" || a.owner_type !== "CUSTOMER" ||
    a.upload_purpose !== "DISPUTE_ATTACHMENT" || !String(a.organization_id).startsWith("customer_") ||
    String(a.organization_id).slice("customer_".length) !== a.owner_reference) throw err.notFound();
  return completeUpload({ ...input, caller: { service: "customer-service", organizationId: a.organization_id, correlationId: "", causationId: "", requestId: "" } });
}

function vendorUploadAuthorization(a: any) {
  if (!a || a.caller_service !== "vendor-service" || a.owner_service !== "vendor-service" || a.owner_type !== "VENDOR_BUSINESS" ||
    !a.owner_reference || a.organization_id !== a.owner_reference || a.visibility !== "PRIVATE") return false;
  return ["COMPLIANCE_DOCUMENT", "PRODUCT_IMAGE", "BRAND_IMAGE", "PASTRY_REFERENCE"].includes(a.upload_purpose);
}
export async function completeVendorUpload(input: Omit<CompleteUploadInput, "caller">) {
  const a = await repo.authorizationById(ksql, input.authorizationId);
  if (!a || !vendorUploadAuthorization(a)) throw err.notFound();
  const caller: Caller = { service: "vendor-service", organizationId: a.organization_id, correlationId: "", causationId: "", requestId: "" };
  if (a.upload_purpose !== "COMPLIANCE_DOCUMENT") {
    try {
      const o = await getObject(caller, a.media_object_id);
      if (o.bindingType !== "ASSET" || !o.bindingId || o.uploadPurpose !== a.upload_purpose) throw err.notFound();
    } catch { throw err.notFound(); }
  }
  return completeUpload({ ...input, caller });
}

// ----------------------------------------------------------------- reads
export async function getObject(caller: Caller, id: string) {
  const o = await mapNotFound(repo.getObjectForOwner(ksql, caller.service, caller.organizationId, id));
  return loadBindings(o);
}
export async function history(caller: Caller, id: string) {
  await getObject(caller, id);
  return repo.listHistory(ksql, id);
}

// Onboarding/compliance documents a configured reviewer (Verification) may
// open for HQ review, whoever uploaded them. Never evidence or personal media.
const REVIEWABLE_PURPOSES = new Set(["COMPANY_DOCUMENT", "BRANCH_DOCUMENT", "PROVIDER_DOCUMENT", "VEHICLE_DOCUMENT", "INSURANCE_DOCUMENT", "COMPLIANCE_DOCUMENT"]);

async function reviewableObject(id: string) {
  const o = await mapNotFound(repo.getObject(ksql, id));
  if (!REVIEWABLE_PURPOSES.has(o.uploadPurpose)) throw err.notFound();
  return loadBindings(o);
}

export async function authorizeDownload(caller: Caller, id: string) {
  if (!kcfg.downloadSigningSecret) throw err.notDownloadable();
  const reviewer = kcfg.documentReviewers.has(caller.service);
  const o = reviewer ? await reviewableObject(id) : await getObject(caller, id);
  if (!M.downloadable(o)) throw err.notDownloadable();
  const now = new Date();
  if (M.accessExpired(o, now)) throw err.notDownloadable();
  if (M.requiresSafeVerdict(o.uploadPurpose, policy.requireSafeForDownload) && !M.safetyConfirmed(o)) throw err.notDownloadable();
  let expiresAt = new Date(now.getTime() + policy.downloadTtlMs);
  if (o.uploadPurpose === "DATA_EXPORT" && o.retentionUntil && o.retentionUntil < expiresAt) expiresAt = o.retentionUntil;
  // The token is bound to the object and its owner; a reviewer's read is
  // recorded under the reviewer's name.
  const token = signDownloadToken(o.id, reviewer ? o.ownerService : caller.service, expiresAt);
  await repo.audit(ksql, { organizationId: o.organizationId, actorType: "SERVICE", actorId: caller.service, action: reviewer ? "media.download.authorized.review" : "media.download.authorized",
    resourceId: o.id, newValues: { expiresAt: fmt(expiresAt), safetyStatus: o.safetyStatus }, requestId: caller.requestId, correlationId: caller.correlationId });
  return { mediaObjectId: o.id, token, path: uploadPathFor(o.id), expiresAt, contentType: o.detectedMime, sizeBytes: o.sizeBytes };
}

export async function readContent(id: string, token: string) {
  const o = await mapNotFound(repo.getObject(ksql, id));
  if (!verifyDownloadToken(o, token)) throw err.notFound();
  if (!M.downloadable(o)) throw err.notDownloadable();
  if (M.requiresSafeVerdict(o.uploadPurpose, policy.requireSafeForDownload) && !M.safetyConfirmed(o)) throw err.notDownloadable();
  if (M.accessExpired(o, new Date())) throw err.notDownloadable();
  let content: Buffer | null;
  try { content = await storageGet(o.storageObjectKey); } catch { throw err.unavailable(); }
  if (!content) throw err.notFound();
  return { content, object: o };
}

// ----------------------------------------------------------------- deletion
export async function requestDeletion(i: { caller: Caller; mediaObjectId: string; reason: string; idempotencyKey: string; requestFingerprint: string }) {
  if (!i.mediaObjectId || !i.idempotencyKey || !i.requestFingerprint) throw invalid("DELETION_REQUEST_INVALID", "A deletion request requires an object, key and fingerprint.");
  const c = i.caller;
  const existing = await repo.deletionByIdempotencyKey(ksql, c.service, c.organizationId, i.idempotencyKey);
  if (existing) { if (existing.request_fingerprint !== i.requestFingerprint) throw err.conflict(); return existing; }
  let o = await mapNotFound(repo.getObjectForOwner(ksql, c.service, c.organizationId, i.mediaObjectId));
  const [blocked, blockReason] = M.physicalDeletionBlocked(o, new Date());
  const reqId = newId("mdel");
  let request: any;
  await ksql.begin(async (tx) => {
    try {
      request = await repo.createDeletionRequest(tx, { id: reqId, mediaObjectId: o.id, organizationId: o.organizationId, requestedBy: c.service,
        reason: i.reason, status: blocked ? M.DelReq.Blocked : M.DelReq.Pending, blockReason, idempotencyKey: i.idempotencyKey,
        requestFingerprint: i.requestFingerprint, correlationId: c.correlationId, causationId: c.causationId });
    } catch (e) { if (e instanceof Conflict) throw err.conflict(); throw e; }
    let action = "DELETION_REQUESTED";
    if (blocked) action = "DELETION_BLOCKED";
    else {
      const locked = await repo.lockObject(tx, o.id);
      locked.deletionState = M.Deletion.Pending;
      locked.deletionRequestedAt = new Date();
      o = await repo.updateObject(tx, locked, locked.version);
    }
    await repo.appendHistory(tx, { organizationId: o.organizationId, mediaObjectId: o.id, action, toState: o.deletionState, actorType: "SERVICE",
      actorId: c.service, metadata: { blockReason, reason: i.reason }, correlationId: c.correlationId, causationId: c.causationId });
    await repo.audit(tx, { organizationId: o.organizationId, actorType: "SERVICE", actorId: c.service, action: "media.deletion.requested", resourceId: o.id,
      newValues: { status: blocked ? M.DelReq.Blocked : M.DelReq.Pending, blockReason }, reason: i.reason, requestId: c.requestId, correlationId: c.correlationId });
  });
  if (blocked) return request;
  await executeDeletion(reqId, o.id);
  return repo.latestDeletion(ksql, o.id);
}

async function executeDeletion(requestId: string, objectId: string) {
  const o = await repo.getObject(ksql, objectId);
  let storageErr: unknown = null;
  try { await storageDelete(o.storageObjectKey); } catch (e) { storageErr = e; }
  const now = new Date(), expected = o.version;
  const caller = { correlationId: o.correlationId, causationId: "" };
  await ksql.begin(async (tx) => {
    let status = M.DelReq.Completed as string, eventType = EventTypes.deletionCompleted as string, action = "DELETION_COMPLETED", lastError = "";
    if (storageErr) {
      status = M.DelReq.Failed; eventType = EventTypes.deletionFailed; action = "DELETION_FAILED";
      lastError = String((storageErr as Error).message ?? storageErr).slice(0, 300);
      o.deletionState = M.Deletion.Failed; o.deletionFailureCode = "STORAGE_DELETE_FAILED";
    } else { o.deletionState = M.Deletion.Deleted; o.deletedAt = now; o.deletionFailureCode = ""; }
    const u = await repo.updateObject(tx, o, expected);
    await repo.setDeletionStatus(tx, requestId, status, "", lastError);
    await repo.appendHistory(tx, { organizationId: u.organizationId, mediaObjectId: u.id, action, toState: u.deletionState, actorType: "SERVICE",
      actorId: "media-file-service", correlationId: u.correlationId });
    await repo.audit(tx, { organizationId: u.organizationId, actorType: "SERVICE", actorId: "media-file-service", action: `media.deletion.${status.toLowerCase()}`,
      resourceId: u.id, newValues: { deletionState: u.deletionState }, correlationId: u.correlationId });
    await publish(tx, eventType, u, caller);
    await publish(tx, EventTypes.assetStatusChanged, u, caller);
  });
}

export async function deletionStatus(caller: Caller, id: string) {
  const o = await getObject(caller, id);
  return { object: o, request: await repo.latestDeletion(ksql, id) };
}

export async function setRetention(caller: Caller, id: string, retentionClass: string, until: Date | null, legalHold: boolean | null) {
  const o = await getObject(caller, id);
  const expected = o.version;
  if (retentionClass) o.retentionClass = retentionClass.toUpperCase();
  if (until) o.retentionUntil = until;
  if (legalHold !== null) o.legalHold = legalHold;
  let updated!: M.MediaObject;
  await ksql.begin(async (tx) => {
    updated = await repo.updateObject(tx, o, expected);
    await repo.audit(tx, { organizationId: o.organizationId, actorType: "SERVICE", actorId: caller.service, action: "media.retention.updated", resourceId: o.id,
      newValues: { retentionClass: updated.retentionClass, legalHold: updated.legalHold }, requestId: caller.requestId, correlationId: caller.correlationId });
  });
  return updated;
}

export async function revokeEvidence(caller: Caller, id: string, expectedVersion: number, reasonRaw: string) {
  const reason = reasonRaw.trim();
  if (!reason) throw invalid("REASON_REQUIRED", "A revocation reason is required.");
  if (expectedVersion <= 0) throw invalid("VERSION_REQUIRED", "The expected version is required.");
  const current = await getObject(caller, id);
  if (M.effectiveStatus(current) === "REVOKED") return current;
  if (M.effectiveStatus(current) === "DELETED") throw err.conflict();
  const revoked = await repo.revokeObject(ksql, current.id, expectedVersion, reason); // VersionMismatch propagates
  return loadBindings(revoked);
}

export async function validateEvidence(caller: Caller, e: { mediaObjectId: string; ownerService: string; ownerType: string; ownerRef: string;
  purposes: string[]; bindingType: string; bindingId: string }) {
  const id = e.mediaObjectId.trim();
  if (!id) throw invalid("OBJECT_REQUIRED", "A media object id is required.");
  if (!caller.organizationId && !e.bindingId.trim() && !e.ownerRef.trim()) {
    throw invalid("CONTEXT_REQUIRED", "Name the organization, binding or owner the file is expected to belong to.");
  }
  const verdict = { mediaObjectId: id, usable: false, status: "", uploadComplete: false, safetyStatus: "", purpose: "", checksumSha256: "", failures: [] as string[], version: 0 };
  let o: M.MediaObject;
  try { o = await repo.getObject(ksql, id); } catch (x) { if (!(x instanceof NotFound)) throw x; verdict.status = "DELETED"; verdict.failures.push("NOT_ACTIVE"); return verdict; }
  if (caller.organizationId && o.organizationId !== caller.organizationId) { verdict.status = "DELETED"; verdict.failures.push("NOT_ACTIVE"); return verdict; }
  await loadBindings(o);
  Object.assign(verdict, { status: M.effectiveStatus(o), uploadComplete: o.uploadStatus === M.Upload.Completed, safetyStatus: o.safetyStatus,
    purpose: o.uploadPurpose, checksumSha256: o.checksumSha256, version: o.version });
  const f = verdict.failures;
  if (verdict.status !== "ACTIVE") f.push("NOT_ACTIVE");
  if (!verdict.uploadComplete) f.push("UPLOAD_INCOMPLETE");
  if (o.safetyStatus !== M.Safety.Safe) f.push("NOT_SAFE");
  if (e.ownerService.trim() && e.ownerService.trim() !== o.ownerService) f.push("WRONG_OWNER");
  if (e.ownerType.trim() && e.ownerType.trim().toUpperCase() !== o.ownerType) f.push("WRONG_OWNER");
  if (e.ownerRef.trim() && e.ownerRef.trim() !== o.ownerReference) f.push("WRONG_OWNER");
  if (e.purposes.length && !e.purposes.some((p) => p.trim().toUpperCase() === o.uploadPurpose)) f.push("WRONG_PURPOSE");
  const bt = e.bindingType.trim().toUpperCase(), bi = e.bindingId.trim();
  if ((bt || bi) && !M.boundTo(o, bt, bi)) f.push("WRONG_BINDING");
  verdict.failures = [...new Set(f)];
  verdict.usable = verdict.failures.length === 0;
  return verdict;
}

export { VersionMismatch };
