/** Port of mediaobjects/repositories/objects.go + platform/audit + events/outbox Append. Same SQL, same tables. */
import { randomUUID } from "node:crypto";
import type postgres from "postgres";
import { ksql } from "./db.js";
import type { Binding, MediaObject } from "./models.js";
import { newEnvelope } from "../../events/envelope.js";

export type Q = postgres.Sql | postgres.TransactionSql;
export class NotFound extends Error {}
export class Conflict extends Error {}
export class VersionMismatch extends Error {}

export const newId = (prefix: string) => `${prefix}_${randomUUID().replace(/-/g, "")}`;
const isUnique = (e: any) => e?.code === "23505";

const OBJ_COLS = `id, organization_id, owner_service, owner_type, owner_reference, upload_purpose,
  visibility, file_name, declared_mime, detected_mime, size_bytes, checksum_sha256, signature_validation,
  captured_at, source_timestamp, capture_method, device_reference, actor_reference,
  original_mime_type, original_size_bytes, integrity_hash,
  upload_status, safety_status, safety_reason, scanned_at, validation_failure_code,
  storage_bucket, storage_object_key, deletion_state, deletion_requested_at, deleted_at,
  deletion_failure_code, retention_class, retention_until, legal_hold,
  binding_type, binding_id, evidence_state, revoked_at, revocation_reason, version,
  correlation_id, causation_id, created_at, updated_at`;

const s = (v: unknown) => (v == null ? "" : String(v));
const d = (v: unknown) => (v == null ? null : new Date(v as any));
function toObject(r: any): MediaObject {
  return {
    id: r.id, organizationId: s(r.organization_id), ownerService: s(r.owner_service), ownerType: s(r.owner_type),
    ownerReference: s(r.owner_reference), uploadPurpose: s(r.upload_purpose), visibility: s(r.visibility), fileName: s(r.file_name),
    declaredMime: s(r.declared_mime), detectedMime: s(r.detected_mime), sizeBytes: Number(r.size_bytes ?? 0),
    checksumSha256: s(r.checksum_sha256), signatureValidation: s(r.signature_validation), capturedAt: d(r.captured_at),
    sourceTimestamp: d(r.source_timestamp), captureMethod: s(r.capture_method), deviceReference: s(r.device_reference),
    actorReference: s(r.actor_reference), originalMimeType: s(r.original_mime_type), originalSizeBytes: Number(r.original_size_bytes ?? 0),
    integrityHash: s(r.integrity_hash), uploadStatus: s(r.upload_status), safetyStatus: s(r.safety_status), safetyReason: s(r.safety_reason),
    scannedAt: d(r.scanned_at), validationFailureCode: s(r.validation_failure_code), storageBucket: s(r.storage_bucket),
    storageObjectKey: s(r.storage_object_key), deletionState: s(r.deletion_state), deletionRequestedAt: d(r.deletion_requested_at),
    deletedAt: d(r.deleted_at), deletionFailureCode: s(r.deletion_failure_code), retentionClass: s(r.retention_class),
    retentionUntil: d(r.retention_until), legalHold: !!r.legal_hold, bindingType: s(r.binding_type), bindingId: s(r.binding_id),
    evidenceState: s(r.evidence_state), revokedAt: d(r.revoked_at), revocationReason: s(r.revocation_reason),
    version: Number(r.version), correlationId: s(r.correlation_id), causationId: s(r.causation_id),
    createdAt: new Date(r.created_at), updatedAt: new Date(r.updated_at), secondaryBindings: [],
  };
}
const one = (rows: any[]) => { if (!rows.length) throw new NotFound(); return toObject(rows[0]); };

export const repo = {
  async createObject(q: Q, o: Partial<MediaObject> & { id: string }) {
    try {
      return one(await q.unsafe(`INSERT INTO media_objects (id, organization_id, owner_service, owner_type, owner_reference, upload_purpose,
          visibility, file_name, declared_mime, upload_status, safety_status, storage_bucket, storage_object_key,
          retention_class, retention_until, correlation_id, causation_id, binding_type, binding_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING ${OBJ_COLS}`,
        [o.id, o.organizationId, o.ownerService, o.ownerType, o.ownerReference, o.uploadPurpose, o.visibility, o.fileName ?? "",
          o.declaredMime ?? "", o.uploadStatus, o.safetyStatus, o.storageBucket, o.storageObjectKey, o.retentionClass,
          o.retentionUntil ?? null, o.correlationId ?? "", o.causationId ?? "", o.bindingType ?? "", o.bindingId ?? ""] as any[]));
    } catch (e) { if (isUnique(e)) throw new Conflict(); throw e; }
  },
  getObject: async (q: Q, id: string) => one(await q.unsafe(`SELECT ${OBJ_COLS} FROM media_objects WHERE id = $1`, [id])),
  lockObject: async (q: Q, id: string) => one(await q.unsafe(`SELECT ${OBJ_COLS} FROM media_objects WHERE id = $1 FOR UPDATE`, [id])),
  getObjectForOwner: async (q: Q, service: string, org: string, id: string) =>
    one(await q.unsafe(`SELECT ${OBJ_COLS} FROM media_objects WHERE id = $1 AND owner_service = $2 AND organization_id = $3`, [id, service, org])),
  async updateObject(q: Q, o: MediaObject, expectedVersion: number): Promise<MediaObject> {
    const rows = await q.unsafe(`UPDATE media_objects SET detected_mime=$1, size_bytes=$2, checksum_sha256=$3, signature_validation=$4,
        captured_at=$5, source_timestamp=$6, capture_method=$7, device_reference=$8, actor_reference=$9, original_mime_type=$10,
        original_size_bytes=$11, integrity_hash=$12, upload_status=$13, safety_status=$14, safety_reason=$15, scanned_at=$16,
        validation_failure_code=$17, deletion_state=$18, deletion_requested_at=$19, deleted_at=$20, deletion_failure_code=$21,
        retention_class=$22, retention_until=$23, legal_hold=$24, version = version + 1, updated_at = now()
      WHERE id = $25 AND version = $26 RETURNING ${OBJ_COLS}`,
      [o.detectedMime, o.sizeBytes, o.checksumSha256, o.signatureValidation, o.capturedAt, o.sourceTimestamp, o.captureMethod,
        o.deviceReference, o.actorReference, o.originalMimeType, o.originalSizeBytes, o.integrityHash, o.uploadStatus, o.safetyStatus,
        o.safetyReason, o.scannedAt, o.validationFailureCode, o.deletionState, o.deletionRequestedAt, o.deletedAt, o.deletionFailureCode,
        o.retentionClass, o.retentionUntil, o.legalHold, o.id, expectedVersion] as any[]);
    if (!rows.length) throw new VersionMismatch();
    const u = toObject(rows[0]); u.secondaryBindings = o.secondaryBindings; return u;
  },
  async revokeObject(q: Q, id: string, expectedVersion: number, reason: string) {
    const rows = await q.unsafe(`UPDATE media_objects SET evidence_state='REVOKED', revoked_at=now(), revocation_reason=$3,
      version = version + 1, updated_at = now() WHERE id=$1 AND version=$2 AND evidence_state='ACTIVE' RETURNING ${OBJ_COLS}`, [id, expectedVersion, reason]);
    if (!rows.length) throw new VersionMismatch();
    return toObject(rows[0]);
  },
  async addSecondaryBindings(q: Q, objectId: string, bindings: Binding[]) {
    for (const b of bindings) await q`INSERT INTO media_object_secondary_bindings (media_object_id, binding_type, binding_id)
      VALUES (${objectId}, ${b.bindingType}, ${b.bindingId}) ON CONFLICT (media_object_id, binding_type, binding_id) DO NOTHING`;
  },
  async secondaryBindings(q: Q, objectId: string): Promise<Binding[]> {
    const rows = await q`SELECT binding_type, binding_id FROM media_object_secondary_bindings WHERE media_object_id = ${objectId} ORDER BY binding_type, binding_id`;
    return rows.map((r) => ({ bindingType: r.binding_type, bindingId: r.binding_id }));
  },

  // ---- authorizations
  async createAuthorization(q: Q, a: Record<string, any>) {
    try {
      await q`INSERT INTO media_upload_authorizations (id, media_object_id, organization_id, caller_service, owner_service, owner_type,
          owner_reference, document_category, upload_purpose, visibility, file_name, allowed_mime_types, max_size_bytes, upload_token_hash,
          state, expires_at, idempotency_key, request_fingerprint, correlation_id, causation_id, payload_version)
        VALUES (${a.id}, ${a.mediaObjectId}, ${a.organizationId}, ${a.callerService}, ${a.ownerService}, ${a.ownerType}, ${a.ownerReference},
          ${a.documentCategory}, ${a.uploadPurpose}, ${a.visibility}, ${a.fileName}, ${a.allowedMimeTypes as string[]}::text[], ${a.maxSizeBytes},
          ${a.uploadTokenHash}, ${a.state}, ${a.expiresAt}, ${a.idempotencyKey}, ${a.requestFingerprint}, ${a.correlationId}, ${a.causationId}, ${a.payloadVersion})`;
    } catch (e) { if (isUnique(e)) throw new Conflict(); throw e; }
  },
  authorizationByIdempotencyKey: async (q: Q, service: string, org: string, key: string) =>
    (await q`SELECT * FROM media_upload_authorizations WHERE caller_service=${service} AND organization_id=${org} AND idempotency_key=${key}`)[0] ?? null,
  authorizationById: async (q: Q, id: string) => (await q`SELECT * FROM media_upload_authorizations WHERE id = ${id}`)[0] ?? null,
  lockAuthorization: async (q: Q, id: string) => (await q`SELECT * FROM media_upload_authorizations WHERE id = ${id} FOR UPDATE`)[0] ?? null,

  // ---- history / audit / outbox
  async appendHistory(q: Q, h: { organizationId: string; mediaObjectId: string; action: string; fromState?: string; toState?: string;
    actorType: string; actorId: string; metadata?: Record<string, unknown>; correlationId?: string; causationId?: string }) {
    await q`INSERT INTO media_object_history (id, organization_id, media_object_id, action, from_state, to_state, actor_type, actor_id,
        metadata, correlation_id, causation_id)
      VALUES (${newId("mhis")}, ${h.organizationId}, ${h.mediaObjectId}, ${h.action}, ${h.fromState ?? ""}, ${h.toState ?? ""}, ${h.actorType},
        ${h.actorId}, ${q.json((h.metadata ?? {}) as any)}, ${h.correlationId ?? ""}, ${h.causationId ?? ""})`;
  },
  listHistory: (q: Q, id: string) => q`SELECT action, from_state, to_state, actor_type, actor_id, occurred_at
      FROM media_object_history WHERE media_object_id = ${id} ORDER BY occurred_at DESC, id DESC`,
  async audit(q: Q, e: { organizationId: string; actorType: string; actorId: string; action: string; resourceId: string;
    newValues?: Record<string, unknown>; reason?: string; requestId?: string; correlationId?: string }) {
    const redact = (v?: Record<string, unknown>) => v == null ? null : Object.fromEntries(Object.entries(v).map(([k, x]) =>
      [k, /password|secret|token|authorization|signature|credential|signedurl|signed_url|downloadurl|download_url|url|bearer/i.test(k) ? "[REDACTED]" : x]));
    await q.unsafe(`INSERT INTO media_audit_records (id, organization_id, actor_type, actor_id, action, resource_type, resource_id,
        previous_summary, new_summary, reason, request_id, correlation_id, occurred_at)
      VALUES ($1, NULLIF($2,''), $3, $4, $5, 'media_object', $6, 'null'::jsonb, $7::jsonb, NULLIF($8,''), $9, $10, now())`,
      [newId("maud"), e.organizationId, e.actorType, e.actorId, e.action, e.resourceId, JSON.stringify(redact(e.newValues)),
        e.reason ?? "", e.requestId ?? "", e.correlationId ?? ""] as any[]);
  },
  async appendOutbox(q: Q, env: ReturnType<typeof newEnvelope>) {
    await q`INSERT INTO media_outbox (id, event_type, schema_version, aggregate_type, aggregate_id, aggregate_version, organization_id,
        payload, headers, status, available_at, attempts, created_at)
      VALUES (${env.eventId}, ${env.eventType}, ${env.schemaVersion}, ${env.aggregateType}, ${env.aggregateId}, ${env.aggregateVersion},
        ${env.organizationId ?? ""}, ${q.json(env as any)}, ${q.json({ correlationId: env.correlationId, causationId: env.causationId ?? "", producer: env.producer })},
        'PENDING', now(), 0, now())`;
  },

  // ---- deletion
  async createDeletionRequest(q: Q, r: Record<string, any>) {
    try {
      return (await q`INSERT INTO media_deletion_requests (id, media_object_id, organization_id, requested_by, reason, status, block_reason,
          idempotency_key, request_fingerprint, correlation_id, causation_id)
        VALUES (${r.id}, ${r.mediaObjectId}, ${r.organizationId}, ${r.requestedBy}, ${r.reason}, ${r.status}, ${r.blockReason},
          ${r.idempotencyKey}, ${r.requestFingerprint}, ${r.correlationId}, ${r.causationId}) RETURNING *`)[0];
    } catch (e) { if (isUnique(e)) throw new Conflict(); throw e; }
  },
  deletionByIdempotencyKey: async (q: Q, by: string, org: string, key: string) =>
    (await q`SELECT * FROM media_deletion_requests WHERE requested_by=${by} AND organization_id=${org} AND idempotency_key=${key}`)[0] ?? null,
  latestDeletion: async (q: Q, id: string) =>
    (await q`SELECT * FROM media_deletion_requests WHERE media_object_id = ${id} ORDER BY created_at DESC LIMIT 1`)[0] ?? null,
  async setDeletionStatus(q: Q, id: string, status: string, blockReason: string, lastError: string) {
    await q`UPDATE media_deletion_requests SET status=${status}, block_reason=${blockReason}, last_error_redacted=${lastError},
      attempts = attempts + 1, completed_at = CASE WHEN ${status === "COMPLETED"} THEN now() ELSE completed_at END, updated_at = now() WHERE id=${id}`;
  },

  // ---- nonces / maintenance
  async claimNonce(service: string, nonce: string, fingerprint: string, expiresAt: Date) {
    const r = await ksql`INSERT INTO media_service_request_nonces (service_name, nonce, request_fingerprint, expires_at, created_at)
      VALUES (${service}, ${nonce}, ${fingerprint}, ${expiresAt}, now()) ON CONFLICT DO NOTHING`;
    return r.count > 0;
  },
  async maintenancePass(batch: number) {
    await ksql`UPDATE media_upload_authorizations SET state='EXPIRED', updated_at=now() WHERE id IN
      (SELECT id FROM media_upload_authorizations WHERE state='ISSUED' AND expires_at < now() LIMIT ${batch})`;
    await ksql`UPDATE media_objects SET upload_status='EXPIRED', version=version+1, updated_at=now() WHERE id IN
      (SELECT o.id FROM media_objects o JOIN media_upload_authorizations a ON a.media_object_id=o.id
        WHERE o.upload_status IN ('AUTHORIZED','UPLOADING') AND a.expires_at < now() LIMIT ${batch})`;
    await ksql`DELETE FROM media_service_request_nonces WHERE ctid IN
      (SELECT ctid FROM media_service_request_nonces WHERE expires_at < now() LIMIT ${batch * 10})`;
  },
  async acquireLease(name: string, owner: string, seconds: number) {
    const r = await ksql`INSERT INTO media_worker_leases (worker_name, lease_owner, lease_expires_at, updated_at)
      VALUES (${name}, ${owner}, now() + make_interval(secs => ${seconds}), now())
      ON CONFLICT (worker_name) DO UPDATE SET lease_owner=EXCLUDED.lease_owner, lease_expires_at=EXCLUDED.lease_expires_at, updated_at=now()
      WHERE media_worker_leases.lease_expires_at < now() OR media_worker_leases.lease_owner = ${owner}`;
    return r.count > 0;
  },
};
