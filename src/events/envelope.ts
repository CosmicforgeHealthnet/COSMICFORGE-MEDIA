/** Media event envelope — field-for-field the KarryGo media-file-service envelope. */
import { randomUUID } from "node:crypto";

export const PRODUCER = "media-file-service";
export const AGGREGATE_MEDIA_OBJECT = "MEDIA_OBJECT";
export const EventTypes = {
  uploadCompleted: "media.upload_completed.v1",
  validationPassed: "media.validation_passed.v1",
  validationFailed: "media.validation_failed.v1",
  scanCompleted: "media.scan_completed.v1",
  unsafeDetected: "media.unsafe_detected.v1",
  quarantined: "media.quarantined.v1",
  deletionCompleted: "media.deletion_completed.v1",
  deletionFailed: "media.deletion_failed.v1",
  reconciliationRequired: "media.reconciliation_required.v1",
  assetStatusChanged: "media.asset.status_changed.v1",
} as const;

export type Envelope = {
  eventId: string; eventType: string; schemaVersion: number; aggregateType: string; aggregateId: string;
  aggregateVersion: number; organizationId?: string; correlationId: string; causationId?: string;
  occurredAt: string; producer: string; payload: unknown;
};

export function newEnvelope(a: {
  eventType: string; aggregateId: string; aggregateVersion: number; organizationId: string;
  correlationId: string; causationId?: string; payload: unknown; schemaVersion?: number;
}): Envelope {
  if (!a.eventType || !a.aggregateId) throw new Error("events: event type and aggregate identity are required");
  if (a.aggregateVersion < 1) throw new Error("events: aggregate version must be positive");
  if (!a.organizationId) throw new Error("events: organization id is required");
  return {
    eventId: `mevt_${randomUUID().replace(/-/g, "")}`,
    eventType: a.eventType, schemaVersion: a.schemaVersion ?? 1,
    aggregateType: AGGREGATE_MEDIA_OBJECT, aggregateId: a.aggregateId, aggregateVersion: a.aggregateVersion,
    organizationId: a.organizationId, correlationId: a.correlationId,
    ...(a.causationId ? { causationId: a.causationId } : {}),
    occurredAt: new Date().toISOString(), producer: PRODUCER, payload: a.payload,
  };
}
