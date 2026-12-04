/** Port of media-file-service internal/features/mediaobjects/models (models.go + case_vocabulary.go). */
import { readFileSync } from "node:fs";
import { join } from "node:path";

const vocab = JSON.parse(readFileSync(join(process.cwd(), "compat/karrygo/case-vocabulary.json"), "utf8")) as { bindingTypes: string[]; purposes: string[] };
const CASE_BINDINGS = new Set(vocab.bindingTypes), CASE_PURPOSES = new Set(vocab.purposes);

export const Upload = { Pending: "PENDING", Authorized: "AUTHORIZED", Uploading: "UPLOADING", Completed: "COMPLETED", Failed: "FAILED", Expired: "EXPIRED" } as const;
export const Safety = { Pending: "PENDING", Safe: "SAFE", Unsafe: "UNSAFE", Quarantined: "QUARANTINED", Unknown: "UNKNOWN" } as const;
export const Deletion = { Active: "ACTIVE", Pending: "DELETION_PENDING", Deleted: "DELETED", Unknown: "DELETION_UNKNOWN", Failed: "DELETION_FAILED" } as const;
export const Sig = { Pending: "PENDING", Passed: "PASSED", Failed: "FAILED" } as const;
export const Auth = { Issued: "ISSUED", Consumed: "CONSUMED", Expired: "EXPIRED" } as const;
export const DelReq = { Pending: "PENDING", Completed: "COMPLETED", Blocked: "BLOCKED", Failed: "FAILED", Unknown: "UNKNOWN" } as const;

const BASE_PURPOSES = new Set([
  "COMPANY_DOCUMENT", "BRANCH_DOCUMENT", "PROVIDER_DOCUMENT", "VEHICLE_DOCUMENT", "INSURANCE_DOCUMENT", "COMPLIANCE_DOCUMENT",
  "PROOF_DOCUMENT", "INCIDENT_ATTACHMENT", "DISPUTE_ATTACHMENT", "APPROVAL_ATTACHMENT", "DATA_EXPORT", "PRODUCT_IMAGE",
  "BRAND_IMAGE", "PASTRY_REFERENCE", "VEHICLE_INSPECTION", "CAPABILITY_EVIDENCE", "READINESS_EVIDENCE", "CARGO_CONDITION",
  "DAMAGE_EVIDENCE", "RECOVERY_TRANSFER", "SAFETY_INCIDENT", "LOADING_EVIDENCE",
]);
const BASE_BINDINGS = new Set(["BOOKING", "MISSION", "ORDER", "ASSET", "PARCEL", "COMPLAINT", "RECOVERY_CASE", "VERIFICATION_CASE"]);

export const caseOnlyPurpose = (p: string) => !!p && CASE_PURPOSES.has(p) && !BASE_PURPOSES.has(p);
export const caseOnlyBindingType = (b: string) => !!b && CASE_BINDINGS.has(b) && !BASE_BINDINGS.has(b);
export const validPurpose = (p: string) => BASE_PURPOSES.has(p) || caseOnlyPurpose(p);
export const validBindingType = (b: string) => BASE_BINDINGS.has(b) || caseOnlyBindingType(b);
export function sensitiveEvidencePurpose(p: string) {
  return caseOnlyPurpose(p) || ["VEHICLE_INSPECTION", "CAPABILITY_EVIDENCE", "CARGO_CONDITION", "DAMAGE_EVIDENCE", "RECOVERY_TRANSFER", "SAFETY_INCIDENT"].includes(p);
}
export function highRiskPurpose(p: string) {
  return sensitiveEvidencePurpose(p) || ["DATA_EXPORT", "PROVIDER_DOCUMENT", "VEHICLE_DOCUMENT", "INSURANCE_DOCUMENT", "COMPLIANCE_DOCUMENT", "COMPANY_DOCUMENT", "BRANCH_DOCUMENT"].includes(p);
}
export const requiresSafeVerdict = (p: string, policy: boolean) => policy || highRiskPurpose(p);
export const validVisibility = (v: string) => v === "PRIVATE" || v === "PUBLIC";
export const requiresPrivateVisibility = (p: string) => ["DATA_EXPORT", "PRODUCT_IMAGE", "BRAND_IMAGE", "PASTRY_REFERENCE"].includes(p) || sensitiveEvidencePurpose(p);
export const validRetentionClass = (v: string) => ["STANDARD", "LEGAL", "EXTENDED", "OPERATIONAL", "COMPLIANCE", "SAFETY", "SUPPORT"].includes(v);
export function defaultRetentionFor(p: string) {
  if (caseOnlyPurpose(p)) return "COMPLIANCE";
  if (p === "SAFETY_INCIDENT" || p === "DAMAGE_EVIDENCE") return "SAFETY";
  if (p === "VEHICLE_INSPECTION" || p === "CAPABILITY_EVIDENCE") return "COMPLIANCE";
  if (["CARGO_CONDITION", "RECOVERY_TRANSFER", "READINESS_EVIDENCE", "LOADING_EVIDENCE"].includes(p)) return "OPERATIONAL";
  if (p === "DISPUTE_ATTACHMENT" || p === "INCIDENT_ATTACHMENT") return "SUPPORT";
  return "STANDARD";
}

export type Binding = { bindingType: string; bindingId: string };

export type MediaObject = {
  id: string; organizationId: string; ownerService: string; ownerType: string; ownerReference: string; uploadPurpose: string;
  visibility: string; fileName: string; declaredMime: string; detectedMime: string; sizeBytes: number; checksumSha256: string;
  signatureValidation: string; capturedAt: Date | null; sourceTimestamp: Date | null; captureMethod: string; deviceReference: string;
  actorReference: string; originalMimeType: string; originalSizeBytes: number; integrityHash: string; uploadStatus: string;
  safetyStatus: string; safetyReason: string; scannedAt: Date | null; validationFailureCode: string; storageBucket: string;
  storageObjectKey: string; deletionState: string; deletionRequestedAt: Date | null; deletedAt: Date | null; deletionFailureCode: string;
  retentionClass: string; retentionUntil: Date | null; legalHold: boolean; bindingType: string; bindingId: string;
  evidenceState: string; revokedAt: Date | null; revocationReason: string; version: number; correlationId: string; causationId: string;
  createdAt: Date; updatedAt: Date; secondaryBindings: Binding[];
};

export function downloadable(o: MediaObject) {
  if (o.evidenceState === "REVOKED" || o.uploadStatus !== Upload.Completed || o.deletionState !== Deletion.Active) return false;
  return o.safetyStatus !== Safety.Unsafe && o.safetyStatus !== Safety.Quarantined;
}
export const accessExpired = (o: MediaObject, now: Date) => o.uploadPurpose === "DATA_EXPORT" && !!o.retentionUntil && !(o.retentionUntil > now);
export const safetyConfirmed = (o: MediaObject) => o.safetyStatus === Safety.Safe;
export function physicalDeletionBlocked(o: MediaObject, now: Date): [boolean, string] {
  if (o.legalHold) return [true, "LEGAL_HOLD"];
  if (o.retentionUntil && o.retentionUntil > now) return [true, "RETENTION_ACTIVE"];
  return [false, ""];
}
export function effectiveStatus(o: MediaObject | null) {
  if (!o) return "DELETED";
  if (o.deletionState && o.deletionState !== "ACTIVE") return "DELETED";
  if (o.evidenceState === "REVOKED") return "REVOKED";
  return "ACTIVE";
}
export function boundTo(o: MediaObject, type: string, id: string) {
  if (!type || !id) return false;
  if (o.bindingType === type && o.bindingId === id) return true;
  return o.secondaryBindings.some((b) => b.bindingType === type && b.bindingId === id);
}
