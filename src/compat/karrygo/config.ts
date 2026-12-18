/** KarryGo compatibility config. Env names match the old media-file-service so its media.env can be reused. */
import { z } from "zod";
import { parseSecrets } from "../../auth/serviceAuth.js";
import { parseEncryptionKeys } from "../../security/crypto.js";

const b = z.enum(["true", "false", "1", "0"]).transform((v) => v === "true" || v === "1");

const schema = z.object({
  KARRYGO_COMPAT_ENABLED: b.default(false),
  KARRYGO_PUBLIC_BASE_URL: z.string().url().optional(), // absolute base for profile-photo links, e.g. https://media.cosmicforgegroup.cloud/api/v1/media-files
  MEDIA_FILE_SERVICE_TOKENS: z.string().default(""),
  PARTNER_JWT_SECRET: z.string().default(""),
  MEDIA_FILE_MAX_UPLOAD_BYTES: z.coerce.number().int().positive().default(25 * 1024 * 1024),
  MEDIA_LEGACY_PUBLIC_SENSITIVE_DOWNLOAD_ENABLED: b.default(false),
  MEDIA_FILE_SERVICE_SECRETS: z.string().default(""),
  MEDIA_FILE_PRIVATE_API_ENABLED: b.default(false),
  MEDIA_FILE_PRIVATE_ALLOWED_CALLERS: z.string().default("fleet-partner-service"),
  // Services that review onboarding documents (driver licences, IDs, vehicle
  // and business papers) uploaded by other services. Read-only, document_file
  // purpose only. Empty (the default) keeps owner-only access.
  MEDIA_FILE_DOCUMENT_REVIEWERS: z.string().default(""),
  MEDIA_FILE_DOWNLOAD_SIGNING_SECRET: z.string().default(""),
  CFMEDIA_ENCRYPTION_KEYS: z.string().default(""),
  CFMEDIA_SCANNER_ADDRESS: z.string().default(""), // host:port of clamd
  CFMEDIA_SCANNER_TIMEOUT_SECONDS: z.coerce.number().positive().default(30),
});

export type KarrygoConfig = ReturnType<typeof loadKarrygoConfig>;

/** "name=token,name2=token2" (same parser shape as the Go service). */
function parseTokens(raw: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const [k, v] of parseSecrets(raw)) m.set(k, v.toString());
  return m;
}

export function loadKarrygoConfig(env = process.env) {
  const c = schema.parse(env);
  const [scanHost, scanPort] = c.CFMEDIA_SCANNER_ADDRESS.split(":");
  return {
    enabled: c.KARRYGO_COMPAT_ENABLED,
    publicBaseUrl: c.KARRYGO_PUBLIC_BASE_URL?.replace(/\/$/, ""),
    serviceTokens: parseTokens(c.MEDIA_FILE_SERVICE_TOKENS),
    partnerJwtSecret: c.PARTNER_JWT_SECRET,
    maxUploadBytes: c.MEDIA_FILE_MAX_UPLOAD_BYTES,
    publicSensitiveDownload: c.MEDIA_LEGACY_PUBLIC_SENSITIVE_DOWNLOAD_ENABLED,
    serviceSecrets: parseSecrets(c.MEDIA_FILE_SERVICE_SECRETS),
    privateApiEnabled: c.MEDIA_FILE_PRIVATE_API_ENABLED,
    privateAllowedCallers: new Set(c.MEDIA_FILE_PRIVATE_ALLOWED_CALLERS.split(",").map((s) => s.trim()).filter(Boolean)),
    documentReviewers: new Set(c.MEDIA_FILE_DOCUMENT_REVIEWERS.split(",").map((s) => s.trim()).filter(Boolean)),
    downloadSigningSecret: c.MEDIA_FILE_DOWNLOAD_SIGNING_SECRET,
    encryptionKeys: parseEncryptionKeys(c.CFMEDIA_ENCRYPTION_KEYS),
    scanner: scanHost && scanPort ? { host: scanHost, port: Number(scanPort), timeoutMs: c.CFMEDIA_SCANNER_TIMEOUT_SECONDS * 1000 } : undefined,
  };
}

const policySchema = z.object({
  MEDIA_FILE_PRIVATE_MAX_UPLOAD_BYTES: z.coerce.number().int().default(25 * 1024 * 1024),
  MEDIA_FILE_PRIVATE_ALLOWED_MIME_TYPES: z.string().default("application/pdf,image/jpeg,image/png,image/webp,text/csv,application/x-ndjson"),
  MEDIA_FILE_UPLOAD_AUTHORIZATION_TTL_SECONDS: z.coerce.number().int().min(0).default(15 * 60),
  MEDIA_FILE_PRIVATE_DOWNLOAD_TTL_SECONDS: z.coerce.number().int().min(0).default(5 * 60),
  MEDIA_FILE_PROHIBIT_EXECUTABLE_CONTENT: b.default(true),
  MEDIA_FILE_REQUIRE_SAFE_FOR_DOWNLOAD: b.default(false),
  MEDIA_FILE_DEFAULT_RETENTION_SECONDS: z.coerce.number().int().min(0).default(0),
  MEDIA_FILE_DATA_EXPORT_MAX_BYTES: z.coerce.number().int().default(20 * 1024 * 1024),
  MEDIA_FILE_WORKERS_ENABLED: b.default(false),
  MEDIA_FILE_WORKER_INTERVAL_SECONDS: z.coerce.number().int().positive().default(60),
  MEDIA_FILE_WORKER_LEASE_SECONDS: z.coerce.number().int().positive().default(120),
  MEDIA_FILE_WORKER_BATCH_SIZE: z.coerce.number().int().positive().default(100),
  MEDIA_FILE_OUTBOX_ENABLED: b.default(false),
  MEDIA_FILE_OUTBOX_TARGET_URL: z.string().default(""),
  MEDIA_FILE_OUTBOX_PATH: z.string().default(""),
  MEDIA_FILE_OUTBOX_SECRET: z.string().default(""),
  MEDIA_FILE_OUTBOX_BATCH_SIZE: z.coerce.number().int().positive().default(50),
  MEDIA_FILE_OUTBOX_INTERVAL_SECONDS: z.coerce.number().int().positive().default(5),
  MEDIA_FILE_OUTBOX_LEASE_SECONDS: z.coerce.number().int().positive().default(30),
  MEDIA_FILE_OUTBOX_MAX_ATTEMPTS: z.coerce.number().int().positive().default(10),
  MEDIA_FILE_HTTP_REQUEST_TIMEOUT_SECONDS: z.coerce.number().positive().default(10),
});

/** Same normalisation as usecases.Policy.normalized(). */
export function loadPrivatePolicy(env = process.env) {
  const c = policySchema.parse(env);
  const maxSize = c.MEDIA_FILE_PRIVATE_MAX_UPLOAD_BYTES > 0 ? c.MEDIA_FILE_PRIVATE_MAX_UPLOAD_BYTES : 25 * 1024 * 1024;
  let exportMax = c.MEDIA_FILE_DATA_EXPORT_MAX_BYTES > 0 ? c.MEDIA_FILE_DATA_EXPORT_MAX_BYTES : 20 * 1024 * 1024;
  if (exportMax > maxSize) exportMax = maxSize;
  const mimes = c.MEDIA_FILE_PRIVATE_ALLOWED_MIME_TYPES.split(",").map((s) => s.trim()).filter(Boolean);
  return {
    maxSizeBytes: maxSize,
    rawMaxUploadBytes: c.MEDIA_FILE_PRIVATE_MAX_UPLOAD_BYTES,
    allowedMimeTypes: mimes.length ? mimes : ["application/pdf", "image/jpeg", "image/png", "image/webp"],
    uploadAuthorizationTtlMs: (c.MEDIA_FILE_UPLOAD_AUTHORIZATION_TTL_SECONDS || 15 * 60) * 1000,
    downloadTtlMs: (c.MEDIA_FILE_PRIVATE_DOWNLOAD_TTL_SECONDS || 5 * 60) * 1000,
    prohibitExecutableContent: c.MEDIA_FILE_PROHIBIT_EXECUTABLE_CONTENT,
    requireSafeForDownload: c.MEDIA_FILE_REQUIRE_SAFE_FOR_DOWNLOAD,
    defaultRetentionMs: c.MEDIA_FILE_DEFAULT_RETENTION_SECONDS * 1000,
    dataExportMaxBytes: exportMax,
    workers: { enabled: c.MEDIA_FILE_WORKERS_ENABLED, intervalMs: c.MEDIA_FILE_WORKER_INTERVAL_SECONDS * 1000, leaseSeconds: c.MEDIA_FILE_WORKER_LEASE_SECONDS, batch: c.MEDIA_FILE_WORKER_BATCH_SIZE },
    outbox: {
      enabled: c.MEDIA_FILE_OUTBOX_ENABLED, targetUrl: c.MEDIA_FILE_OUTBOX_TARGET_URL.replace(/\/+$/, ""),
      path: c.MEDIA_FILE_OUTBOX_PATH || "/internal/fleet-partner/v1/documents/media-events", secret: c.MEDIA_FILE_OUTBOX_SECRET,
      batch: c.MEDIA_FILE_OUTBOX_BATCH_SIZE, intervalMs: c.MEDIA_FILE_OUTBOX_INTERVAL_SECONDS * 1000,
      leaseSeconds: c.MEDIA_FILE_OUTBOX_LEASE_SECONDS, maxAttempts: c.MEDIA_FILE_OUTBOX_MAX_ATTEMPTS,
      timeoutMs: c.MEDIA_FILE_HTTP_REQUEST_TIMEOUT_SECONDS * 1000,
    },
  };
}
export type PrivatePolicy = ReturnType<typeof loadPrivatePolicy>;
