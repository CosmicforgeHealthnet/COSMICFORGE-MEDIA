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
    downloadSigningSecret: c.MEDIA_FILE_DOWNLOAD_SIGNING_SECRET,
    encryptionKeys: parseEncryptionKeys(c.CFMEDIA_ENCRYPTION_KEYS),
    scanner: scanHost && scanPort ? { host: scanHost, port: Number(scanPort), timeoutMs: c.CFMEDIA_SCANNER_TIMEOUT_SECONDS * 1000 } : undefined,
  };
}
