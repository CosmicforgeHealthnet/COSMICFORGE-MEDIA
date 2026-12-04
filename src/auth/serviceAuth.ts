/**
 * Service-to-service HMAC authentication, signature version 2.
 * Byte-compatible with KarryGo shared/go/serviceauth/serviceauth.go:
 *   hex(HMAC-SHA256(secret, join("\n", "2", service, UPPER(method), requestURI, unixTs, nonce, hex(sha256(body)))))
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const H = {
  service: "x-service-name", timestamp: "x-service-timestamp", signature: "x-service-signature",
  nonce: "x-service-nonce", version: "x-service-signature-version",
} as const;
export const SIGNATURE_VERSION = "2";

export type Secrets = Map<string, Buffer>;

/** "name=secret,name2:secret2" */
export function parseSecrets(value: string | undefined): Secrets {
  const out: Secrets = new Map();
  for (let part of (value ?? "").split(",")) {
    part = part.trim();
    if (!part) continue;
    let i = part.indexOf("=");
    if (i < 0) i = part.indexOf(":");
    if (i < 0) continue;
    const name = part.slice(0, i).trim(), secret = part.slice(i + 1).trim();
    if (name && secret) out.set(name, Buffer.from(secret));
  }
  return out;
}

export function signatureFor(version: string, service: string, method: string, requestURI: string,
  timestamp: string, nonce: string, body: Buffer, secret: Buffer): string {
  const canonical = [version, service, method.toUpperCase(), requestURI, timestamp, nonce,
    createHash("sha256").update(body).digest("hex")].join("\n");
  return createHmac("sha256", secret).update(canonical).digest("hex");
}

export function signHeaders(service: string, secret: Buffer, method: string, requestURI: string, body: Buffer,
  now = Date.now(), nonce = randomBytes(16).toString("hex")): Record<string, string> {
  const ts = String(Math.floor(now / 1000));
  return {
    "X-Service-Name": service, "X-Service-Timestamp": ts, "X-Service-Nonce": nonce,
    "X-Service-Signature-Version": SIGNATURE_VERSION,
    "X-Service-Signature": signatureFor(SIGNATURE_VERSION, service, method, requestURI, ts, nonce, body, secret),
  };
}

export type AuthFailure = { status: 401 | 403; code: string; message: string };
export type Verified = { service: string; nonce: string };

/** Verify a request. `headers` lower-cased, `requestURI` = path + "?" + raw query exactly as sent. */
export function verifyRequest(secrets: Secrets, headers: Record<string, string | string[] | undefined>,
  method: string, requestURI: string, body: Buffer, maxSkewMs = 5 * 60_000, now = Date.now()): Verified | AuthFailure {
  const h = (k: string) => { const v = headers[k]; return (Array.isArray(v) ? v[0] : v) ?? ""; };
  const service = h(H.service), ts = h(H.timestamp), sig = h(H.signature), nonce = h(H.nonce).trim(), ver = h(H.version);
  if (!service || !ts || !sig || !nonce || ver !== SIGNATURE_VERSION) {
    return { status: 401, code: "service_authentication_required", message: "Service authentication is required." };
  }
  const secret = secrets.get(service);
  if (!secret?.length) return { status: 403, code: "caller_not_allowed", message: "Service is not allowed to call this endpoint." };
  if (!/^-?\d+$/.test(ts)) return { status: 401, code: "service_authentication_invalid", message: "Service authentication is invalid." };
  const signedAt = Number(ts) * 1000;
  if (signedAt < now - maxSkewMs || signedAt > now + maxSkewMs) {
    return { status: 401, code: "service_authentication_expired", message: "Service authentication has expired." };
  }
  const expected = Buffer.from(signatureFor(ver, service, method, requestURI, ts, nonce, body, secret));
  const got = Buffer.from(sig);
  if (expected.length !== got.length || !timingSafeEqual(expected, got)) {
    return { status: 401, code: "service_authentication_invalid", message: "Service authentication is invalid." };
  }
  return { service, nonce };
}

export const isFailure = (v: Verified | AuthFailure): v is AuthFailure => "status" in v;
