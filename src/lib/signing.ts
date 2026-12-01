import { createHmac, timingSafeEqual } from "node:crypto";

/** Canonical string = path + sorted query (excluding sig) */
function canonical(path: string, params: Record<string, string>): string {
  const q = Object.keys(params).filter((k) => k !== "sig" && k !== "download").sort().map((k) => `${k}=${params[k]}`).join("&");
  return `${path}?${q}`;
}

export function sign(secret: string, path: string, params: Record<string, string>): string {
  return createHmac("sha256", secret).update(canonical(path, params)).digest("base64url");
}

export function signUrl(secret: string, path: string, params: Record<string, string>, expiresInSec: number, now = Date.now()) {
  const p = { ...params, exp: String(Math.floor(now / 1000) + expiresInSec) };
  const sig = sign(secret, path, p);
  return `${path}?${new URLSearchParams({ ...p, sig }).toString()}`;
}

export function verify(secret: string, path: string, params: Record<string, string>, now = Date.now()): boolean {
  const { sig, exp } = params;
  if (!sig || !exp || Number(exp) * 1000 < now) return false;
  const expected = Buffer.from(sign(secret, path, params));
  const got = Buffer.from(sig);
  return expected.length === got.length && timingSafeEqual(expected, got);
}
