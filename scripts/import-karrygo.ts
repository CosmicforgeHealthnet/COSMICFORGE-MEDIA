/**
 * Imports the cfmedia-export bundle (tools/karrygo-export) into CF Media's R2 under karrygo/<key>.
 * For every entry: re-verify the sealed blob decrypts (with CF Media's key ring) to the recorded SHA-256,
 * upload it, read it back from R2 and verify again. Idempotent: re-running re-uploads identical bytes.
 * Usage (inside the cfmedia-app container): EXPORT_DIR=/export node dist/scripts/import-karrygo.js [--dry-run]
 */
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { KeyRing, parseEncryptionKeys } from "../src/security/crypto.js";
import { putObject, getObjectBuffer } from "../src/storage/r2.js";
import { KARRYGO_PREFIX } from "../src/compat/karrygo/storage.js";
import { detect } from "../src/compat/karrygo/validation.js";

const dir = process.env.EXPORT_DIR ?? "/export";
const dry = process.argv.includes("--dry-run");
const ring = new KeyRing(parseEncryptionKeys(process.env.CFMEDIA_ENCRYPTION_KEYS));
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
if (manifest.dryRun) throw new Error("manifest is from a dry run; re-export with DRY_RUN=false");
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const plaintextOf = (e: any, stored: Buffer) => (e.sealed ? ring.open(e.key, stored).plaintext : stored);

const results: Record<string, number> = {};
const problems: string[] = [];
for (const e of manifest.entries as any[]) {
  const tag = (s: string) => { results[`${e.kind}:${s}`] = (results[`${e.kind}:${s}`] ?? 0) + 1; if (s !== "IMPORTED" && s !== "VERIFIED") problems.push(`${e.kind} ${e.id} ${s}`); };
  if (e.status !== "OK" || !e.blob) { tag(`SKIPPED_${e.status}`); continue; }
  const path = join(dir, e.blob);
  if (!existsSync(path)) { tag("BLOB_MISSING"); continue; }
  const stored = readFileSync(path);
  let pt: Buffer;
  try { pt = plaintextOf(e, stored); } catch { tag("DECRYPT_FAILED"); continue; }
  if (pt.length !== e.size || sha(pt) !== String(e.sha256).toLowerCase()) { tag("CHECKSUM_MISMATCH"); continue; }
  if (dry) { tag("VERIFIED"); continue; }
  const contentType = e.sealed ? "application/octet-stream" : (detect(pt.subarray(0, 512)).detectedMime || "application/octet-stream");
  await putObject(KARRYGO_PREFIX + e.key, stored, { contentType });
  const back = await getObjectBuffer(KARRYGO_PREFIX + e.key);
  if (!back || sha(back) !== sha(stored) || sha(plaintextOf(e, back)) !== String(e.sha256).toLowerCase()) { tag("READBACK_MISMATCH"); continue; }
  tag("IMPORTED");
}
console.log(JSON.stringify({ dryRun: dry, results, problems }, null, 2));
process.exit(problems.length ? 1 : 0);
