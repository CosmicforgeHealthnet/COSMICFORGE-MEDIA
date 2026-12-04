/**
 * Envelope encryption at rest for private objects (AES-256-GCM).
 *
 * Wire-compatible with KarryGo media-file-service
 * (internal/features/uploads/clients/encrypting_private_storage.go), so objects
 * sealed by either implementation open in the other:
 *
 *   magic 0x89 'K' 'G' 'M' | version 0x01 | idLen | keyId | 12-byte nonce | ciphertext || 16-byte tag
 *   AAD = header || uint64BE(len(objectKey)) || objectKey
 *
 * The AAD binds a blob to its storage key: a copied or relabelled blob fails authentication.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export type EncryptionKey = { id: string; key: Buffer };

const MAGIC = Buffer.from([0x89, 0x4b, 0x47, 0x4d]);
const VERSION = 0x01;
const KEY_SIZE = 32, NONCE_SIZE = 12, TAG_SIZE = 16, MAX_ID = 64;
const KEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

export class EncryptedObjectUnreadable extends Error {
  constructor(reason: string) { super(`encrypted object cannot be decrypted: ${reason}`); }
}

/** Parse "keyId:base64(32 bytes),..." — first entry is the active write key. Malformed input throws. */
export function parseEncryptionKeys(raw: string | undefined): EncryptionKey[] {
  const value = (raw ?? "").trim();
  if (!value) return [];
  const seen = new Set<string>();
  return value.split(",").map((part, i) => {
    part = part.trim();
    if (!part) throw new Error(`encryption keys: entry ${i + 1} is empty`);
    const idx = part.indexOf(":");
    const id = idx < 0 ? "" : part.slice(0, idx).trim();
    if (idx < 0 || !KEY_ID_RE.test(id)) throw new Error(`encryption keys: entry ${i + 1} must be keyId:base64`);
    if (seen.has(id)) throw new Error(`encryption keys: duplicate key id "${id}"`);
    const b64 = part.slice(idx + 1).trim();
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error(`encryption keys: key "${id}" is not valid base64`);
    const key = Buffer.from(b64, "base64");
    if (key.length !== KEY_SIZE) throw new Error(`encryption keys: key "${id}" must decode to 32 bytes, got ${key.length}`);
    seen.add(id);
    return { id, key };
  });
}

function header(keyId: string): Buffer {
  return Buffer.concat([MAGIC, Buffer.from([VERSION, keyId.length]), Buffer.from(keyId, "ascii")]);
}

function aad(hdr: Buffer, objectKey: string): Buffer {
  const len = Buffer.alloc(8);
  len.writeBigUInt64BE(BigInt(Buffer.byteLength(objectKey)));
  return Buffer.concat([hdr, len, Buffer.from(objectKey)]);
}

export function isSealed(stored: Buffer): boolean {
  return stored.length >= MAGIC.length && stored.subarray(0, 4).equals(MAGIC);
}

export class KeyRing {
  private readonly byId: Map<string, Buffer>;
  constructor(readonly keys: EncryptionKey[]) {
    if (!keys.length) throw new Error("encryption: at least one key is required");
    this.byId = new Map(keys.map((k) => [k.id, k.key]));
  }
  get activeKeyId() { return this.keys[0].id; }

  seal(objectKey: string, plaintext: Buffer, nonce: Buffer = randomBytes(NONCE_SIZE)): Buffer {
    const hdr = header(this.activeKeyId);
    const c = createCipheriv("aes-256-gcm", this.keys[0].key, nonce);
    c.setAAD(aad(hdr, objectKey));
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return Buffer.concat([hdr, nonce, ct, c.getAuthTag()]);
  }

  /** Returns plaintext. Unencrypted legacy bytes are returned as-is with legacy=true. */
  open(objectKey: string, stored: Buffer): { plaintext: Buffer; legacy: boolean; keyId?: string } {
    if (!isSealed(stored)) return { plaintext: stored, legacy: true };
    const rest = stored.subarray(4);
    if (rest.length < 2 || rest[0] !== VERSION) throw new EncryptedObjectUnreadable("unsupported format");
    const idLen = rest[1];
    if (idLen === 0 || idLen > MAX_ID || rest.length < 2 + idLen + NONCE_SIZE + TAG_SIZE) throw new EncryptedObjectUnreadable("malformed header");
    const keyId = rest.subarray(2, 2 + idLen).toString("ascii");
    const key = this.byId.get(keyId);
    if (!key) throw new EncryptedObjectUnreadable("unknown key id");
    const hl = 4 + 2 + idLen;
    const hdr = stored.subarray(0, hl);
    const nonce = stored.subarray(hl, hl + NONCE_SIZE);
    const sealed = stored.subarray(hl + NONCE_SIZE);
    try {
      const d = createDecipheriv("aes-256-gcm", key, nonce);
      d.setAAD(aad(hdr, objectKey));
      d.setAuthTag(sealed.subarray(sealed.length - TAG_SIZE));
      const pt = Buffer.concat([d.update(sealed.subarray(0, sealed.length - TAG_SIZE)), d.final()]);
      return { plaintext: pt, legacy: false, keyId };
    } catch {
      throw new EncryptedObjectUnreadable("authentication failed");
    }
  }
}
