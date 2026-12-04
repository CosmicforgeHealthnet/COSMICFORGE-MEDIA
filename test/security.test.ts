import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { KeyRing, parseEncryptionKeys, EncryptedObjectUnreadable } from "../src/security/crypto.js";
import { signatureFor, signHeaders, verifyRequest, parseSecrets, isFailure } from "../src/auth/serviceAuth.js";
import { clamavScanner, ScannerUnavailable } from "../src/security/clamav.js";

// Vectors produced by running the ORIGINAL KarryGo Go code (see test/fixtures/README).
const V = JSON.parse(readFileSync(new URL("./fixtures/karrygo-go-vectors.json", import.meta.url), "utf8"));

describe("serviceauth v2 matches Go", () => {
  it("reproduces Go signatures exactly", () => {
    const s = V.sig;
    expect(signatureFor("2", s.service, s.method, s.uri, s.ts, s.nonce, Buffer.from(s.body), Buffer.from(s.secret))).toBe(s.expected);
    expect(signatureFor("2", "vendor-service", "GET", "/x", "1", "n", Buffer.alloc(0), Buffer.from("k"))).toBe(V.sigEmpty);
  });
  it("verifies, and rejects tamper / skew / unknown caller / missing headers", () => {
    const secrets = parseSecrets("fleet-partner-service=abc, vendor-service:def");
    const body = Buffer.from('{"x":1}');
    const now = 1_700_000_000_000;
    const lower = (o: Record<string, string>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k.toLowerCase(), v]));
    const h = lower(signHeaders("fleet-partner-service", Buffer.from("abc"), "POST", "/a?b=1", body, now, "nonce1"));
    expect(verifyRequest(secrets, h, "POST", "/a?b=1", body, undefined, now)).toEqual({ service: "fleet-partner-service", nonce: "nonce1" });
    const bad = (r: any) => isFailure(r) ? `${r.status}:${r.code}` : "ok";
    expect(bad(verifyRequest(secrets, h, "POST", "/a?b=1", Buffer.from('{"x":2}'), undefined, now))).toBe("401:service_authentication_invalid");
    expect(bad(verifyRequest(secrets, h, "POST", "/a?b=2", body, undefined, now))).toBe("401:service_authentication_invalid");
    expect(bad(verifyRequest(secrets, h, "POST", "/a?b=1", body, undefined, now + 6 * 60_000))).toBe("401:service_authentication_expired");
    expect(bad(verifyRequest(secrets, { ...h, "x-service-name": "evil" }, "POST", "/a?b=1", body, undefined, now))).toBe("403:caller_not_allowed");
    expect(bad(verifyRequest(secrets, { ...h, "x-service-nonce": "" }, "POST", "/a?b=1", body, undefined, now))).toBe("401:service_authentication_required");
  });
});

describe("AES-256-GCM envelope matches Go", () => {
  const e = V.enc;
  const ring = new KeyRing(parseEncryptionKeys(`${e.keyId}:${e.keyB64}`));
  it("opens a blob sealed by Go", () => {
    const r = ring.open(e.objectKey, Buffer.from(e.storedHex, "hex"));
    expect(r.plaintext.toString("hex")).toBe(e.plaintextHex);
    expect(r.legacy).toBe(false);
  });
  it("produces the identical blob for the same nonce", () => {
    const nonce = Buffer.from(Array.from({ length: 12 }, (_, i) => 100 + i));
    expect(ring.seal(e.objectKey, Buffer.from(e.plaintextHex, "hex"), nonce).toString("hex")).toBe(e.storedHex);
  });
  it("rejects moved / tampered / unknown-key blobs; passes legacy plaintext", () => {
    const stored = Buffer.from(e.storedHex, "hex");
    expect(() => ring.open("private/other/key", stored)).toThrow(EncryptedObjectUnreadable);
    const t = Buffer.from(stored); t[t.length - 1] ^= 1;
    expect(() => ring.open(e.objectKey, t)).toThrow(EncryptedObjectUnreadable);
    const other = new KeyRing(parseEncryptionKeys(`zz:${Buffer.alloc(32, 7).toString("base64")}`));
    expect(() => other.open(e.objectKey, stored)).toThrow(/unknown key id/);
    expect(ring.open("k", Buffer.from("%PDF-1.4")).legacy).toBe(true);
  });
  it("key parsing is strict", () => {
    expect(() => parseEncryptionKeys("a:short")).toThrow();
    expect(() => parseEncryptionKeys(`a:${Buffer.alloc(32).toString("base64")},a:${Buffer.alloc(32).toString("base64")}`)).toThrow(/duplicate/);
    expect(() => parseEncryptionKeys("bad id:x")).toThrow();
    expect(parseEncryptionKeys("")).toEqual([]);
  });
});

describe("clamav client", () => {
  const fake = (reply: string | null) => new Promise<{ port: number; close: () => void; got: Buffer[] }>((res) => {
    const got: Buffer[] = [];
    const srv = createServer((s) => {
      s.on("data", (d: Buffer) => { got.push(d); if (Buffer.concat(got).subarray(-4).equals(Buffer.alloc(4)) && reply !== null) s.end(reply); });
    }).listen(0, () => res({ port: (srv.address() as any).port, close: () => srv.close(), got }));
  });
  it("parses OK / FOUND / garbage and streams INSTREAM framing", async () => {
    for (const [reply, expectSafe] of [["stream: OK\0", true], ["stream: Eicar-Test-Signature FOUND\0", false]] as const) {
      const f = await fake(reply);
      const r = await clamavScanner({ host: "127.0.0.1", port: f.port, timeoutMs: 2000, maxBytes: 1e6 }).scan(Buffer.from("data"));
      expect(r.safe).toBe(expectSafe);
      expect(Buffer.concat(f.got).subarray(0, 10).toString()).toBe("zINSTREAM\0");
      f.close();
    }
    const g = await fake("weird\0");
    await expect(clamavScanner({ host: "127.0.0.1", port: g.port, timeoutMs: 2000, maxBytes: 1e6 }).scan(Buffer.from("x"))).rejects.toThrow(ScannerUnavailable);
    g.close();
  });
  it("fails closed when scanner is down", async () => {
    await expect(clamavScanner({ host: "127.0.0.1", port: 1, timeoutMs: 500, maxBytes: 1e6 }).scan(Buffer.from("x"))).rejects.toThrow(ScannerUnavailable);
  });
});
