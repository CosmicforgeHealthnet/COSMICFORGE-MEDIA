import { describe, it, expect } from "vitest";
import sharp from "sharp";
import { brotliDecompressSync } from "node:zlib";
import { sanitizeFolder, slugify, objectKey } from "../src/lib/paths.js";
import { signUrl, verify } from "../src/lib/signing.js";
import { parseTransform, negotiateFormat, transformImage, paramsKey } from "../src/processing/image.js";
import { sniffMime, mimeAllowed } from "../src/processing/sniff.js";
import { prepareUpload } from "../src/processing/ingest.js";
import { defaultSettings, type Service } from "../src/db/schema.js";

const svc = (s: Partial<typeof defaultSettings> = {}): Service =>
  ({ id: "s1", name: "Log", slug: "log", settings: { ...defaultSettings, ...s }, createdAt: new Date() });
const jpeg = (w = 3000, h = 2000) =>
  sharp({ create: { width: w, height: h, channels: 3, background: { r: 200, g: 50, b: 50 } } })
    .composite([{ input: Buffer.from(`<svg width="${w}" height="${h}"><circle cx="${w / 2}" cy="${h / 2}" r="${h / 3}" fill="blue"/></svg>`) }])
    .jpeg({ quality: 95 }).withMetadata({ exif: { IFD0: { Copyright: "secret" } } }).toBuffer();

describe("grouping paths", () => {
  it("slugifies service names", () => {
    expect(slugify("Log")).toBe("log");
    expect(slugify("  My Cool App! ")).toBe("my-cool-app");
  });
  it("sanitizes folders and rejects traversal", () => {
    expect(sanitizeFolder("Avatars/2026/")).toBe("avatars/2026");
    expect(sanitizeFolder(undefined)).toBe("");
    for (const bad of ["../x", "a/../b", "_cache", "a b", "a/b/c/d/e/f"]) expect(() => sanitizeFolder(bad)).toThrow();
  });
  it("builds keys under the service slug", () => {
    expect(objectKey("log", "avatars", "id.webp")).toBe("log/avatars/id.webp");
    expect(objectKey("log", "", "id.pdf")).toBe("log/id.pdf");
  });
});

describe("signed urls", () => {
  const secret = "x".repeat(32);
  it("verifies valid, rejects tampered and expired", () => {
    const now = Date.now();
    const url = signUrl(secret, "/m/log/abc", { w: "400" }, 60, now);
    const params = Object.fromEntries(new URL("http://h" + url).searchParams);
    expect(verify(secret, "/m/log/abc", params, now)).toBe(true);
    expect(verify(secret, "/m/log/abc", { ...params, w: "800" }, now)).toBe(false);
    expect(verify(secret, "/m/other/abc", params, now)).toBe(false);
    expect(verify(secret, "/m/log/abc", params, now + 120_000)).toBe(false);
  });
});

describe("transforms", () => {
  it("parses, snaps width, applies dpr", () => {
    expect(parseTransform({})).toBeNull();
    expect(parseTransform({ w: "390", dpr: "2", foo: "x" })).toEqual({ w: 800 });
    expect(() => parseTransform({ w: "99999" })).toThrow();
  });
  it("negotiates format", () => {
    expect(negotiateFormat("auto", "image/avif,image/webp")).toBe("avif");
    expect(negotiateFormat("auto", "image/webp")).toBe("webp");
    expect(negotiateFormat("auto", "")).toBe("jpeg");
    expect(paramsKey({ w: 400 }, "webp")).toBe("fmtwebp_w400");
  });
  it("resizes and converts", async () => {
    const r = await transformImage(await jpeg(), { w: 400 }, "webp");
    expect(r.format).toBe("webp");
    expect(r.width).toBe(400);
  });
});

describe("sniff", () => {
  it("detects by bytes, not filename", async () => {
    expect(await sniffMime(await jpeg(10, 10), "evil.pdf")).toBe("image/jpeg");
    expect(await sniffMime(Buffer.from('{"a":1}'), "x.json")).toBe("application/json");
    expect(await sniffMime(Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"), "x")).toBe("image/svg+xml");
    expect(mimeAllowed("image/png", ["image/*"])).toBe(true);
    expect(mimeAllowed("video/mp4", ["image/*", "application/pdf"])).toBe(false);
  });
});

describe("upload compression", () => {
  it("compresses images to webp, caps size, strips EXIF, stores under slug/folder", async () => {
    const raw = await jpeg();
    const p = await prepareUpload(svc(), "avatars", raw, "me.jpg", {});
    expect(p.mime).toBe("image/webp");
    expect(p.key).toMatch(/^log\/avatars\/[0-9a-f-]{36}\.webp$/);
    expect(p.width).toBe(2560);
    expect(p.data.length).toBeLessThan(raw.length);
    expect((await sharp(p.data).metadata()).exif).toBeUndefined();
  });
  it("respects compress=false and keepOriginal", async () => {
    const raw = await jpeg(100, 100);
    const p = await prepareUpload(svc(), "", raw, "a.jpg", { compress: false });
    expect(p.data).toBe(raw);
    expect(p.width).toBe(100);
    const k = await prepareUpload(svc({ keepOriginal: true }), "x", await jpeg(), "a.jpg", {});
    expect(k.original?.key).toMatch(/^log\/x\/_orig\/.+\.jpg$/);
  });
  it("brotli-compresses text, leaves binaries alone", async () => {
    const text = Buffer.from(JSON.stringify(Array.from({ length: 500 }, (_, i) => ({ i, name: "item" }))));
    const t = await prepareUpload(svc(), "logs", text, "d.json", {});
    expect(t.contentEncoding).toBe("br");
    expect(brotliDecompressSync(t.data).equals(text)).toBe(true);
    const pdf = Buffer.concat([Buffer.from("%PDF-1.4\n"), Buffer.alloc(2000, 7)]);
    const b = await prepareUpload(svc(), "", pdf, "x.pdf", {});
    expect(b.mime).toBe("application/pdf");
    expect(b.contentEncoding).toBeUndefined();
    expect(b.key).toMatch(/^log\/.+\.pdf$/);
  });
});
