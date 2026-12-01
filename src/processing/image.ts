import sharp, { type Sharp } from "sharp";
import { z } from "zod";
import type { ServiceSettings } from "../db/schema.js";

sharp.cache(false);
const LIMIT_PIXELS = 100_000_000; // decompression-bomb guard
const MAX_DIM = 4096;
// Quantize widths so attackers can't create infinite cache variants.
const WIDTHS = [16, 32, 48, 64, 96, 128, 160, 200, 256, 320, 400, 480, 512, 640, 720, 800, 960, 1024, 1280, 1440, 1600, 1920, 2048, 2560, 3200, 3840, 4096];
const snap = (n: number) => WIDTHS.find((w) => w >= n) ?? MAX_DIM;

export const transformSchema = z.object({
  w: z.coerce.number().int().min(1).max(MAX_DIM).optional(),
  h: z.coerce.number().int().min(1).max(MAX_DIM).optional(),
  fit: z.enum(["cover", "contain", "fill", "inside", "outside"]).optional(),
  fmt: z.enum(["auto", "webp", "avif", "jpeg", "png"]).optional(),
  q: z.coerce.number().int().min(1).max(100).optional(),
  dpr: z.coerce.number().min(1).max(3).optional(),
  blur: z.coerce.number().min(0.3).max(100).optional(),
});
export type TransformParams = z.infer<typeof transformSchema>;
const KEYS = Object.keys(transformSchema.shape);

export function parseTransform(query: Record<string, unknown>): TransformParams | null {
  const picked = Object.fromEntries(Object.entries(query).filter(([k]) => KEYS.includes(k)));
  if (!Object.keys(picked).length) return null;
  const p = transformSchema.parse(picked);
  const dpr = p.dpr ?? 1;
  if (p.w) p.w = snap(Math.min(MAX_DIM, Math.round(p.w * dpr)));
  if (p.h) p.h = Math.min(MAX_DIM, Math.round(p.h * dpr));
  delete p.dpr;
  return p;
}

export function negotiateFormat(fmt: TransformParams["fmt"], accept = ""): "webp" | "avif" | "jpeg" | "png" | undefined {
  if (fmt !== "auto") return fmt;
  if (accept.includes("image/avif")) return "avif";
  if (accept.includes("image/webp")) return "webp";
  return "jpeg";
}

export function paramsKey(p: TransformParams, format?: string): string {
  return Object.entries({ ...p, fmt: format }).filter(([, v]) => v != null).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}${v}`).join("_") || "orig";
}

function encode(img: Sharp, format: string, quality: number) {
  switch (format) {
    case "avif": return img.avif({ quality: Math.max(1, quality - 20), effort: 4 });
    case "jpeg": return img.jpeg({ quality, mozjpeg: true });
    case "png": return img.png({ compressionLevel: 9 });
    default: return img.webp({ quality });
  }
}

export async function transformImage(input: Buffer, p: TransformParams, format?: string) {
  let img = sharp(input, { limitInputPixels: LIMIT_PIXELS, animated: true }).rotate();
  if (p.w || p.h) img = img.resize({ width: p.w, height: p.h, fit: p.fit ?? "cover", withoutEnlargement: true });
  if (p.blur) img = img.blur(p.blur);
  if (format) img = encode(img, format, p.q ?? 80);
  const { data, info } = await img.toBuffer({ resolveWithObject: true });
  return { data, format: info.format, width: info.width, height: info.height };
}

const MIME_OUT: Record<string, string> = { heif: "image/avif", webp: "image/webp", avif: "image/avif", jpeg: "image/jpeg", png: "image/png", gif: "image/gif" };
export const mimeOf = (fmt: string) => MIME_OUT[fmt] ?? `image/${fmt}`;

/** Upload-time compression: auto-rotate, strip EXIF, cap dimension, re-encode. */
export async function compressForStorage(input: Buffer, s: ServiceSettings) {
  const meta = await sharp(input, { limitInputPixels: LIMIT_PIXELS }).metadata();
  let img = sharp(input, { limitInputPixels: LIMIT_PIXELS, animated: true }).rotate();
  img = img.resize({ width: s.maxDimension, height: s.maxDimension, fit: "inside", withoutEnlargement: true });
  // Animated sources only stay animated in webp.
  const fmt = (meta.pages ?? 1) > 1 ? "webp" : s.imageFormat;
  img = encode(img, fmt, s.quality);
  const { data, info } = await img.toBuffer({ resolveWithObject: true });
  // Never store a "compressed" file that's bigger than the original (keep format, just strip metadata).
  if (data.length >= input.length && !(meta.pages && meta.pages > 1)) {
    const stripped = await sharp(input, { limitInputPixels: LIMIT_PIXELS }).rotate().toBuffer({ resolveWithObject: true });
    if (stripped.data.length < input.length) {
      return { data: stripped.data, mime: mimeOf(stripped.info.format), width: stripped.info.width, height: stripped.info.height };
    }
    return { data: input, mime: mimeOf(meta.format ?? "jpeg"), width: meta.width ?? null, height: meta.height ?? null };
  }
  return { data, mime: mimeOf(info.format), width: info.width, height: info.pageHeight ?? info.height };
}

export async function imageDims(input: Buffer) {
  const m = await sharp(input, { limitInputPixels: LIMIT_PIXELS }).metadata();
  return { width: m.width ?? null, height: m.pageHeight ?? m.height ?? null };
}
