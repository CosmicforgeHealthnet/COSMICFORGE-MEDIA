import { brotliCompressSync, constants } from "node:zlib";
import { createHash, randomUUID } from "node:crypto";
import type { Service, ServiceSettings } from "../db/schema.js";
import { compressForStorage, imageDims } from "./image.js";
import { isRasterImage, isTextLike, sniffMime } from "./sniff.js";
import { extFor, objectKey } from "../lib/paths.js";

export type Prepared = {
  id: string; sourceMime: string; mime: string; data: Buffer; contentEncoding?: string;
  width: number | null; height: number | null; originalSize: number; checksum: string;
  key: string; original?: { key: string; data: Buffer; mime: string };
};

export async function prepareUpload(
  service: Service, folder: string, raw: Buffer, filename: string | undefined, opts: { compress?: boolean },
): Promise<Prepared> {
  const settings: ServiceSettings = service.settings;
  const id = randomUUID();
  const sniffed = await sniffMime(raw, filename);
  const checksum = createHash("sha256").update(raw).digest("hex");
  const compress = opts.compress ?? settings.compressImages;
  let data = raw, mime = sniffed, width: number | null = null, height: number | null = null, contentEncoding: string | undefined;

  if (isRasterImage(sniffed)) {
    if (compress) ({ data, mime, width, height } = await compressForStorage(raw, settings));
    else ({ width, height } = await imageDims(raw));
  } else if (isTextLike(sniffed) && opts.compress !== false) {
    const br = brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } });
    if (br.length < raw.length * 0.9) { data = br; contentEncoding = "br"; }
  }

  const ext = extFor[mime] ?? (filename?.match(/\.[a-z0-9]{1,8}$/i)?.[0].toLowerCase() ?? "");
  const key = objectKey(service.slug, folder, `${id}${ext}`);
  const original = settings.keepOriginal && data !== raw && contentEncoding == null
    ? { key: objectKey(service.slug, folder, `_orig/${id}${extFor[sniffed] ?? ""}`), data: raw, mime: sniffed }
    : undefined;
  return { id, sourceMime: sniffed, mime, data, contentEncoding, width, height, originalSize: raw.length, checksum, key, original };
}
