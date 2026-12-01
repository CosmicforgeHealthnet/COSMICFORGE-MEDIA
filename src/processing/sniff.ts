import { fileTypeFromBuffer } from "file-type";

const TEXT_MIMES = new Set(["application/json", "text/csv", "text/plain", "image/svg+xml", "application/xml", "text/xml", "text/markdown"]);
const TEXT_EXT: Record<string, string> = {
  json: "application/json", csv: "text/csv", txt: "text/plain", log: "text/plain",
  svg: "image/svg+xml", xml: "application/xml", md: "text/markdown",
};

/** Detect MIME from bytes; fall back to extension only for text formats (which have no magic bytes). */
export async function sniffMime(buf: Buffer, filename?: string): Promise<string> {
  const ft = await fileTypeFromBuffer(buf);
  if (ft) return ft.mime;
  const ext = filename?.split(".").pop()?.toLowerCase() ?? "";
  const head = buf.subarray(0, 512).toString("utf8").trimStart();
  if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg"))) return "image/svg+xml";
  if (TEXT_EXT[ext] && !buf.subarray(0, 8000).includes(0)) return TEXT_EXT[ext];
  if (!buf.subarray(0, 8000).includes(0)) return "text/plain";
  return "application/octet-stream";
}

export const isRasterImage = (m: string) =>
  ["image/jpeg", "image/png", "image/webp", "image/avif", "image/gif", "image/heic", "image/heif", "image/tiff"].includes(m);
export const isTextLike = (m: string) => TEXT_MIMES.has(m) || m.startsWith("text/");

export function mimeAllowed(mime: string, allowed?: string[]): boolean {
  if (!allowed?.length) return true;
  return allowed.some((a) => a === mime || (a.endsWith("/*") && mime.startsWith(a.slice(0, -1))));
}
