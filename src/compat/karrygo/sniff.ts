/** Subset of Go's net/http.DetectContentType sufficient for the KarryGo legacy rules (jpeg/png/webp/pdf). */
export function detectContentType(head: Buffer): string {
  const b = head.subarray(0, 512);
  const starts = (sig: number[], off = 0) => sig.every((v, i) => b[off + i] === v);
  if (b.length >= 5 && b.subarray(0, 5).toString("latin1") === "%PDF-") return "application/pdf";
  if (starts([0xff, 0xd8, 0xff])) return "image/jpeg";
  if (starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return "image/png";
  if (b.length >= 14 && b.subarray(0, 4).toString("latin1") === "RIFF" && b.subarray(8, 14).toString("latin1") === "WEBPVP") return "image/webp";
  if (starts([0x47, 0x49, 0x46, 0x38])) return "image/gif";
  // Go reports text/plain when no binary bytes are present, else octet-stream.
  for (const c of b) if (c <= 0x08 || c === 0x0b || (c >= 0x0e && c <= 0x1a) || (c >= 0x1c && c <= 0x1f)) return "application/octet-stream";
  return "text/plain";
}

export function normalizeContentType(v: string | undefined): string {
  const s = (v ?? "").trim();
  if (!s) return "";
  return s.split(";")[0].trim().toLowerCase();
}

export const looksLikeSVG = (head: Buffer) => head.subarray(0, 512).toString("latin1").toLowerCase().includes("<svg");
