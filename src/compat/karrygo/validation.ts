/** Port of mediaobjects/validation (validation.go + dataexport.go). */
import { createHash } from "node:crypto";

type Sig = { mime: string; prefix: Buffer; verify?: (h: Buffer) => boolean };
const b = (x: string | number[]) => (typeof x === "string" ? Buffer.from(x, "latin1") : Buffer.from(x));
const SIGNATURES: Sig[] = [
  { mime: "application/pdf", prefix: b("%PDF-") },
  { mime: "image/png", prefix: b([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
  { mime: "image/jpeg", prefix: b([0xff, 0xd8, 0xff]) },
  { mime: "image/gif", prefix: b("GIF87a") },
  { mime: "image/gif", prefix: b("GIF89a") },
  { mime: "image/webp", prefix: b("RIFF"), verify: (h) => h.length >= 12 && h.subarray(8, 12).equals(b("WEBP")) },
  { mime: "image/tiff", prefix: b([0x49, 0x49, 0x2a, 0x00]) },
  { mime: "image/tiff", prefix: b([0x4d, 0x4d, 0x00, 0x2a]) },
];
const EXECUTABLES: Sig[] = [
  { mime: "application/x-msdownload", prefix: b("MZ") },
  { mime: "application/x-elf", prefix: b([0x7f, 0x45, 0x4c, 0x46]) },
  { mime: "application/x-mach-binary", prefix: b([0xcf, 0xfa, 0xed, 0xfe]) },
  { mime: "application/x-mach-binary", prefix: b([0xfe, 0xed, 0xfa, 0xcf]) },
  { mime: "application/java-vm", prefix: b([0xca, 0xfe, 0xba, 0xbe]) },
  { mime: "application/x-sh", prefix: b("#!") },
  { mime: "application/zip", prefix: b("PK\x03\x04") },
];
const matches = (h: Buffer, s: Sig) => h.length >= s.prefix.length && h.subarray(0, s.prefix.length).equals(s.prefix) && (!s.verify || s.verify(h));

export type Detection = { detectedMime: string; executable: boolean };
export function detect(head: Buffer): Detection {
  for (const s of EXECUTABLES) if (matches(head, s)) return { detectedMime: s.mime, executable: true };
  for (const s of SIGNATURES) if (matches(head, s)) return { detectedMime: s.mime, executable: false };
  return { detectedMime: "", executable: false };
}
export const head = (c: Buffer) => c.subarray(0, 512);
export const checksum = (c: Buffer) => createHash("sha256").update(c).digest("hex");

const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const MEDIA_TYPE = new RegExp(`^(${TOKEN})/(${TOKEN})((?:\\s*;\\s*${TOKEN}=(?:${TOKEN}|"(?:[^"\\\\]|\\\\.)*"))*)\\s*;?\\s*$`);
/** mime.ParseMediaType semantics: valid → lower-cased type/subtype; invalid → lower-cased input. */
export function normalizeMime(value: string | undefined): string {
  const v = (value ?? "").trim();
  if (!v) return "";
  const m = MEDIA_TYPE.exec(v);
  return m ? `${m[1]}/${m[2]}`.toLowerCase() : v.toLowerCase();
}

// ------------------------------------------------------------------ DATA_EXPORT
export const MIME_CSV = "text/csv", MIME_JSONL = "application/x-ndjson";
export const ExportFailure = {
  UnsupportedType: "EXPORT_UNSUPPORTED_TYPE", Extension: "EXPORT_EXTENSION_MISMATCH", Encoding: "EXPORT_INVALID_ENCODING",
  ControlBytes: "EXPORT_CONTROL_BYTES", Executable: "EXPORT_EXECUTABLE_CONTENT", Structure: "EXPORT_MALFORMED_STRUCTURE",
  Empty: "EXPORT_EMPTY", TooLarge: "EXPORT_SIZE_EXCEEDED",
} as const;

export function exportPairing(declared: string, fileName: string): [string, string] {
  const canonical = [MIME_CSV, MIME_JSONL].includes(normalizeMime(declared)) ? normalizeMime(declared) : "";
  if (!canonical) return ["", ExportFailure.UnsupportedType];
  const want = canonical === MIME_CSV ? ".csv" : ".jsonl";
  const name = fileName.trim();
  if (!name || /[/\\]/.test(name) || name.includes("..")) return ["", ExportFailure.Extension];
  const dot = name.lastIndexOf(".");
  const ext = dot >= 0 ? name.slice(dot) : "";
  if (ext.toLowerCase() !== want) return ["", ExportFailure.Extension];
  return [canonical, ""];
}
export const exportExecutableSignature = (h: Buffer) => EXECUTABLES.some((s) => matches(h, s));
export const exportBinarySignature = (h: Buffer) => detect(h).detectedMime !== "";
export function exportMarkupSignature(h: Buffer) {
  for (const c of h) {
    if ([0x20, 0x09, 0x0d, 0x0a, 0xef, 0xbb, 0xbf].includes(c)) continue;
    return c === 0x3c;
  }
  return false;
}

function guard(content: Buffer, max: number): string {
  if (content.length > max) return ExportFailure.TooLarge;
  for (const c of content) if (c === 0 || (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d)) return ExportFailure.ControlBytes;
  try { new TextDecoder("utf-8", { fatal: true }).decode(content); } catch { return ExportFailure.Encoding; }
  if (!content.length) return ExportFailure.Empty;
  return "";
}

/** encoding/csv Reader with LazyQuotes=false, FieldsPerRecord=0, TrimLeadingSpace=false. Returns record count or -1 on error. */
export function parseCsvStrict(text: string): number {
  const s = text.replace(/\r\n/g, "\n");
  let i = 0, rows = 0, expected = -1;
  const n = s.length;
  while (i < n) {
    if (s[i] === "\n") { i++; continue; }            // empty line skipped
    let fields = 0;
    for (;;) {
      if (s[i] === '"') {                              // quoted field
        i++;
        for (;;) {
          if (i >= n) return -1;                         // EOF in quoted field
          if (s[i] === '"') {
            if (s[i + 1] === '"') { i += 2; continue; }
            i++;
            if (i >= n || s[i] === "," || s[i] === "\n") break;
            if (s[i] === "\r" && (i + 1 >= n || s[i + 1] === "\n")) { i++; break; }
            return -1;                                   // extraneous quote
          }
          i++;
        }
      } else {
        while (i < n && s[i] !== "," && s[i] !== "\n") { if (s[i] === '"') return -1; i++; } // bare quote
      }
      fields++;
      if (i < n && s[i] === ",") { i++; continue; }
      if (i < n && s[i] === "\n") i++;
      break;
    }
    if (expected < 0) expected = fields; else if (fields !== expected) return -1;
    rows++;
  }
  return rows;
}

const WS = "[\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]";
const GO_SPACE = new RegExp(`^${WS}+|${WS}+$`, "g");

export function validateExportContent(content: Buffer, canonical: string, maxBytes: number): string {
  const max = maxBytes > 0 ? maxBytes : 1 << 24;
  const g = guard(content, max);
  if (g) return g;
  const text = content.toString("utf8");
  if (canonical === MIME_CSV) {
    const rows = parseCsvStrict(text);
    if (rows < 0) return ExportFailure.Structure;
    return rows === 0 ? ExportFailure.Empty : "";
  }
  if (canonical === MIME_JSONL) {
    let records = 0;
    for (const raw of text.split("\n")) {
      if (Buffer.byteLength(raw) > 1 << 20) return ExportFailure.Structure;
      const line = raw.replace(/\r$/, "").replace(GO_SPACE, "");
      if (!line) continue;
      if (line[0] !== "{") return ExportFailure.Structure;
      try { JSON.parse(line); } catch { return ExportFailure.Structure; }
      records++;
    }
    return records === 0 ? ExportFailure.Empty : "";
  }
  return ExportFailure.UnsupportedType;
}
