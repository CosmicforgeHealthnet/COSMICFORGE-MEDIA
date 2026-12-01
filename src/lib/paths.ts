export function slugify(name: string): string {
  return name.toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);
}

/** Normalize a client-supplied folder. Returns "" for root. Throws on invalid. */
export function sanitizeFolder(input: unknown): string {
  if (input == null || input === "") return "";
  if (typeof input !== "string") throw new Error("folder must be a string");
  const parts = input.toLowerCase().split("/").map((p) => p.trim()).filter(Boolean);
  if (parts.length > 5) throw new Error("folder depth max 5");
  for (const p of parts) {
    if (p === "." || p === ".." || p.startsWith("_") || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(p)) {
      throw new Error(`invalid folder segment: ${p}`);
    }
  }
  return parts.join("/");
}

export function objectKey(slug: string, folder: string, name: string): string {
  return [slug, folder, name].filter(Boolean).join("/");
}

export const extFor: Record<string, string> = {
  "image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp", "image/avif": ".avif",
  "image/gif": ".gif", "image/svg+xml": ".svg", "image/heic": ".heic", "image/tiff": ".tif",
  "application/pdf": ".pdf", "video/mp4": ".mp4", "video/webm": ".webm", "video/quicktime": ".mov",
  "audio/mpeg": ".mp3", "audio/wav": ".wav", "application/zip": ".zip", "application/json": ".json",
  "text/csv": ".csv", "text/plain": ".txt", "application/xml": ".xml", "text/xml": ".xml",
};
