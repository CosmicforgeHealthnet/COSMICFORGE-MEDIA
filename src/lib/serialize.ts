import type { FileRow, Service } from "../db/schema.js";
import { config } from "../config.js";

export function deliveryPath(slug: string, f: Pick<FileRow, "id" | "folder">) {
  return "/m/" + [slug, f.folder, f.id].filter(Boolean).join("/");
}

export function serializeFile(service: Service, f: FileRow) {
  return {
    id: f.id,
    service: service.slug,
    folder: f.folder,
    key: f.r2Key,
    name: f.originalName,
    mime: f.mime,
    originalSize: f.originalSize,
    storedSize: f.storedSize,
    savedPercent: f.originalSize ? Math.round((1 - f.storedSize / f.originalSize) * 100) : 0,
    width: f.width,
    height: f.height,
    checksum: f.checksum,
    visibility: f.visibility,
    status: f.status,
    metadata: f.metadata,
    createdAt: f.createdAt,
    url: f.visibility === "public" ? config().PUBLIC_BASE_URL + deliveryPath(service.slug, f) : null,
  };
}
