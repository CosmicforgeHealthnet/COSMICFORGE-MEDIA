import { pgTable, uuid, text, timestamp, integer, bigint, jsonb, index, uniqueIndex } from "drizzle-orm/pg-core";

export type ServiceSettings = {
  compressImages: boolean;
  imageFormat: "webp" | "avif" | "jpeg";
  quality: number;
  maxDimension: number;
  keepOriginal: boolean;
  maxUploadMb?: number;
  allowedMimes?: string[]; // e.g. ["image/*","application/pdf"]; empty/undefined = any
};

export const defaultSettings: ServiceSettings = {
  compressImages: true,
  imageFormat: "webp",
  quality: 80,
  maxDimension: 2560,
  keepOriginal: false,
};

export const services = pgTable("services", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  settings: jsonb("settings").$type<ServiceSettings>().notNull().default(defaultSettings),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("services_slug_idx").on(t.slug)]);

export const apiKeys = pgTable("api_keys", {
  id: uuid("id").primaryKey().defaultRandom(),
  serviceId: uuid("service_id").notNull().references(() => services.id, { onDelete: "cascade" }),
  keyHash: text("key_hash").notNull(),
  prefix: text("prefix").notNull(),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("api_keys_hash_idx").on(t.keyHash)]);

export const files = pgTable("files", {
  id: uuid("id").primaryKey(),
  serviceId: uuid("service_id").notNull().references(() => services.id, { onDelete: "cascade" }),
  folder: text("folder").notNull().default(""),
  r2Key: text("r2_key").notNull(),
  originalKey: text("original_key"),
  originalName: text("original_name"),
  mime: text("mime").notNull(),
  contentEncoding: text("content_encoding"),
  originalSize: bigint("original_size", { mode: "number" }).notNull(),
  storedSize: bigint("stored_size", { mode: "number" }).notNull(),
  width: integer("width"),
  height: integer("height"),
  checksum: text("checksum"),
  visibility: text("visibility", { enum: ["public", "private"] }).notNull().default("public"),
  status: text("status", { enum: ["pending", "ready"] }).notNull().default("ready"),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().notNull().default({}),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  deletedAt: timestamp("deleted_at", { withTimezone: true }),
}, (t) => [index("files_service_folder_idx").on(t.serviceId, t.folder)]);

export type Service = typeof services.$inferSelect;
export type FileRow = typeof files.$inferSelect;
