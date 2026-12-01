export type MediaFile = {
  id: string; service: string; folder: string; key: string; name: string | null; mime: string;
  originalSize: number; storedSize: number; savedPercent: number; width: number | null; height: number | null;
  visibility: "public" | "private"; status: "pending" | "ready"; metadata: Record<string, unknown>;
  createdAt: string; url: string | null;
};
export type Transform = { w?: number; h?: number; fit?: "cover" | "contain" | "fill" | "inside" | "outside"; fmt?: "auto" | "webp" | "avif" | "jpeg" | "png"; q?: number; dpr?: number; blur?: number };

export class CosmicMedia {
  constructor(private opts: { baseUrl: string; apiKey: string; fetch?: typeof fetch }) {}

  private async req<T>(path: string, init: RequestInit = {}): Promise<T> {
    const f = this.opts.fetch ?? fetch;
    const res = await f(this.opts.baseUrl.replace(/\/$/, "") + path, {
      ...init, headers: { Authorization: `Bearer ${this.opts.apiKey}`, ...(init.headers as any) },
    });
    if (!res.ok) throw new Error(`cosmic-media ${res.status}: ${await res.text()}`);
    return (res.status === 204 ? undefined : res.json()) as T;
  }

  upload(file: Blob, opts: { filename?: string; folder?: string; visibility?: "public" | "private"; metadata?: Record<string, unknown>; compress?: boolean } = {}) {
    const fd = new FormData();
    if (opts.folder) fd.append("folder", opts.folder);
    if (opts.visibility) fd.append("visibility", opts.visibility);
    if (opts.metadata) fd.append("metadata", JSON.stringify(opts.metadata));
    fd.append("file", file, opts.filename ?? "upload");
    const q = opts.compress === undefined ? "" : `?compress=${opts.compress}`;
    return this.req<MediaFile>(`/v1/files${q}`, { method: "POST", body: fd });
  }

  /** For large files: uploads directly to R2 via a presigned URL. */
  async uploadLarge(file: Blob, opts: { filename?: string; contentType: string; folder?: string; visibility?: "public" | "private"; metadata?: Record<string, unknown> }) {
    const p = await this.req<{ id: string; uploadUrl: string; headers: Record<string, string> }>("/v1/files/presign", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...opts, size: file.size }),
    });
    const put = await (this.opts.fetch ?? fetch)(p.uploadUrl, { method: "PUT", headers: p.headers, body: file });
    if (!put.ok) throw new Error(`R2 upload failed: ${put.status}`);
    return this.req<MediaFile>(`/v1/files/${p.id}/complete`, { method: "POST" });
  }

  get(id: string) { return this.req<MediaFile>(`/v1/files/${id}`); }
  list(q: { folder?: string; recursive?: boolean; mime?: string; limit?: number; cursor?: string } = {}) {
    const s = new URLSearchParams(Object.entries(q).filter(([, v]) => v != null).map(([k, v]) => [k, String(v)]));
    return this.req<{ items: MediaFile[]; nextCursor: string | null }>(`/v1/files?${s}`);
  }
  folders() { return this.req<{ service: string; folders: { folder: string; count: number; bytes: number }[] }>("/v1/folders"); }
  update(id: string, body: { visibility?: "public" | "private"; metadata?: Record<string, unknown> }) {
    return this.req<MediaFile>(`/v1/files/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  }
  delete(id: string) { return this.req<void>(`/v1/files/${id}`, { method: "DELETE" }); }
  signedUrl(id: string, opts: Transform & { expires?: number } = {}) {
    const s = new URLSearchParams(Object.entries(opts).map(([k, v]) => [k, String(v)]));
    return this.req<{ url: string; expiresIn: number }>(`/v1/files/${id}/signed-url?${s}`);
  }
  /** Build a transform URL for a public file (no request made). */
  static imageUrl(fileUrl: string, t: Transform) {
    const u = new URL(fileUrl);
    for (const [k, v] of Object.entries(t)) if (v != null) u.searchParams.set(k, String(v));
    return u.toString();
  }
}
