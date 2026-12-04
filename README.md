# COSMIC_MEDIA

A media service any of your apps can plug into. It uploads, compresses, stores (in Cloudflare R2), transforms and serves files.

- **Any file type** is stored. Images are processed with `sharp`.
- **Per-service grouping**: a service named `log` stores everything under `log/…` in R2, with optional sub-folders (`log/avatars/…`).
- **Compression on upload**: images are re-encoded to WebP (configurable) with EXIF stripped; text files are stored brotli-compressed. Already-compressed formats are left as they are.
- **On-the-fly image transforms** through URL params, with variants cached in R2.
- **Private files** through HMAC-signed, expiring URLs.

Live (pilot): **https://media.cosmicforgetech.com** · Admin: **https://media.cosmicforgetech.com/admin**

## How apps use CF Media (plain-language workflow)

Think of CF Media as a **shared, secure warehouse for files**. Each app has its own locked section, and only someone holding that app's key can get into it.

### 1. Getting access (one time)
- An admin opens the CF Media admin page and **registers the app**, for example "Karryam".
- CF Media gives that app a **secret key**, like a key card. It is shown only once.
- The key goes in the app's **backend server settings only**. It never goes into a mobile app or website, where users could find it.

### 2. Storing a file
1. A user takes an action in the app, such as a driver uploading their photo.
2. The file goes to **the app's own server** first.
3. The app's server sends it to CF Media along with its key, saying "store this in the `drivers` folder."
4. CF Media checks the key, checks what kind of file it really is, shrinks images, and stores the file safely in the cloud (R2).
5. CF Media sends back a **receipt**: a file ID and, for public files, a link.
6. The app saves that **file ID** in its own database, next to the driver's record.

> The app keeps the receipt. CF Media keeps the file.

### 3. Showing a file
- **Public files** (food photos, shop images, avatars): the app uses the link directly in its pages. To get a different size, it adds it to the link, e.g. `…?w=300` for a small thumbnail. CF Media resizes it on the fly.
- **Private files** (licences, signatures, receipts): there's no permanent link. When an allowed user needs to see one, the app's server asks CF Media for a **temporary link** that stops working after a few minutes, then hands that to the user. A copied link soon becomes useless.

### 4. Deleting a file
The app's server tells CF Media "delete file X." CF Media removes the original and every resized copy.

### Internal vs external apps

| | **Internal** (Karryam, HealthNet, CF Meet…) | **External** (partners, outside customers) |
|---|---|---|
| How they get access | Platform team registers them | Same: they get their own registered section and key |
| What they can see | Only their own files | Only their own files; never anyone else's |
| How they connect | Same steps as above, from their backend | Same steps. Today that means a backend talking to `https://media.cosmicforgetech.com` |
| What's not ready yet | — | Sign-up, usage limits and billing for outsiders. The PRD lists these as later, so for now each one is onboarded by hand like an internal app. |

### The rules
1. **One app, one key, one section.** Apps can never reach each other's files.
2. **Keys stay on servers.** Phones and browsers only ever get temporary links.
3. **Apps keep the file ID, not the file.** Links can change; the ID doesn't.
4. **Sensitive data waits** (medical records, IDs, KYC documents) until the pilot gets encryption and virus scanning.

The technical details for each step are in [API](#api) and [SDK](#sdk-sdk) below.

## Run locally

```bash
cp .env.example .env
```

```bash
docker compose up -d postgres minio minio-init
```

```bash
npm install && npm run db:migrate
```

```bash
npm run create-service -- "Log"
```

```bash
npm run dev
```

`create-service` prints an API key once. Store it in the consuming service's secrets.

### Using real Cloudflare R2
In the Cloudflare dashboard, go to R2, create a bucket, then **Manage R2 API Tokens** and create a token with Object Read & Write. Then set:
```
R2_ENDPOINT=https://<ACCOUNT_ID>.r2.cloudflarestorage.com
R2_ACCESS_KEY_ID=...
R2_SECRET_ACCESS_KEY=...
R2_BUCKET=<bucket>
```
For `uploadLarge` (browser to R2 direct), add a CORS rule on the bucket that allows `PUT` from your app origins.

## API

All `/v1` calls need `Authorization: Bearer <api_key>`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/files?compress=true\|false` | Multipart upload. Fields: `file`, `folder`, `visibility` (`public`/`private`), `metadata` (JSON) |
| POST | `/v1/files/presign` | `{contentType, size, filename?, folder?, visibility?}` returns a presigned PUT URL to R2 |
| POST | `/v1/files/:id/complete` | Finalize a presigned upload |
| GET | `/v1/files?folder=avatars&recursive=true&mime=image/*&limit=50&cursor=` | List files |
| GET | `/v1/folders` | Folders with file counts and bytes |
| GET / PATCH / DELETE | `/v1/files/:id` | Read, update (visibility/metadata), or delete |
| GET | `/v1/files/:id/signed-url?expires=3600&w=400` | Signed URL for a private file |
| GET | `/m/:id` or `/m/:service/:folder/:id` | Serve a file (public, or signed if private) |

### Image transforms
`/m/log/avatars/<id>?w=400&h=400&fit=cover&fmt=auto&q=80&dpr=2&blur=5`
- `fmt=auto` picks AVIF or WebP based on the browser's `Accept` header
- Widths snap to a fixed set (≤4096) so the cache can't be flooded with variants
- Other files support `Range` requests (video seeking). Add `?download` to force a download.

### Admin dashboard: `http://localhost:8080/admin`
Sign in with `ADMIN_API_KEY` from `.env`. From there you can:
- **Overview:** total files, storage used, compression savings, and a breakdown per service
- **Files:** browse every service's files (filter by service, folder, type or name), view, download, upload (drag and drop), copy links, switch public/private, edit metadata, delete one or many
- **Services:** create services (the key is shown once), change compression and upload settings, see folders, issue, revoke and rotate keys, purge the image cache, and delete a service with all its files

### Admin API (`Authorization: Bearer $ADMIN_API_KEY`)
| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/api/stats` | Totals plus per-service storage |
| GET / POST | `/admin/api/services` | List services / create one `{name, slug?, settings?}` (returns its key) |
| GET / PATCH | `/admin/api/services/:slug` | Details (keys, folders) / update name and settings |
| DELETE | `/admin/api/services/:slug?confirm=<slug>` | Delete the service and **every** R2 object under `<slug>/` |
| POST | `/admin/api/services/:slug/keys` | New key `{revokeExisting?}` |
| DELETE | `/admin/api/keys/:id` | Revoke a key |
| GET | `/admin/api/files?service=&folder=&recursive=&mime=&search=&cursor=` | Browse files across services |
| POST | `/admin/api/services/:slug/files` | Upload into any service |
| GET / PATCH / DELETE | `/admin/api/files/:id` | View (includes a 15-minute `previewUrl`), update, delete |
| POST | `/admin/api/files/bulk-delete` | `{ids: [...]}` |
| POST | `/admin/api/cache/purge` | `{service?}` clears cached image variants |

## SDK (`sdk/`)

```ts
import { CosmicMedia } from "@cosmic/media-client";
const media = new CosmicMedia({ baseUrl: "https://media.example.com", apiKey: process.env.MEDIA_KEY! });

const f = await media.upload(blob, { filename: "me.jpg", folder: "avatars" });
// f.url -> https://media.example.com/m/log/avatars/<id>; f.savedPercent -> e.g. 78
const thumb = CosmicMedia.imageUrl(f.url!, { w: 200, h: 200, fmt: "auto" });
```

## Production notes
- Put Cloudflare (proxied DNS) in front of the service. Public responses are `immutable`, so the CDN absorbs repeat traffic.
- Variants are cached at `<service>/_cache/<id>/…`. Add an R2 lifecycle rule for those (e.g. expire after 30 days) to trim stale variants.

## Deploying (VPS)
```bash
cp .env deploy/.env.prod   # only R2_* lines are used; file is git-ignored
scripts/deploy.sh 173.249.30.55 media.cosmicforgetech.com
```
Creates `/opt/cosmicforge-media` (compose project `cfmedia`: app on `127.0.0.1:18200` + its own Postgres). Admin key and other secrets are generated on the server in `/opt/cosmicforge-media/.env`. nginx template: `deploy/nginx/media.conf.template`.
Rollback: `cd /opt/cosmicforge-media/app && docker compose -p cfmedia -f docker-compose.prod.yml down`.
