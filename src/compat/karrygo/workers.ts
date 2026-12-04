/** Outbox delivery (events/worker.go + http_publisher.go) and maintenance (expire grants/uploads/nonces). */
import type { FastifyBaseLogger } from "fastify";
import { hostname } from "node:os";
import { ksql } from "./db.js";
import { repo } from "./repo.js";
import { policy } from "./service.js";
import { signHeaders } from "../../auth/serviceAuth.js";

const owner = `cfmedia-${hostname()}-${process.pid}`;

export async function outboxPass(log?: FastifyBaseLogger) {
  const o = policy.outbox;
  await ksql`UPDATE media_outbox SET lease_owner=NULL, lease_expires_at=NULL WHERE lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL AND lease_expires_at < now()`;
  const records = await ksql`UPDATE media_outbox SET lease_owner=${owner}, lease_expires_at = now() + make_interval(secs => ${o.leaseSeconds})
    WHERE id IN (SELECT id FROM media_outbox WHERE status='PENDING' AND available_at <= now()
      AND (lease_expires_at IS NULL OR lease_expires_at < now()) ORDER BY available_at LIMIT ${o.batch} FOR UPDATE SKIP LOCKED)
    RETURNING id, payload`;
  const url = new URL(o.targetUrl + o.path);
  for (const r of records) {
    const body = Buffer.from(JSON.stringify(r.payload));
    try {
      const headers = signHeaders("media-file-service", Buffer.from(o.secret), "POST", url.pathname + url.search, body);
      const res = await fetch(url, { method: "POST", body, signal: AbortSignal.timeout(o.timeoutMs),
        headers: { ...headers, "Content-Type": "application/json", "X-Event-ID": r.id, "Idempotency-Key": r.id } });
      await res.arrayBuffer().catch(() => {});
      if (!(res.status === 409 || (res.status >= 200 && res.status < 300))) throw new Error(`outbox: consumer returned http_${res.status}`);
      await ksql`UPDATE media_outbox SET status='PUBLISHED', published_at=now(), lease_owner=NULL, lease_expires_at=NULL WHERE id=${r.id} AND lease_owner=${owner}`;
    } catch (e) {
      const msg = String((e as Error).message ?? e).slice(0, 300);
      await ksql`UPDATE media_outbox SET attempts = attempts + 1, last_error_redacted=${msg},
        status = CASE WHEN attempts + 1 >= ${o.maxAttempts} THEN 'DEAD_LETTERED' ELSE status END,
        available_at = now() + make_interval(secs => LEAST(300, power(2, attempts + 1))), lease_owner=NULL, lease_expires_at=NULL
        WHERE id=${r.id} AND lease_owner=${owner}`;
      log?.warn({ event: r.id }, "media outbox delivery failed");
    }
  }
  return records.length;
}

export function startKarrygoWorkers(log: FastifyBaseLogger) {
  const w = policy.workers;
  if (w.enabled) {
    setInterval(async () => {
      try { if (await repo.acquireLease("media-maintenance", owner, w.leaseSeconds)) await repo.maintenancePass(w.batch); }
      catch (e) { log.warn({ err: e }, "media maintenance pass failed"); }
    }, w.intervalMs).unref();
  }
  if (policy.outbox.enabled) {
    if (!policy.outbox.targetUrl || !policy.outbox.secret) throw new Error("MEDIA_FILE_OUTBOX_TARGET_URL and MEDIA_FILE_OUTBOX_SECRET are required when MEDIA_FILE_OUTBOX_ENABLED");
    let running = false;
    setInterval(async () => {
      if (running) return; running = true;
      try { await outboxPass(log); } catch (e) { log.warn({ err: e }, "media outbox pass failed"); } finally { running = false; }
    }, policy.outbox.intervalMs).unref();
  }
}
