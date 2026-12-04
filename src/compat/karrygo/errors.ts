/** apperrors + httpx envelopes from KarryGo shared/go, reproduced for wire compatibility. */
import type { FastifyReply, FastifyRequest } from "fastify";
import { randomUUID } from "node:crypto";

export type FieldViolation = { field: string; message: string };

export class AppError extends Error {
  retryable = false;
  fields?: FieldViolation[];
  details?: Record<string, unknown>;
  constructor(public status: number, public code: string, message: string) { super(message); }
}

export const E = {
  badRequest: (m: string) => new AppError(400, "bad_request", m),
  validation: (m: string, fields: FieldViolation[]) => Object.assign(new AppError(422, "validation_failed", m), { fields }),
  unauthorized: (m: string) => new AppError(401, "unauthorized", m),
  forbidden: (m: string) => new AppError(403, "forbidden", m),
  notFound: (m: string) => new AppError(404, "not_found", m),
  conflict: (m: string) => new AppError(409, "conflict", m),
  unavailable: (m: string) => Object.assign(new AppError(503, "service_unavailable", m), { retryable: true }),
  internal: () => new AppError(500, "internal_error", "Something went wrong. Please try again."),
};

/** X-Request-ID echo, same validation as httpx.RequestID(). */
export function requestId(req: FastifyRequest, reply: FastifyReply): string {
  const existing = (req as any).karrygoRequestId as string | undefined;
  if (existing) return existing;
  let id = String(req.headers["x-request-id"] ?? "");
  if (!id || id.length > 128 || /[^\x21-\x7e]/.test(id)) id = randomUUID();
  (req as any).karrygoRequestId = id;
  reply.header("X-Request-ID", id);
  return id;
}

/** httpx.RespondError envelope: {success:false,error:{code,message,retryable,request_id,fields?,details?}} */
export function sendHttpxError(req: FastifyRequest, reply: FastifyReply, err: unknown) {
  const e = err instanceof AppError ? err : E.internal();
  if (!(err instanceof AppError)) req.log.error(err);
  const body: Record<string, unknown> = { code: e.code, message: e.message, retryable: e.retryable };
  const rid = requestId(req, reply);
  if (rid) body.request_id = rid;
  if (e.fields?.length) body.fields = e.fields;
  if (e.details) body.details = e.details;
  return reply.code(e.status).send({ success: false, error: body });
}

export const ok = (reply: FastifyReply, data: unknown, status = 200) => reply.code(status).send({ success: true, data });
