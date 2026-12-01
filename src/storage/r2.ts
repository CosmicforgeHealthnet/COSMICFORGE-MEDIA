import {
  S3Client, GetObjectCommand, ListObjectsV2Command, HeadObjectCommand, DeleteObjectsCommand, PutObjectCommand,
} from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import type { Readable } from "node:stream";
import { config } from "../config.js";

const c = config();
// R2 speaks the S3 API; region must be "auto".
export const s3 = new S3Client({
  region: "auto",
  endpoint: c.R2_ENDPOINT,
  forcePathStyle: true,
  credentials: { accessKeyId: c.R2_ACCESS_KEY_ID, secretAccessKey: c.R2_SECRET_ACCESS_KEY },
});
const Bucket = c.R2_BUCKET;

export async function putObject(key: string, body: Buffer | Readable, opts: { contentType: string; contentEncoding?: string }) {
  // lib-storage handles multipart automatically for large streams.
  await new Upload({
    client: s3,
    params: { Bucket, Key: key, Body: body, ContentType: opts.contentType, ContentEncoding: opts.contentEncoding },
  }).done();
}

export async function getObject(key: string, range?: string) {
  const res = await s3.send(new GetObjectCommand({ Bucket, Key: key, Range: range }));
  return res;
}

export async function getObjectBuffer(key: string): Promise<Buffer | null> {
  try {
    const res = await s3.send(new GetObjectCommand({ Bucket, Key: key }));
    return Buffer.from(await res.Body!.transformToByteArray());
  } catch (e: any) {
    if (e?.name === "NoSuchKey" || e?.$metadata?.httpStatusCode === 404) return null;
    throw e;
  }
}

export async function headObject(key: string) {
  try {
    return await s3.send(new HeadObjectCommand({ Bucket, Key: key }));
  } catch (e: any) {
    if (e?.$metadata?.httpStatusCode === 404) return null;
    throw e;
  }
}

export async function deleteObjects(keys: string[]) {
  if (!keys.length) return;
  await s3.send(new DeleteObjectsCommand({ Bucket, Delete: { Objects: keys.map((Key) => ({ Key })) } }));
}

export function presignPut(key: string, contentType: string, expiresIn = 3600) {
  return getSignedUrl(s3, new PutObjectCommand({ Bucket, Key: key, ContentType: contentType }), { expiresIn });
}

/** Delete every object under a prefix (paged, 1000 at a time). Returns count deleted. */
export async function deletePrefix(prefix: string): Promise<number> {
  let token: string | undefined, n = 0;
  do {
    const res = await s3.send(new ListObjectsV2Command({ Bucket, Prefix: prefix, ContinuationToken: token }));
    const keys = (res.Contents ?? []).map((o) => o.Key!).filter(Boolean);
    await deleteObjects(keys);
    n += keys.length;
    token = res.IsTruncated ? res.NextContinuationToken : undefined;
  } while (token);
  return n;
}
