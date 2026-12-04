/** R2 storage for KarryGo objects. Keys live under the `karrygo/` prefix; the KarryGo storage_path is kept as-is beneath it. */
import { config } from "../../config.js";
import { putObject, getObjectBuffer, deleteObjects } from "../../storage/r2.js";

export const KARRYGO_PREFIX = "karrygo/";
export const bucketName = () => config().R2_BUCKET;
const k = (path: string) => KARRYGO_PREFIX + path;

export const kstorage = {
  async put(path: string, body: Buffer, contentType: string) { await putObject(k(path), body, { contentType }); },
  async get(path: string): Promise<Buffer | null> { return getObjectBuffer(k(path)); },
  async del(path: string) { await deleteObjects([k(path)]); },
};
