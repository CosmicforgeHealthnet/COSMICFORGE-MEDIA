import postgres from "postgres";
import { config } from "../../config.js";

/** Pool pinned to the `karrygo` schema: KarryGo's own tables live there, unchanged. */
export const ksql = postgres(config().DATABASE_URL, { max: 10, connection: { search_path: "karrygo" } });
