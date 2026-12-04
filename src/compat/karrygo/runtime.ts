/** Shared runtime for the KarryGo compat layer: config, key ring, scanner. */
import { loadKarrygoConfig } from "./config.js";
import { KeyRing } from "../../security/crypto.js";
import { clamavScanner, type Scanner } from "../../security/clamav.js";

export const kcfg = loadKarrygoConfig();
export const keyRing: KeyRing | undefined = kcfg.encryptionKeys.length ? new KeyRing(kcfg.encryptionKeys) : undefined;
export const scanner: Scanner | undefined = kcfg.scanner
  ? clamavScanner({ ...kcfg.scanner, maxBytes: Math.max(kcfg.maxUploadBytes, 100 * 1024 * 1024) })
  : undefined;
