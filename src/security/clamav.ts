/**
 * clamd INSTREAM client — same protocol and verdict parsing as KarryGo
 * internal/integrations/clamav/scanner.go. Any non-verified reply is an error (fail closed).
 */
import { connect } from "node:net";

export type ScanResult = { safe: boolean; reason?: string };
export type Scanner = { name: string; scan(content: Buffer): Promise<ScanResult> };

export class ScannerUnavailable extends Error {}

export function clamavScanner(opts: { host: string; port: number; timeoutMs: number; maxBytes: number }): Scanner {
  return {
    name: "clamav",
    scan(content) {
      if (!content.length || content.length > opts.maxBytes) return Promise.reject(new ScannerUnavailable("unsupported scan size"));
      return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        let size = 0, done = false;
        const finish = (fn: () => void) => { if (!done) { done = true; clearTimeout(timer); sock.destroy(); fn(); } };
        const sock = connect({ host: opts.host, port: opts.port });
        const timer = setTimeout(() => finish(() => reject(new ScannerUnavailable("scanner timeout"))), opts.timeoutMs);
        sock.on("error", () => finish(() => reject(new ScannerUnavailable("scanner unavailable"))));
        sock.on("connect", () => {
          sock.write("zINSTREAM\0");
          for (let off = 0; off < content.length; off += 32 * 1024) {
            const part = content.subarray(off, off + 32 * 1024);
            const len = Buffer.alloc(4); len.writeUInt32BE(part.length);
            sock.write(len); sock.write(part);
          }
          sock.write(Buffer.alloc(4));
        });
        sock.on("data", (d: Buffer) => {
          size += d.length; chunks.push(d);
          if (size > 4096) finish(() => reject(new ScannerUnavailable("scanner reply too large")));
        });
        sock.on("end", () => finish(() => {
          const reply = Buffer.concat(chunks).toString("latin1");
          if (reply === "stream: OK\0") return resolve({ safe: true });
          if (reply.startsWith("stream: ") && reply.endsWith(" FOUND\0") && reply.split("\0").length === 2) {
            return resolve({ safe: false, reason: "CLAMAV_THREAT_DETECTED" });
          }
          reject(new ScannerUnavailable("scanner returned an unverified verdict"));
        }));
      });
    },
  };
}
