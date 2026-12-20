import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmod, mkdtemp, rmdir, unlink, writeFile } from "node:fs/promises";
import { createServer, type Socket } from "node:net";
import { join } from "node:path";
import { promisify } from "node:util";
import { withLocalTool } from "./local-node";
import type { PrivateRequest } from "./private-bridge";

declare const __BUNKER_CLI_SHA256__: string;
export type Review = (PrivateRequest | { action: "wallet-sign"; decision: string }) & {
  profile: string; profileID?: string; generation?: string; vault?: string; file?: string;
};

const openTerminal = async (path: string) => {
  await promisify(execFile)("/usr/bin/open", ["-b", "com.apple.Terminal", path], {
    timeout: 10_000, maxBuffer: 4096, env: {}, cwd: "/",
  });
};

// The launcher contains a one-use challenge, never arguments supplied by the
// renderer, paths selected by the owner, a signature or a recovery word.
function quote(text: string) {
  return `'${text.replaceAll("'", "'\\''")}'`;
}

export function terminalReview(request: Review, signal: AbortSignal, current: () => boolean) {
  const digest = typeof __BUNKER_CLI_SHA256__ === "string" ? __BUNKER_CLI_SHA256__ : "";
  return withLocalTool(process.resourcesPath, "bunker", digest, signal,
    cli => foreground(cli, request, signal, current));
}

// Kept independent of Electron to exercise the protocol over a real local
// socket and a disposable foreground terminal in integration tests.
export async function foreground(
  cli: string, request: Review, signal: AbortSignal, current: () => boolean,
  launch: (path: string) => Promise<void> = openTerminal,
): Promise<unknown> {
  const data = JSON.stringify(request);
  function valid() {
    try { return !signal.aborted && current(); } catch { return false; }
  }
  if (!valid() || Buffer.byteLength(data) >= 32768) throw new Error("stale");
  const dir = await mkdtemp("/private/tmp/bnk-review-");
  const path = join(dir, "review.sock");
  const command = join(dir, "Bunker.command");
  const token = randomBytes(32).toString("hex");
  const socketServer = createServer();
  let peer: Socket | undefined;
  let finish: (() => void) | undefined;
  try {
    await chmod(dir, 0o700);
    await writeFile(command, [
      "#!/bin/sh", "umask 077",
      `exec /usr/bin/env -i BUNKER_REVIEW_TOKEN=${token} ${quote(cli)} --desktop-review ${quote(path)}`, "",
    ].join("\n"), { flag: "wx", mode: 0o700 });
    return await new Promise<unknown>((resolve, reject) => {
      const fail = () => reject(new Error("review"));
      const clock = setInterval(() => { if (!valid()) fail(); }, 250);
      const timeout = setTimeout(() => reject(new Error("timeout")), 600_000);
      finish = () => {
        clearTimeout(timeout);
        clearInterval(clock);
        signal.removeEventListener("abort", fail);
      };
      signal.addEventListener("abort", fail, { once: true });
      if (!valid()) return fail();
      socketServer.on("error", fail);
      socketServer.on("connection", socket => {
        if (peer) { socket.destroy(); return; }
        peer = socket;
        socketServer.close();
        socket.on("error", fail);
        socket.setTimeout(8000, fail);
        let authorized = false;
        let reply = "";
        socket.setEncoding("utf8");
        socket.on("data", (chunk: string) => {
          reply += chunk;
          if (!authorized) {
            if (reply.length < 65) return;
            if (reply !== `${token}\n` || !valid()) return fail();
            authorized = true;
            reply = "";
            socket.setTimeout(0);
            socket.write(`${data}\n`);
          } else if (reply.length > 250 * 1024) fail();
        });
        socket.on("end", () => {
          try {
            if (!authorized || signal.aborted || !current()) return fail();
            resolve(JSON.parse(reply));
          } catch { fail(); }
        });
        socket.on("close", fail);
      });
      socketServer.listen(path, () => {
        if (!valid()) return fail();
        void Promise.resolve().then(() => launch(command)).catch(fail);
      });
    });
  } finally {
    finish?.();
    peer?.destroy();
    if (socketServer.listening) socketServer.close();
    await unlink(command).catch(() => undefined);
    await unlink(path).catch(() => undefined);
    await rmdir(dir).catch(() => undefined);
  }
}
