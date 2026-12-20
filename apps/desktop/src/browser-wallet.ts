import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { browserPage } from "./browser-wallet-page";
import { type BrowserDecision, browserReview } from "./browser-wallet-review";
import { ControlError } from "./control/endpoint";

export type { BrowserDecision } from "./browser-wallet-review";

const host = "127.0.0.1";

// The URL fragment is consumed by the page and never included in an HTTP
// request path. Only one review and one result can use this listener.
export async function browserSign(
  request: BrowserDecision,
  signal: AbortSignal,
  open: (url: string) => Promise<void>,
): Promise<Uint8Array> {
  if (signal.aborted) throw new ControlError("cancelled");
  const review = browserReview(request);
  const proofBytes = review.documents?.length === 2 ? 130 : 65;
  const capability = randomBytes(32).toString("base64url");
  return new Promise((resolve, reject) => {
    let origin = "";
    let stage: "issued" | "reviewed" | "answering" = "issued";
    let finished = false;
    const complete = (result: Uint8Array | ControlError) => {
      if (finished) return;
      finished = true;
      signal.removeEventListener("abort", cancel);
      clearTimeout(timer);
      server.close();
      server.closeAllConnections();
      if (result instanceof ControlError) reject(result);
      else resolve(result);
    };
    const cancel = () => complete(new ControlError("cancelled"));
    const expire = () => complete(new ControlError("timeout"));
    const server = createServer({ headersTimeout: 5000, requestTimeout: 5000, maxHeaderSize: 8192 }, (req, res) => {
      const deny = () => res.writeHead(403).end();
      const headers = req.headers;
      res.setHeader("Connection", "close");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
      res.setHeader("X-Frame-Options", "DENY");
      if (finished || req.socket.remoteAddress !== host || `http://${headers.host}` !== origin ||
          headers["transfer-encoding"] || headers["content-encoding"] || headers.upgrade) return deny();
      if (req.method === "GET" && req.url === "/" && !headers["content-length"] && stage === "issued") {
        const nonce = randomBytes(18).toString("base64");
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.setHeader("Content-Security-Policy",
          `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`);
        return res.end(browserPage(nonce));
      }
      if (req.method !== "POST" || headers.origin !== origin || headers["x-bunker-review"] !== capability ||
          (headers["sec-fetch-site"] && headers["sec-fetch-site"] !== "same-origin")) return deny();
      if (Date.now() >= review.expires) return expire();
      const length = headers["content-length"] ?? "0";
      if (req.url === "/review" && length === "0" && stage === "issued") {
        stage = "reviewed";
        res.setHeader("Content-Type", "application/json");
        return res.end(JSON.stringify(review));
      }
      if (stage !== "reviewed") return deny();
      // Recheck before each wallet prompt. The app can withdraw consent
      // while the user is in the browser or approving the first signature.
      if (req.url === "/ready" && length === "0") return res.writeHead(204).end();
      if (req.url === "/cancel" && length === "0") {
        stage = "answering";
        res.writeHead(204).end(cancel);
        return;
      }
      if (req.url !== "/signature" || length !== String(proofBytes * 2)) return deny();
      stage = "answering";
      let hex = "";
      req.setEncoding("latin1");
      req.on("error", cancel);
      req.on("data", chunk => { hex += chunk; });
      req.on("end", () => {
        if (finished || Date.now() >= review.expires) return expire();
        if (hex.length !== proofBytes * 2 || !/^([a-f0-9]{128}1[bc]){1,2}$/.test(hex)) {
          res.writeHead(400).end(() => complete(new ControlError("denied")));
          return;
        }
        // Only the daemon may accept these signatures for the pending action.
        res.writeHead(204).end(() => complete(Buffer.from(hex, "hex")));
      });
    });
    const timer = setTimeout(expire, review.expires - Date.now());
    signal.addEventListener("abort", cancel, { once: true });
    server.on("error", () => complete(new ControlError("unavailable")));
    server.maxConnections = 8;
    server.setTimeout(5000, socket => socket.destroy());
    server.listen(0, host, () => {
      if (finished) {
        server.close();
        return;
      }
      const bound = server.address();
      if (!bound || typeof bound === "string" || bound.address !== host) {
        complete(new ControlError("unavailable"));
        return;
      }
      origin = `http://${host}:${bound.port}`;
      void Promise.resolve().then(() => open(`${origin}/#${capability}`))
        .catch(() => complete(new ControlError("unavailable")));
    });
  });
}
