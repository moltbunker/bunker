import { once } from "node:events";
import { expect, test, vi } from "vitest";
import { type BrowserDecision, browserSign } from "./browser-wallet";
import { browserReview } from "./browser-wallet-review";

const addr = (digit: string) => `0x${digit.repeat(40)}`;
const hash = (digit: string) => `0x${digit.repeat(64)}`;
const payer = addr("a");
const token = addr("1");
const escrow = addr("2");
const sponsor = addr("3");
const prefix = ["31337", payer, hash("8"), token, escrow, sponsor];
const time = () => Math.floor(Date.now() / 1000);
const proof = `${"1".repeat(128)}1b`;

function pair(): BrowserDecision {
  return { payer, decision: ["Bunker-local-pair-v1", ...prefix, hash("6"), hash("7"), time() + 150].join(":") };
}

function payment() {
  const deadline = String(time() + 600);
  const domain = { name: "BunkerAgentEscrow", version: "2", chainId: 31337, verifyingContract: escrow };
  const names = (fields: string[]) => fields.map(field => {
    const [name, type] = field.split(" ");
    return { name, type };
  });
  const EIP712Domain = names(["name string", "version string", "chainId uint256", "verifyingContract address"]);
  const decision = ["Bunker-local-pay-v1", ...prefix, "reserve", hash("d"), hash("e"),
    addr("4"), addr("5"), addr("6"), "1000000000000000001", "2", "7", "3", deadline, time() + 150].join(":");
  return {
    payer,
    decision,
    typedData: {
      domain, primaryType: "Sponsored",
      types: { EIP712Domain, Sponsored: names(["payer address", "sponsor address", "nonce uint256", "deadline uint256", "callHash bytes32"]) },
      message: { payer, sponsor, nonce: "7", deadline, callHash: hash("c") },
    },
    permitTypedData: {
      domain: { name: "Bunker Token", version: "1", chainId: 31337, verifyingContract: token },
      primaryType: "Permit",
      types: { EIP712Domain, Permit: names(["owner address", "spender address", "value uint256", "nonce uint256", "deadline uint256"]) },
      message: { owner: payer, spender: escrow, value: "6000000000000000006", nonce: "3", deadline },
    },
  };
}

async function begin(request: BrowserDecision) {
  const abort = new AbortController();
  let arrived: (url: URL) => void = () => {};
  const ready = new Promise<URL>(resolve => { arrived = resolve; });
  const result = browserSign(request, abort.signal, async link => arrived(new URL(link)));
  const outcome = result.catch((error: unknown) => error);
  const url = await Promise.race([ready, result.then(() => { throw Error("missing handoff"); })]);
  const post = (path: string, body = "", origin = url.origin, cap = url.hash.slice(1)) =>
    fetch(url.origin + path, { method: "POST", headers: { Origin: origin, "X-Bunker-Review": cap }, body });
  return { abort, url, post, result, outcome };
}

test("only exact local payment documents reach the browser", async () => {
  const good = payment();
  expect(browserReview(good)).toMatchObject({
    payer, amount: "6.000000000000000006 BUNKER", documents: [good.typedData, good.permitTypedData],
  });
  const noSpend = { payer, decision: good.decision.replace(":reserve:", ":refund:").replace(":2:7:3:", ":0:7:0:"), typedData: good.typedData };
  expect(browserReview(noSpend).documents).toHaveLength(1);
  const launch = vi.fn();
  const signal = new AbortController().signal;
  const badSpend = payment();
  badSpend.permitTypedData.message.spender = sponsor;
  const badAmount = payment();
  badAmount.permitTypedData.message.value = "6000000000000000007";
  const badSchema = payment();
  badSchema.typedData.types.Sponsored.reverse();
  const badChain = payment();
  badChain.typedData.domain.chainId = 8453;
  const badToken = payment();
  badToken.permitTypedData.domain.verifyingContract = escrow;
  for (const bad of [badSpend, badAmount, badSchema, badChain, badToken,
    { ...noSpend, permitTypedData: good.permitTypedData },
    { ...good, decision: good.decision.replace(":reserve:", ":withdraw:") },
    { ...pair(), payer: sponsor }, { ...pair(), typedData: good.typedData },
    { ...pair(), decision: pair().decision.replace(":31337:", ":8453:") },
    { ...pair(), decision: pair().decision.replace(/:\d+$/, ":1") },
  ]) await expect(browserSign(bad, signal, launch)).rejects.toThrow();
  expect(launch).not.toHaveBeenCalled();
});

test("one-use review and signature stay on the generated loopback origin", async () => {
  const request = pair();
  const { abort, url, post, result } = await begin(request);
  try {
    expect(url.hostname).toBe("127.0.0.1");
    const page = await fetch(url);
    expect(page.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(page.headers.get("cache-control")).toBe("no-store");
    const text = await page.text();
    expect(text).not.toContain(payer);
    expect(text).not.toContain(url.hash.slice(1));
    expect((await post("/signature", proof)).status).toBe(403);
    expect((await post("/review", "", "http://localhost:9000")).status).toBe(403);
    expect((await post("/review", "", url.origin, "wrong")).status).toBe(403);
    const review = await post("/review");
    expect(await review.json()).toMatchObject({ personal: `0x${Buffer.from(request.decision).toString("hex")}` });
    expect((await post("/review")).status).toBe(403);
    expect((await post("/signature", proof + proof)).status).toBe(403);
    expect((await post("/signature", proof)).status).toBe(204);
    expect(Buffer.from(await result).toString("hex")).toBe(proof);
    await expect(fetch(url)).rejects.toThrow();
  } finally { abort.abort(); }
});

test("a closed, cancelled or malformed review cannot release a signature", async () => {
  for (const mode of ["close", "cancel", "invalid"]) {
    const { abort, url, post, outcome } = await begin(pair());
    try {
      expect((await post("/review")).status).toBe(200);
      if (mode === "close") abort.abort();
      else if (mode === "cancel") expect((await post("/cancel")).status).toBe(204);
      else expect((await post("/signature", "f".repeat(130))).status).toBe(400);
      expect(await outcome).toMatchObject({ state: mode === "invalid" ? "denied" : "cancelled" });
      await expect(fetch(url)).rejects.toThrow();
    } finally { abort.abort(); }
  }
  await expect(browserSign(pair(), new AbortController().signal, async () => {
    throw Error("synthetic launcher error");
  })).rejects.toMatchObject({ state: "unavailable", message: "unavailable" });
});

// Opt in on a Mac with Chrome installed. No extension, personal Chrome
// profile, external resolution, published debugging port or real signer.
test.runIf(process.env.BUNKER_BROWSER_TEST === "1")(
  "the one-shot Chrome page requests only the approved EIP-1193 signatures",
  async () => {
    const { spawn } = await import("node:child_process");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const home = mkdtempSync(join(tmpdir(), "wallet-test-"));
    const chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", [
      "--headless", "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      "--disable-sync", "--disable-extensions", "--disable-default-apps", "--disable-component-update",
      "--disable-breakpad", "--no-proxy-server", "--no-pings", "--password-store=basic", "--use-mock-keychain",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      "--remote-debugging-pipe", `--user-data-dir=${home}`, "about:blank",
    ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"], env: { HOME: home, TMPDIR: home, PATH: process.env.PATH } });
    const timer = setTimeout(() => chrome.kill("SIGKILL"), 35_000);
    try {
      await once(chrome, "spawn");
      const commands = chrome.stdio[3] as import("node:stream").Writable;
      const replies = (chrome.stdio[4] as import("node:stream").Readable).setEncoding("utf8")[Symbol.asyncIterator]();
      let id = 0, pending = "";
      async function send(method: string, params = {}, sessionId?: string) {
        commands.write(`${JSON.stringify({ id: ++id, method, params, sessionId })}\0`);
        for (;;) {
          let cut = pending.indexOf("\0");
          while (cut < 0) {
            const next = await replies.next();
            if (next.done) throw Error("test browser closed");
            pending += next.value;
            cut = pending.indexOf("\0");
          }
          const frame = JSON.parse(pending.slice(0, cut));
          pending = pending.slice(cut + 1);
          if (frame.id !== id) continue;
          if (frame.error) throw Error("test browser request failed");
          return frame.result;
        }
      }
      for (const mode of ["pair", "payment", "cancel", "app-cancel", "wrong-chain", "wrong-address", "switch", "disconnect", "reject"]) {
        const { targetId } = await send("Target.createTarget", { url: "about:blank" });
        const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
        const page = (name: string, args: object) => send(name, args, sessionId);
        const evaluate = async (expression: string) => {
          const result = await page("Runtime.evaluate", { expression, returnByValue: true });
          if (result.exceptionDetails) throw Error("browser script failed");
          return result.result.value;
        };
        const req = mode === "pair" || mode === "cancel" ? pair() : payment();
        const { url, outcome, abort } = await begin(req);
        try {
          const source = `
            window.calls = [];
            const listeners = {};
            const mode = "${mode}";
            window.ethereum = {
              on: (event, fn) => { listeners[event] = fn; },
              removeListener: event => { delete listeners[event]; },
              async request({method, params}) {
                calls.push([method, params]);
                if (method === "eth_chainId") return mode === "wrong-chain" ? "0x2105" : "0x7a69";
                if (method === "eth_requestAccounts" || method === "eth_accounts")
                  return [mode === "wrong-address" ? "${sponsor}" : "${payer}"];
                if (mode === "switch") listeners.accountsChanged(["${sponsor}"]);
                if (mode === "disconnect") listeners.disconnect();
                if (mode === "reject") throw Error("synthetic wallet detail");
                return "0x${proof.slice(0, -2)}00";
              }
            };`;
          await page("Page.enable", {});
          await page("Page.addScriptToEvaluateOnNewDocument", { source });
          await page("Page.navigate", { url: url.href });
          for (let i = 0; i < 80; i++) {
            if (await evaluate("!!document.querySelector('#approve:not(:disabled)')")) break;
            await new Promise(resolve => setTimeout(resolve, 50));
          }
          expect(await evaluate("[location.hash === '', window.calls?.length, document.querySelector('#approve')?.disabled, document.title === 'Bunker · Wallet approval']"), mode)
            .toEqual([true, 0, false, true]);
          if (mode === "app-cancel") abort.abort();
          await evaluate(mode === "cancel" ? "document.querySelector('#cancel').click()" : "document.querySelector('#approve').click()");
          const result = await outcome;
          if (mode === "app-cancel") {
            for (let i = 0; i < 80; i++) {
              if (await evaluate("document.querySelector('#cancel').disabled")) break;
              await new Promise(resolve => setTimeout(resolve, 50));
            }
            expect(await evaluate("document.querySelector('#cancel').disabled && calls.every(c => c[0] !== 'eth_requestAccounts')")).toBe(true);
          }
          const signs = await evaluate("calls.filter(([method]) => method.includes('sign'))");
          if (mode === "pair" || mode === "payment") {
            expect(result).toBeInstanceOf(Uint8Array);
            expect(Buffer.from(result as Uint8Array).toString("hex")).toBe(proof.repeat(mode === "pair" ? 1 : 2));
            if (mode === "pair") expect(signs).toEqual([["personal_sign", [`0x${Buffer.from(req.decision).toString("hex")}`, payer]]]);
            else {
              expect(signs.map(([method, params]: [string, string[]]) => [method, params[0], JSON.parse(params[1] ?? "")]))
                .toEqual([["eth_signTypedData_v4", payer, req.typedData], ["eth_signTypedData_v4", payer, req.permitTypedData]]);
            }
          } else {
            expect(result).toMatchObject({ state: "cancelled" });
            expect(signs).toHaveLength(["switch", "disconnect", "reject"].includes(mode) ? 1 : 0);
          }
        } finally {
          abort.abort();
          await send("Target.closeTarget", { targetId });
        }
      }
      await send("Browser.close");
    } finally {
      if (chrome.exitCode === null && chrome.signalCode === null && chrome.pid) {
        chrome.kill();
        await once(chrome, "exit");
      }
      clearTimeout(timer);
      rmSync(home, { recursive: true, force: true, maxRetries: 3 });
    }
  }, 45_000,
);
