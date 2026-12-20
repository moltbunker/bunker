// Disposable Electron test only. Drive the shipped screen, preload, purchase
// handler and loopback wallet page. File picks, native prompts, the injected
// provider and the private Linux socket use isolated test fixtures.
import { app, BrowserWindow, ipcMain, net, protocol, session } from "electron";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { assetPath, entryURL } from "../../../apps/desktop/src/assets";
import { browserSign } from "../../../apps/desktop/src/browser-wallet";
import { browserReview } from "../../../apps/desktop/src/browser-wallet-review";
import { kitPurchaseChannel, privateChannel } from "../../../apps/desktop/src/private-bridge";
import { statusChannel } from "../../../apps/desktop/src/bridge";
import { localWallet } from "../../../apps/desktop/src/control/local-wallet";
import { openOwner } from "../../../apps/desktop/src/control/owner-client";
import { createPurchaseHandler } from "../../../apps/desktop/src/main-purchase";
import { purchaseChannel } from "../../../apps/desktop/src/purchase-bridge";
import { localWalletChannel } from "../../../apps/desktop/src/wallet-bridge";
import { connect, exchange, trace } from "./transport.mjs";

app.commandLine.appendSwitch("disable-background-networking");
app.commandLine.appendSwitch("disable-sync");
protocol.registerSchemesAsPrivileged([{ scheme: "bunker-app", privileges: { standard: true, secure: true, supportFetchAPI: true } }]);
const profile = "/lab/owner";
let step = "start";
const assert = value => { if (!value) throw Error(); };

async function until(test, timeout = 15000) {
  const end = Date.now() + timeout;
  do {
    const value = await test();
    if (value) return value;
    await delay(80);
  } while (Date.now() < end);
  throw Error();
}

async function click(win, selector) {
  app.focus({ steal: true });
  win.focus();
  win.webContents.focus();
  await until(() => win.isFocused());
  const point = await until(() => win.webContents.executeJavaScript(
    "(() => {const e=document.querySelector(" + JSON.stringify(selector) + ");" +
    "if(!e || e.disabled || !e.offsetWidth)return; e.scrollIntoView({block:'center',behavior:'instant'});" +
    "const r=e.getBoundingClientRect(),x=Math.floor(r.x+r.width/2),y=Math.floor(r.y+r.height/2);" +
    "if(!e.contains(document.elementFromPoint(x,y)))return;window.lastClick=false;" +
    "e.addEventListener('click',ev=>{window.lastClick=ev.isTrusted},{once:true});return {x,y}})()"));
  win.webContents.sendInputEvent({ type: "mouseMove", ...point });
  for (const type of ["mouseDown", "mouseUp"]) {
    win.webContents.sendInputEvent({ type, ...point, button: "left", clickCount: 1 });
  }
  await until(() => win.webContents.executeJavaScript("window.lastClick"), 3000);
}

async function field(win, id, value) {
  await until(() => win.webContents.executeJavaScript(
    "(() => {const e=document.getElementById(" + JSON.stringify(id) + "); if(!e)return false;" +
    "Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value').set.call(e," + JSON.stringify(value) +
    ");e.dispatchEvent(new Event('input',{bubbles:true}));return true;})()"));
}

function isolated(partition, origin) {
  const target = session.fromPartition(partition, { cache: false });
  target.setPermissionRequestHandler((_contents, _permission, finish) => finish(false));
  target.setPermissionCheckHandler(() => false);
  target.webRequest.onBeforeRequest((details, finish) => finish({ cancel: !details.url.startsWith(`${origin}/`) }));
  return target;
}
function windowFor(target, preload) {
  const window = new BrowserWindow({ width: 1300, height: 960, webPreferences: {
    preload: join(__dirname, preload), session: target, contextIsolation: true, sandbox: true, nodeIntegration: false,
  } });
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-navigate", event => event.preventDefault());
  return window;
}

let approvals = 0;
async function reviewKit(env, request, signal) {
  const details = browserReview(request);
  assert(request.payer === env.payer && !signal.aborted && details.expires > Date.now());
  const { proof } = await exchange({ kind: "sign", decision: request.decision,
    typed_data: request.typedData, permit_typed_data: request.permitTypedData });
  assert(!signal.aborted && /^[0-9a-f]+$/.test(proof));
  assert(proof.length === (details.documents?.length === 2 ? 260 : 130));
  approvals++;
  trace("independent test authority approved");
  return Buffer.from(proof, "hex");
}

async function review(win, env, request, signal) {
  assert(request.payer === env.payer);
  const documents = [request.typedData, request.permitTypedData].filter(Boolean);
  let browser, proof, index = 0;
  ipcMain.handle("test-provider", async (event, method, params) => {
    assert(event.sender === browser.webContents && event.senderFrame === browser.webContents.mainFrame);
    if (method === "eth_chainId") return "0x7a69";
    if (method === "eth_requestAccounts" || method === "eth_accounts") return [env.payer];
    if (documents.length) {
      assert(index < documents.length && method === "eth_signTypedData_v4" && params[0] === env.payer &&
        isDeepStrictEqual(JSON.parse(params[1]), documents[index]));
    } else {
      assert(index === 0 && method === "personal_sign" && params[1] === env.payer &&
        params[0] === `0x${Buffer.from(request.decision).toString("hex")}`);
    }
    proof ??= (await exchange({ kind: "sign", decision: request.decision,
      typed_data: request.typedData, permit_typed_data: request.permitTypedData })).proof;
    assert(/^[0-9a-f]{130,260}$/i.test(proof) && proof.length === 130 * (documents.length || 1));
    const signature = proof.slice(index * 130, (index + 1) * 130);
    index++;
    return `0x${signature}`;
  });
  try {
    const result = await browserSign(request, signal, async url => {
      const parsed = new URL(url);
      assert(parsed.protocol === "http:" && parsed.hostname === "127.0.0.1");
      browser = windowFor(isolated(`disposable-wallet-${approvals}`, parsed.origin), "provider.cjs");
      await browser.loadURL(url);
      await click(browser, "#approve");
    });
    assert(index === (documents.length || 1));
    approvals++;
    trace(index === 2 ? "charge and permit approved" : documents.length ? "operation approved" : "pairing approved");
    return result;
  } finally {
    ipcMain.removeHandler("test-provider");
    browser?.destroy();
    win.focus();
  }
}

async function run() {
  const env = await connect();
  assert(["deploy", "refund"].includes(env.phase));
  const online = { state: "online", status: {
    profile: env.profile, generation: env.generation, cursor: "1", state: "ready", activeJobs: 0, connectedPeers: 0, capabilities: 15,
  } };
  const target = isolated("disposable-desktop", "bunker-app://desktop");
  target.protocol.handle("bunker-app", req => {
    const file = assetPath(req.url);
    return file ? net.fetch(pathToFileURL(join(__dirname, "../ui", file)).href) : new Response(null, { status: 404 });
  });
  const win = windowFor(target, "preload.cjs");
  const quotes = [];
  let cancelRelease = env.retry;
  const kit = env.builtIn === true;
  const pairing = kit ? "Pair your built-in test wallet?" : "Open your browser wallet?";
  const handler = createPurchaseHandler(() => win, target, profile, () => online, (op, expected, signer) => ({
    ...op, expected, signer,
    async confirm(message, detail) {
      assert(signer === (kit ? "kit" : "browser"));
      if (message.startsWith("Reserve ")) quotes.push(message);
      if (env.retry && quotes.length === 1 && message === quotes[0]) {
        await exchange({ kind: "gas", action: "empty" });
      }
      if (cancelRelease && message === "Sign the paid agent release?") {
        cancelRelease = false;
        return false;
      }
      return env.phase === "refund"
        ? [pairing, "Stop shift and close its reservation?", "Disconnect the test wallet?"].includes(message) &&
          (!message.startsWith("Stop ") || detail.includes("216300 BUNKER"))
        : [pairing, "Prepare shift on three providers?", "Reserve 216000 BUNKER for shift?",
          "Sign the paid agent release?", "Activate shift?", "Reserve 600 BUNKER for shift?"].includes(message);
    },
    async selectBuild(input) {
      assert(input === "xyz");
      return { buildDir: "/lab/build", component: env.component, receipt: env.receipt, route: "shift" };
    },
    selectOwner: () => openOwner(profile, op.signal, "/lab/owner.vault", false, expected),
    signWallet: request => kit ? reviewKit(env, request, op.signal) : review(win, env, request, op.signal),
  }));
  const results = new Map();
  ipcMain.handle(statusChannel, () => online);
  ipcMain.handle(localWalletChannel, async () => {
    try { return await localWallet(profile, env, AbortSignal.timeout(10000)); }
    catch { trace("wallet read failed"); return undefined; }
  });
  if (kit) ipcMain.handle(privateChannel, (event, ...args) => {
    assert(event.sender === win.webContents && event.senderFrame === win.webContents.mainFrame);
    assert(isDeepStrictEqual(args, [{ action: "wallet-address" }]));
    return { ok: true, report: { address: env.payer } };
  });
  ipcMain.handle(kit ? kitPurchaseChannel : purchaseChannel, async (event, ...args) => {
    const result = await (kit ? handler.handleKit : handler.handle)(event, ...args);
    trace(`${args[0]} ${result.ok ? "ok" : result.error}`);
    results.set(args[0], result);
    return result;
  });
  async function submit(action, selector, failure) {
    step = action;
    results.delete(action);
    await click(win, selector);
    await until(async () => results.has(action) || win.webContents.executeJavaScript("!!document.querySelector('#wallet-cancel')"), 3000);
    const result = await until(() => results.get(action), 120000);
    assert(failure ? !result.ok && result.error === failure : result.ok);
  }
  async function loadWallet() {
    step = "open";
    await win.loadURL(entryURL);
    if (!kit) return;
    step = "read built-in payer";
    await click(win, '[data-bunker-private="wallet-address"]');
    step = "select built-in wallet";
    await click(win, '[aria-label="Payment signer"] button:nth-child(2)');
    await until(() => win.webContents.executeJavaScript('!!document.querySelector("[data-bunker-kit-purchase]")'));
  }
  await loadWallet();
  await submit("pair", "#wallet-pair");
  const manage = "#wallet-manage-shift";
  if (env.phase === "deploy") {
    step = "choose";
    await click(win, "#wallet-deploy");
    await field(win, "wallet-name", "shift");
    await field(win, "wallet-input", "xyz");
    await field(win, "wallet-hours", "720");
    if (env.retry) {
      await submit("deploy", "#wallet-submit", "payment");
      assert(approvals === 1 && quotes.length === 1);
      await exchange({ kind: "gas", action: "restore" });
      await click(win, manage);
      await field(win, "wallet-hours", "720");
      await submit("resume", "#wallet-submit", "cancelled");
      assert(!cancelRelease && approvals === 2);
      // Discard all renderer state. Resume the confirmed deposit from the
      // node without another quote, permit or transfer.
      await loadWallet();
      await click(win, manage);
      await submit("resume", "#wallet-submit");
      assert(quotes.length === 2 && approvals === 3);
    } else {
      await submit("deploy", "#wallet-submit");
    }
    step = "manage";
    await click(win, manage);
    await field(win, "wallet-hours", "722");
    await submit("extend", "#wallet-submit");
    assert(quotes.length === (env.retry ? 3 : 2) && approvals === 4);
    await until(() => win.webContents.executeJavaScript("document.body.innerText.includes('722 h') && document.body.innerText.includes('783400')"));
  } else {
    step = "close";
    await click(win, manage);
    await submit("refund", "#wallet-refund");
    assert(!quotes.length && approvals === 2);
    await until(() => win.webContents.executeJavaScript(
      "!document.querySelector('#wallet-manage-shift') && ['216300','999700'].every(v=>document.body.innerText.includes(v))"));
    await submit("disconnect", "#wallet-disconnect");
    await until(() => win.webContents.executeJavaScript("!!document.querySelector('#wallet-pair')"));
  }
  await exchange({ kind: "done" });
  win.destroy();
}
app.whenReady().then(run).then(() => app.exit(0), () => { trace(`failed ${step}`); app.exit(1); });
