// This test host uses the real local CLI and service. Only the OS handoff
// and the native dialogs are intercepted.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { lstatSync, realpathSync, writeFileSync } = require("node:fs");
const { homedir } = require("node:os");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { app, dialog, shell } = require("electron");
const home = process.env.HOME;
const resources = process.env.BUNKER_TEST_RESOURCES;
const archive = resources === home ? home : join(resources, "app.asar");
const port = process.env.BUNKER_CREATIONS_PORT;
const account = process.env.BUNKER_TEST_CREATOR;
const legacy = process.env.BUNKER_TEST_LEGACY_LAUNCHER === "1";
const origin = `http://127.0.0.1:${port}/`;
const directOrigin = process.env.BUNKER_CREATIONS_ORIGIN;
const deployment = process.env.BUNKER_CREATIONS_DEPLOYMENT;
const issuer = `0x${"1".repeat(40)}`;
const reviews = directOrigin ? 2 : 1;
let confirmations = 0;
let stage = "boot";
let opened = 0;
let expectedClaim;
const fail = () => { console.error("Creations check failed at", stage); app.exit(1); };

function read(q) {
  const result = execFileSync(join(resources, "bin/bunker"), ["creations", "request"], {
    cwd: "/", env: { HOME: home, BUNKER_CREATIONS_PORT: port }, input: JSON.stringify({ version: 1, ...q }), timeout: 14000,
  });
  return JSON.parse(result);
}
const drafts = () => read({ action: "drafts" }).drafts ?? [];

async function check(window) {
  const page = window.webContents;
  const js = code => page.executeJavaScript(code);
  const until = async (label, check) => {
    stage = label;
    const end = Date.now() + 7000;
    while (Date.now() < end) {
      const result = await check();
      if (result) return result;
      await sleep(60);
    }
    throw new Error("Timeout");
  };
  const press = async selector => {
    const point = await until(selector, async () => {
      if (!window.isVisible() || !window.isFocused() || !page.isFocused()) {
        window.show();
        app.focus({ steal: true });
        window.focus();
        page.focus();
        return;
      }
      return js(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        if (!el || el.disabled || !el.getClientRects().length) return;
        el.scrollIntoView({block:"center", behavior:"instant"});
        const r = el.getBoundingClientRect();
        const x = Math.floor(r.x + r.width / 2), y = Math.floor(r.y + r.height / 2);
        if (el.contains(document.elementFromPoint(x,y))) return {x,y};
      })()`);
    });
    page.sendInputEvent({ type: "mouseMove", ...point });
    for (const type of ["mouseDown", "mouseUp"]) page.sendInputEvent({ type, ...point, button: "left", clickCount: 1 });
    await sleep(90);
  };
  const type = async (id, value) => {
    await press(id);
    await page.insertText(value);
    await sleep(80);
  };
  const text = label => until(label, () => js(`document.body.innerText.includes(${JSON.stringify(label)})`));
  await until("main frame", () => js("!!document.querySelector('#creations-tab') && !document.querySelector('.splash')"));
  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  await press("#creations-tab");
  if (port === "14310") await text("Isolated test market");
  await press("#creation-new-agent");
  await text("Deploy your agent");
  await press("#creations-tab");
  await press("#creation-website");
  await text("Deploy a website");
  await press("#creations-tab");
  assert.deepEqual(drafts(), []);
  await type("#creation-name", "Local pulse");
  await type("#creation-symbol", "PULS");
  await type("#creation-description", "Public test draft");
  await js("document.querySelector('#creation-save').click()");
  await text("Action cancelled");
  assert.deepEqual(drafts(), []);
  await press("#creation-save");
  await text("Saved on this Mac");
  assert.equal(drafts().length, 1);
  assert.equal(opened, 0);
  for (const width of [520, 1080]) {
    window.setSize(width, 800);
    await sleep(140);
    assert(await js(`document.documentElement.scrollWidth <= innerWidth &&
      [document.querySelector('[data-screen="creations"] .body'),document.querySelector('.workspace-nav')]
        .every(el => el.scrollWidth <= el.clientWidth + 1)`));
    const shot = await page.capturePage();
    writeFileSync(join(home, `creations-${width}.png`), shot.resize({width}).toPNG(), {flag:"wx", mode:0o600});
  }
  await press("#creation-review");
  if (legacy) {
    await text("This version needs manual entry");
    assert.deepEqual(await js('Array.from(document.querySelectorAll(".creation-manual p"), e => e.textContent)'),
      ["Local pulse", "PULS", "Other", "Public test draft"]);
    assert.equal(await js('document.querySelectorAll(".creation-manual button").length'), 4);
  } else await text("Review opened");
  assert.equal(opened, 1);
  if (directOrigin) {
    await type("#creation-issuer", issuer);
    await press("#creation-launch");
    await text("Action cancelled");
    assert.equal(confirmations, 1);
    assert.equal(opened, 1);
    await press("#creation-launch");
    await text("V3 review opened");
    assert.equal(confirmations, 2);
    assert.equal(opened, 2);
    await press("#creation-status");
    await text("Finalized");
    const evidence = await js('Array.from(document.querySelectorAll(".creation-evidence code"), el => el.textContent)');
    assert.equal(evidence.length, 4);
    assert.match(evidence[0], /^0x[0-9a-f]{40}$/);
    for (const digest of evidence.slice(1, 3)) assert.match(digest, /^0x[0-9a-f]{64}$/);
    assert.equal(evidence[3], deployment);
    assert(await js('!document.querySelector("#creation-launch")'));
    for (const width of [520, 1080]) {
      window.setSize(width, 800);
      await sleep(140);
      assert(await js(`[".creation-direct", ".creation-evidence", ".creation-editor"]
        .map(selector => document.querySelector(selector)).every(el => el.scrollWidth <= el.clientWidth + 1)`));
    }
    // Change only this disposable host's pin to fail the next refresh.
    process.env.BUNKER_CREATIONS_DEPLOYMENT = `0x${(deployment[2] === "f" ? "e" : "f").repeat(64)}`;
    try {
      await press("#creation-status");
      await text("Couldn’t verify this V3 launch");
    } finally {
      process.env.BUNKER_CREATIONS_DEPLOYMENT = deployment;
    }
    const cleared = () => js('!document.querySelector(".creation-evidence") && !document.body.innerText.includes("Finalized")');
    assert(await cleared());
    for (const address of [`0x${"2".repeat(40)}`, issuer]) {
      await press("#creation-issuer");
      await js('document.querySelector("#creation-issuer").select()');
      await page.insertText(address);
      await until("issuer change", () => js(`document.querySelector("#creation-issuer").value === ${JSON.stringify(address)}`));
      assert(await cleared());
    }
    await press("#creation-status");
    await text("Finalized");
    console.log("Base Sepolia V3 cancellation, review link, finalized market and refresh recovery passed locally.");
  }
  await press("[data-tab=list]");
  await type("#creation-account", account || `0x${"1".repeat(40)}`);
  await press("#creation-load");
  if (account) {
    const markets = read({ action: "earnings", account }).markets;
    const market = markets?.slice(0, 20).find(m => /[1-9]/.test(m.claimable));
    assert(market && /^0x[a-f0-9]{64}$/i.test(market.poolId), "A disposable creator with claimable fees is required");
    await text(market.token);
    await press("[data-tab=earnings]");
    await text("Review claim");
    const row = `[data-pool="${market.poolId}"]`;
    assert.deepEqual(await js(`Array.from(document.querySelectorAll('${row} .creation-amounts dd'), el => el.textContent)`),
      [market.earned, market.claimed, market.claimable]);
    expectedClaim = `${origin}#/admin/${market.poolId}/fees`;
    await press(`${row} button`);
    await text("Review opened");
    assert.equal(opened, reviews + 1);
    await press("[data-tab=activity]");
    await text(read({ action: "activity", account }).events[0].hash);
  } else {
    await text("No tokens found");
    await press("[data-tab=earnings]");
    await text("No tokens found");
    await press("[data-tab=activity]");
    await text("No recent activity");
  }
  await press("[data-tab=drafts]");
  await text("Local pulse · PULS");
  await press(".creation-row button");
  await text("Local draft discarded");
  assert.deepEqual(drafts(), []);
  assert.equal(opened, reviews + Number(!!account));
  console.log("Creations navigation, native clicks, draft round trip, review handoff, wallet reads and discard passed.");
  app.exit(0);
}

try {
  assert.match(home, /\/\.build\/creations-window-[a-zA-Z0-9_-]+$/);
  assert.equal(homedir(), home);
  assert.equal(realpathSync(home), home);
  assert.equal(lstatSync(home).mode & 0o7777, 0o700);
  assert.equal(app.getPath("userData"), join(home, "electron"));
  assert.equal(realpathSync(resources), resources);
  if (resources !== home) assert.match(resources, /\/Bunker\.app\/Contents\/Resources$/);
  Object.defineProperty(process, "resourcesPath", { value: resources });
  app.getAppPath = () => archive;
  dialog.showErrorBox = fail;
  dialog.showMessageBox = async (_window, options) => {
    assert.equal(options.defaultId, 0);
    assert.equal(options.cancelId, 0);
    assert(options.detail.includes("Local pulse"));
    if (directOrigin && options.message === "Review this launch on Base Sepolia?") {
      for (const field of ["PULS", "84532", "Local rehearsal", issuer, directOrigin, deployment]) assert(options.detail.includes(field));
      confirmations++;
      return { response: confirmations === 1 ? 0 : 1 };
    }
    assert.equal(options.message, "Discard this local token draft?");
    return { response: 1 };
  };
  shell.openExternal = async url => {
    if (directOrigin && url.startsWith(`${directOrigin}/#/create?draft=`)) {
      const payload = { version: 3, chainId: 84532, deployment, name: "Local pulse", symbol: "PULS", account: issuer };
      assert.equal(url, `${directOrigin}/#/create?draft=${Buffer.from(JSON.stringify(payload)).toString("base64url")}`);
      assert.equal(confirmations, 2);
      opened++;
      return;
    }
    if (legacy) {
      assert.equal(url, "http://127.0.0.1:4310/#/create");
      opened++;
      return;
    }
    if (expectedClaim) {
      assert.equal(url, expectedClaim);
      opened++;
      return;
    }
    const prefix = `${origin}#/create?draft=`;
    assert(url.startsWith(prefix));
    assert.deepEqual(JSON.parse(Buffer.from(url.slice(prefix.length), "base64url")), {
      version: 1, name: "Local pulse", symbol: "PULS", category: "Other", description: "Public test draft",
    });
    opened++;
  };
  app.once("browser-window-created", (_, window) => {
    window.webContents.once("did-finish-load", () => check(window).catch(fail));
  });
  require(join(archive, ".vite/build/main.cjs"));
} catch {
  fail();
}
