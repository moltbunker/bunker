// Graphical fixture only. Load the packaged app in the pinned test host and
// substitute native file choices for a disposable folder and vault.
const assert = require("node:assert/strict");
const { existsSync, readFileSync, realpathSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { app, BrowserWindow, dialog, Menu, Notification } = require("electron");

const work = process.env.HOME;
// biome-ignore lint/suspicious/noUndeclaredEnvVars: set only by site.py.
const resources = process.env.BUNKER_SITE_RESOURCES;
const archive = join(resources, "app.asar");
const source = join(work, "public pages");
const build = join(work, "Orbital atlas");
const decisions = join(work, "native/decisions");
let stage = "start";
let refused = "";
function fail(error) {
  console.error("SITE_CHECK", stage, refused, error?.code ?? error?.name ?? "failed");
  app.exit(1);
}

async function windowCheck(window) {
  const page = window.webContents;
  const js = code => page.executeJavaScript(code);
  const until = async (label, check, timeout = 45_000, allowRefusal = false) => {
    stage = label;
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      const message = await js('document.querySelector(".wasm-notice[role=alert]")?.textContent');
      if (message && !allowRefusal) {
        if (/^[A-Za-z0-9 .,‘’'–-]{1,160}$/.test(message)) refused = message;
        throw new Error("alert");
      }
      const result = await check();
      if (result) return result;
      await sleep(100);
    }
    throw new Error("timeout");
  };
  const press = async (selector, allowRefusal = false) => {
    const point = await until(selector, async () => {
      if (!window.isVisible() || !window.isFocused() || !page.isFocused()) {
        app.focus({ steal: true });
        window.show();
        window.focus();
        page.focus();
        return;
      }
      return js(`(() => {
        const button = document.querySelector(${JSON.stringify(selector)});
        if (!button?.matches("button:enabled")) return;
        // Keep the center of the control clear of the sticky signature footer.
        button.scrollIntoView({block:"center"});
        button.focus({preventScroll:true});
        const r = button.getBoundingClientRect();
        const x = Math.floor(r.x + r.width / 2), y = Math.floor(r.y + r.height / 2);
        if (button.contains(document.elementFromPoint(x, y))) return {x,y};
      })()`);
    }, 45_000, allowRefusal);
    page.sendInputEvent({ ...point, type: "mouseMove" });
    for (const type of ["mouseDown", "mouseUp"]) page.sendInputEvent({ ...point, type, button: "left", clickCount: 1 });
  };
  const capture = async (view, name) => {
    // Let the compositor present the frame following the DOM transition.
    await sleep(220);
    const image = await view.capturePage();
    assert(!image.isEmpty());
    writeFileSync(join(work, `${name}.png`), image.toPNG(), { flag: "wx", mode: 0o600 });
  };
  const viewer = async label => {
    const other = await until(label, () => BrowserWindow.getAllWindows().find(w =>
      w !== window && w.isVisible() && /^http:\/\/127\.0\.0\.1:\d+\/$/.test(w.webContents.getURL())));
    const isolated = other.webContents;
    assert.notEqual(isolated.session, page.session);
    await sleep(250);
    await capture(isolated, label);
    const frame = await isolated.capturePage();
    // The local stylesheet is blue. The script tries to turn it red.
    const color = frame.toBitmap().subarray(0, 3);
    assert.deepEqual([...color], [78, 48, 23]);
    const home = isolated.getURL();
    const response = await fetch(`${home}moon.svg`, { redirect: "error", signal: AbortSignal.timeout(35_000) });
    assert.equal(response.status, 200);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), readFileSync(join(source, "moon.svg")));
    // Follow the fixture's link with real input. The viewer has no preload
    // bridge and no JavaScript. Check the center pixel of the large moon.
    const point = { x: 104, y: 223 };
    isolated.sendInputEvent({ ...point, type: "mouseMove" });
    for (const type of ["mouseDown", "mouseUp"]) isolated.sendInputEvent({ ...point, type, button: "left", clickCount: 1 });
    await until(`${label} link`, () => isolated.getURL() === `${home}moon.html` && !isolated.isLoading());
    await capture(isolated, `${label}-moon`);
    const moon = await isolated.capturePage({ x: 158, y: 158, width: 1, height: 1 });
    assert.deepEqual([...moon.toBitmap().subarray(0, 3)], [162, 204, 239]);
    other.close();
    await until("viewer closed", () => other.isDestroyed());
    await until("listener closed", async () => {
      try {
        await fetch(home, { redirect: "error", signal: AbortSignal.timeout(1000) });
        return false;
      } catch {
        return true;
      }
    });
  };

  let picks = 0;
  let saved = 0;
  let reviews = 0;
  let url;
  dialog.showOpenDialog = async (parent, options) => {
    assert.equal(parent, window);
    assert.equal(options.buttonLabel, "Use website");
    assert(options.properties.includes("noResolveAliases"));
    if (++picks === 1) return { canceled: true, filePaths: [] };
    assert.equal(picks, 2);
    return { canceled: false, filePaths: [source] };
  };
  dialog.showSaveDialog = async (parent, options) => {
    assert.equal(parent, window);
    assert.equal(picks, 2);
    assert.equal(options.buttonLabel, ["Pack website", "Create owner folder"][saved]);
    assert(options.properties.includes("dontAddToRecent"));
    return { canceled: false, filePath: ++saved === 1 ? build : join(work, "owner") };
  };
  dialog.showMessageBox = async (parent, options) => {
    assert.equal(parent, window);
    assert.equal(saved, 2);
    assert.equal(options.defaultId, 0);
    assert.equal(options.cancelId, 0);
    assert.deepEqual(options.buttons, ["Cancel", ["Review signature", "Review activation"][reviews]]);
    const assigned = options.detail.match(/^https:\/\/[a-z]{4}-[a-z]{4}-[a-z2-7]{52}\.moltbunker\.dev\/$/m)?.[0];
    assert(assigned && options.detail.includes("Assigning a name does not publish this website."));
    if (!url) url = assigned;
    assert.equal(assigned, url);
    if (++reviews === 1) {
      const receipt = JSON.parse(readFileSync(join(build, "receipt.json")));
      assert(options.detail.includes(receipt.component_sha256) && options.detail.includes(receipt.source_sha256));
    }
    return { response: 1 };
  };

  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  await until("splash", () => js('!document.querySelector(".splash")'));
  await press("#wasm-tab");
  await press("#wasm-create");
  await press("#wasm-site");
  await press("#site-pack");
  await until("cancelled without writing", async () => picks === 1 &&
    await js('!!document.querySelector("#site-pack:enabled") && !!document.querySelector("#site-reserve:disabled")'));
  assert(!existsSync(build));
  await press("#site-pack");
  await until("verified pixels", () => js(`(() => {
    const c = document.querySelector('#wasm-way canvas');
    return c && c.getContext("2d").getImageData(0,0,1,1).data.join(",") === "23,48,78,255";
  })()`));
  assert(await js(`!document.body.innerText.includes('/private/tmp') && !document.body.innerText.includes('127.0.0.1') &&
    !document.body.innerText.includes('FIELD NOTES') && !document.querySelector('iframe,webview') &&
    document.documentElement.scrollWidth <= window.innerWidth && document.documentElement.scrollHeight <= window.innerHeight+2`));
  await capture(page, "package");
  // Corrupt only the synthetic output. Native review must stop before owner
  // approval. Restoring the original content makes the same snapshot usable.
  const component = join(build, "agent.wasm");
  assert.equal(realpathSync(component), component);
  const clean = readFileSync(component);
  const changed = Buffer.from(clean);
  changed[Math.floor(changed.length / 2)] ^= 1;
  writeFileSync(component, changed, { flag: "r+" });
  await press("#site-preview");
  await until("changed package refused", () => js(
    'document.querySelector(".wasm-notice[role=alert]")?.textContent.includes("open the verified website")'), 15_000, true);
  assert.equal(reviews, 0);
  writeFileSync(component, clean, { flag: "r+" });
  await press("#site-preview", true);
  await until("new review", () => js('!document.querySelector(".wasm-notice[role=alert]")'), 5000, true);
  await viewer("preview");
  await press("#site-reserve");
  await press("#wasm-continue");
  await until("manifest probe", () => js(`document.querySelector("#wasm-probe")?.value === "manifest" &&
    document.querySelector("#wasm-probe").readOnly && document.querySelector(".wasm-caption").textContent.startsWith("Website")`));
  await capture(page, "sign");
  await press("#wasm-new-owner");
  await press("#wasm-release");
  await until("ready", () => js(`document.querySelectorAll('.wasm-slots [data-state="ready"]').length === 3`));
  await press("#wasm-activate");
  await press("#wasm-meet");
  await until("serving", () => js(`document.querySelectorAll('.wasm-slots [data-state="serving"]').length === 3`));
  assert.equal(reviews, 2);
  assert.deepEqual(readFileSync(decisions, "utf8").trim().split("\n"), ["init-new", "approve-wasm", "activate-wasm"]);
  await press('.fleet-page [data-tab="web"]');
  await until("assigned address", async () => await js('document.querySelector("#site-address")?.textContent') === url);
  assert(await js(`document.body.innerText.includes("Access not checked") &&
    !document.querySelector('a[href*="moltbunker.dev"]') &&
    document.documentElement.scrollWidth <= window.innerWidth`));
  // Capture the selection instead of changing the user's pasteboard.
  await js(`document.execCommand = name => {
    if (name !== "copy") return false;
    window.testCopy = document.activeElement?.value;
    return true;
  }; void 0`);
  await press("#site-copy button");
  await until("copy assigned address", async () => await js("window.testCopy") === url);
  await capture(page, "address");
  writeFileSync(join(work, "address.txt"), url, { flag: "wx", mode: 0o600 });
  assert(await js('!document.body.innerText.includes("/private/tmp")'));
  await press("#site-serve");
  await viewer("serving");
  const quit = Menu.getApplicationMenu()?.getMenuItemById("node-quit");
  assert(quit?.enabled);
  console.log("SITE_OK");
  quit.click();
}

try {
  assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
  assert.equal(realpathSync(work), work);
  assert.equal(app.getPath("userData"), join(work, "electron"));
  app.getAppPath = () => archive;
  Object.defineProperty(process, "resourcesPath", { value: resources });
  Notification.prototype.show = () => {};
  dialog.showErrorBox = fail;
  app.once("browser-window-created", (_, window) => {
    window.webContents.once("did-finish-load", () => windowCheck(window).catch(fail));
  });
  require(join(archive, ".vite/build/main.cjs"));
} catch {
  fail();
}
