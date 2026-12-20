// Load the packaged main, preload and renderer under the pinned development
// Electron host. Only this fixture substitutes native button choices.
const assert = require("node:assert/strict");
const { existsSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { Menu, Notification, app, dialog, powerMonitor } = require("electron");

// biome-ignore lint/suspicious/noUndeclaredEnvVars: The Python fixture launches Electron directly outside Turbo.
const archive = process.env.BUNKER_TEST_ARCHIVE;
const work = process.env.HOME;
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
const data = join(work, "electron");
const profile = join(data, "local-node");
assert.equal(app.getPath("userData"), data);
assert(!existsSync(profile));
app.getAppPath = () => archive;
Notification.prototype.show = () => {};
let error, prompts = 0;
let checkPrompts = 0, checkResults = 0;
let folders = 0, storageReviews = 0;
const item = (id) => Menu.getApplicationMenu()?.getMenuItemById(id);
dialog.showErrorBox = (title) => { error = title; };
dialog.showOpenDialog = async (options) => {
  assert.equal(options.title, "Choose the private storage configuration folder");
  assert(options.properties.includes("openDirectory") && options.properties.includes("dontAddToRecent"));
  assert.equal(item("node-start-storage").enabled, false);
  folders++;
  return { canceled: folders === 1, filePaths: folders === 1 ? [] : [join(work, "example-group")] };
};
dialog.showMessageBox = async (options) => {
  if (options.message === "Start with private storage?") {
    assert.equal(options.defaultId, 0);
    assert.equal(options.cancelId, 0);
    assert(options.detail.includes(join(work, "example-group")));
    assert(options.detail.includes("approved connectors"));
    storageReviews++;
    return { response: 0 };
  }
  if (options.buttons[1] === "Run check") {
    assert.equal(options.defaultId, 0);
    assert.equal(options.cancelId, 0);
    assert.equal(item("node-check-provider").enabled, false);
    assert.equal(item("node-drain").enabled, false);
    assert(options.detail.includes("temporary storage"));
    checkPrompts++;
    if (checkPrompts === 2) {
      powerMonitor.emit("lock-screen");
      powerMonitor.emit("unlock-screen");
    }
    return { response: checkPrompts === 1 ? 0 : 1 };
  }
  if (options.buttons[0] === "Done") {
    if (options.message !== "Local provider check passed") {
      error = options.detail;
      return { response: 0 };
    }
    assert(options.detail.includes("p002 and p003"));
    assert(options.detail.includes("2 jobs"));
    assert(options.detail.includes("1 GiB memory"));
    assert(options.detail.includes("1 MiB/s"));
    checkResults++;
    return { response: 0 };
  }
  assert.deepEqual(options.buttons, ["Cancel", "Start local node"]);
  assert.equal(options.defaultId, 0);
  assert.equal(options.cancelId, 0);
  assert(options.detail.includes(profile));
  assert.equal(options.checkboxChecked, false);
  assert(options.checkboxLabel.includes("512 MiB"));
  assert.equal(item("node-start").enabled, false);
  prompts++;
  if (prompts === 2) {
    powerMonitor.emit("lock-screen");
    powerMonitor.emit("unlock-screen");
  }
  return { response: prompts === 1 ? 0 : 1, checkboxChecked: process.argv.includes("--paper") };
};

async function until(check, label, timeout = 15000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (error) throw new Error(error);
    if (await check()) return;
    await sleep(60);
  }
  throw new Error(label);
}

async function start(window) {
  const page = window.webContents;
  const js = (expression) => page.executeJavaScript(expression);
  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  await until(() => item("node-start")?.enabled, "Start unavailable");
  assert(await js('typeof window.bunker.start === "undefined"'));
  // A Mac with no daemon profile opens on Welcome once the splash has gone.
  await until(() => js('!!document.querySelector("[data-screen=welcome]") && !document.querySelector(".splash")'),
    "No welcome on a first run");
  const picture = await page.capturePage();
  writeFileSync(join(work, "first-run.png"), picture.toPNG(), { flag: "wx", mode: 0o600 });
  // Look around first, as someone who only wants to start the node would.
  const choose = (screen, label) => js(`(() => {
    const b = [...document.querySelectorAll("[data-screen=${screen}] button")].find((e) => e.textContent === ${JSON.stringify(label)});
    b?.click();
    return !!b;
  })()`);
  await until(() => choose("welcome", "Explore wallet"), "No way on from Welcome");
  await until(() => choose("quick", "Look around first"), "No way on from the quick wallet");
  await until(() => js('!document.querySelector(".v2.screen.full")'), "Welcome stayed over the window");
  // The Start daemon button asks the same question, and only after a real click.
  const button = 'document.querySelector("#daemon-start")';
  await until(() => js(`${button}?.disabled === false`), "No start button");
  await js(`${button}.click(); true`);
  await sleep(700);
  assert.equal(prompts, 0, "A scripted click reached the start question");
  for (const n of [1, 2]) {
    item("node-start-storage").click();
    await until(() => folders === n && item("node-start-storage").enabled, "Folder review did not finish");
    assert.equal(storageReviews, n - 1);
    assert(!existsSync(profile), "Cancellation created a node");
  }
  window.show();
  app.focus({ steal: true });
  await until(() => window.isFocused(), "The window never came to the front");
  const at = await js(`(() => { const r = ${button}.getBoundingClientRect();
    return { x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2) }; })()`);
  for (const count of [1, 2]) {
    if (count === 1) {
      for (const type of ["mouseDown", "mouseUp"]) page.sendInputEvent({ type, ...at, button: "left", clickCount: 1 });
      await until(() => prompts === 1, "A real click on Start daemon asked nothing");
      await until(() => js(`${button}?.disabled === false`), "The button stayed off after Cancel");
    } else item("node-start").click();
    await until(() => item("node-start")?.enabled, "Start did not recover");
    assert.equal(prompts, count);
    assert(!existsSync(profile), "Created a node without current consent");
  }
  const action = item("node-start");
  action.click();
  action.click();
  await until(() => item("node-drain")?.enabled, "No authenticated node");
  assert.equal(prompts, 3);
  assert(!item("node-start").enabled);
  const state = await js("window.bunker.getStatus()");
  assert.equal(state.state, "online");
  assert.equal(state.status.capabilities, 15);
  assert.equal(state.status.generation, "1");
  assert.equal(state.status.connectedPeers, 0);
  assert.equal(state.status.localPaper === true, process.argv.includes("--paper"));
  if (process.argv.includes("--provider")) {
    assert(await js('typeof window.bunker.checkLocalProvider === "undefined"'));
    for (const count of [1, 2, 3]) {
      const check = item("node-check-provider");
      assert(check?.enabled);
      check.click();
      check.click();
      await until(() => item("node-drain")?.enabled && item("node-check-provider")?.enabled,
        "Check never finished", 21000);
      if (error) throw new Error(error);
      assert.equal(checkPrompts, count);
      assert.equal(checkResults, count === 3 ? 1 : 0);
    }
    const after = await js("window.bunker.getStatus()");
    assert.equal(after.status.generation, state.status.generation);
    assert.equal(after.status.connectedPeers, 0);
    assert(!existsSync(join(profile, "node.toml")) && !existsSync(join(profile, "paper")));
    console.log("BUNKER_PROVIDER_OK");
  }
  console.log("BUNKER_BOOT_OK", state.status.profile);
  item("node-quit").click();
}

app.once("browser-window-created", (_, window) => {
  window.webContents.once("did-finish-load", () => start(window).catch((err) => {
    console.error("BOOT_CHECK", err.message.slice(0, 100));
    app.exit(1);
  }));
});
require(join(archive, ".vite/build/main.cjs"));
