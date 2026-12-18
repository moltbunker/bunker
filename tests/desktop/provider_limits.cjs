// Load the packaged app code. Only native dialog responses are substituted.
const assert = require("node:assert/strict");
const { existsSync, writeFileSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { Menu, Notification, app, dialog } = require("electron");
const archive = process.env.BUNKER_TEST_ARCHIVE;
const work = process.env.HOME;
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
const data = join(work, "electron");
const profile = join(data, "local-node");
const config = join(profile, "node.toml");
const first = process.argv.includes("--first");
const paper = process.argv.includes("--paper");
assert.equal(app.getPath("userData"), data);
assert.equal(existsSync(config), !first);
app.getAppPath = () => archive;
Notification.prototype.show = () => {};
const item = (id) => Menu.getApplicationMenu()?.getMenuItemById(id);
let expected = "No preset", selected, save, saves = 0, denied = 0, failed;
dialog.showErrorBox = (title, body) => {
  if (title === "Paper index unavailable" && body.includes("Paused limits")) denied++;
  else failed = title;
};
dialog.showMessageBox = async (options) => {
  const { buttons, message, detail } = options;
  assert.equal(options.defaultId, 0);
  assert.equal(options.cancelId, 0);
  assert(!item("node-provider-limits").enabled);
  if (message === "Choose provider limits") {
    assert.deepEqual(buttons, ["Cancel", "Paused", "Local", "Standard", "Expanded"]);
    assert(detail.includes("Current limits  " + expected));
    return { response: buttons.indexOf(selected) };
  }
  if (message === "Save " + selected + " limits?") {
    assert.deepEqual(buttons, ["Cancel", "Save limits"]);
    assert(detail.includes(profile));
    return { response: Number(save) };
  }
  if (message === "Provider limits saved") {
    assert(save && detail.includes(selected));
    expected = selected;
    saves++;
    return { response: 0 };
  }
  assert.equal(message, "Start a local node on this Mac?");
  assert(detail.includes("release history") && detail.includes("grant status"));
  assert.deepEqual(buttons, ["Cancel", "Start local node"]);
  return { response: 1, checkboxChecked: paper || expected === "Paused" };
};

async function until(check, label) {
  const end = Date.now() + 13000;
  while (Date.now() < end) {
    if (failed) throw new Error(failed);
    if (await check()) return;
    await sleep(60);
  }
  throw new Error(label);
}

async function edit(name, accept) {
  selected = name;
  save = accept;
  const before = saves;
  const menu = item("node-provider-limits");
  assert(menu.enabled);
  menu.click();
  menu.click();
  await until(() => item("node-provider-limits").enabled, "Limit editor remained busy");
  assert.equal(saves, before + Number(accept));
}

async function exercise(window) {
  const page = window.webContents;
  const js = (expression) => page.executeJavaScript(expression);
  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  await until(() => item("node-provider-limits")?.enabled, "No limit editor");
  assert(await js('typeof window.bunker.providerLimits === "undefined"'));
  if (first) {
    await edit("Expanded", false);
    assert(!existsSync(profile));
    await edit("Paused", true);
    item("node-start").click();
    await until(() => item("node-start").enabled && denied === 1, "Paused start accepted");
    assert(!existsSync(join(profile, "control.sock")));
    await edit("Standard", true);
    const original = readFileSync(config);
    await edit("Expanded", true);
    assert(!original.equals(readFileSync(config)));
  }
  const saved = readFileSync(config);
  item("node-start").click();
  await until(() => item("node-drain").enabled, "Start failed");
  assert.equal(item("node-provider-limits").enabled, false);
  await until(() => js('document.querySelector("#daemon-state")?.dataset.tone === "live"'), "Node not ready");
  await js('document.querySelector("#settings-tab").click()');
  await until(() => js('document.querySelector("#limits-tab") !== null'), "No way to the limits page");
  await js('document.querySelector("#limits-tab").click()');
  await until(() => js('document.querySelector(".provider-report") !== null'), "No provider report");
  const screen = await js('Array.from(document.querySelectorAll(".provider-budget strong"), el => el.textContent)');
  assert.deepEqual(screen, paper
    ? ["Limit 1", "Limit 512 MiB", "Limit 128 MiB", "Limit Off"]
    : ["Limit 4", "Limit 2 GiB", "Limit 512 MiB", "Limit 1 MiB/s"]);
  const report = await js("window.bunker.getProviderStatus()");
  assert(report.ok);
  assert.equal(report.generation, first ? "1" : paper ? "3" : "2");
  assert.equal(report.maxJobs, paper ? 1 : 4);
  assert(saved.equals(readFileSync(config)));
  assert.equal((await js("window.bunker.getStatus()")).status.connectedPeers, 0);
  const review = await js("window.bunker.getNodeReview()");
  assert(review.ok && review.generation === report.generation && review.profile === report.profile);
  assert.equal(review.paperEnabled, paper);
  assert.equal(review.networkEnabled, false);
  assert.equal(review.agents, 0);
  assert.equal(review.grants.length, 0);
  if (!first && !paper) {
    for (const [name, width, height] of [["wide", 1040, 720], ["compact", 520, 670]]) {
      window.setSize(width, height);
      await sleep(190);
      assert(await js("document.documentElement.scrollWidth <= window.innerWidth"));
      const shot = await page.capturePage();
      writeFileSync(join(work, name + ".png"), shot.toPNG(), {flag:"wx",mode:0o600});
    }
  }
  console.log("BUNKER_LIMITS_OK", JSON.stringify(report));
  item("node-quit").click();
}

app.once("browser-window-created", (_, window) => {
  window.webContents.once("did-finish-load", () => exercise(window).catch((err) => {
    console.error("LIMIT_CHECK", err.message.slice(0, 110));
    app.exit(1);
  }));
});
require(join(archive, ".vite/build/main.cjs"));
