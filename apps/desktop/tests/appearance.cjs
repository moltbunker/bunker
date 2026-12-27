// Run from a temporary copy of the development build without a daemon profile.
const { app, BrowserWindow } = require("electron");
const assert = require("node:assert/strict");
const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");

const dir = app.getAppPath();
assert.match(dir, /\/\.build\/design-check-[a-zA-Z0-9_-]+$/);
assert.equal(process.platform, "darwin");
assert(!process.argv.some(arg => arg.startsWith("--profile")));
app.setPath("userData", join(dir, "data"));
app.once("browser-window-created", (_, win) => {
  win.webContents.once("did-finish-load", () => {
    check(win).then(() => app.exit(0)).catch(error => {
      console.error(error.message);
      app.exit(1);
    });
  });
});
require("./.vite/build/main.cjs");

async function check(win) {
  const js = code => win.webContents.executeJavaScript(code);
  await sleep(350);
  assert.equal(BrowserWindow.getAllWindows().length, 1);
  assert.equal(win.webContents.getURL(), "bunker-app://desktop/index.html");
  assert(await js("document.querySelector('.bunker-brand img')?.naturalWidth > 0"));
  assert.equal(await js("getComputedStyle(document.querySelector('.title-strip')).webkitAppRegion"), "drag");
  assert.deepEqual(win.getWindowButtonPosition(), { x: 16, y: 19 });
  assert(win.isMovable() && win.isResizable());
  const count = await js("document.querySelectorAll('.workspace-nav button').length");
  assert.equal(count, 7);
  assert.deepEqual(await js("Array.from(document.querySelectorAll('.workspace-nav button'), b => b.textContent)"),
    ["Bunker", "Agents", "Creations", "Network", "Provide", "Wallet", "Settings"]);
  // Headings use the normal width, and nothing draws a line beside the menu.
  assert.equal(await js("getComputedStyle(document.querySelector('h1')).fontStretch"), "100%");
  assert.equal(await js("getComputedStyle(document.querySelector('.side')).borderRightWidth"), "0px");
  // No node was chosen, so the foot and Home say off and offer no start.
  assert.match(await js("document.querySelector('#daemon-state').textContent"), /^Daemon off/);
  assert.equal(await js("document.querySelector('#home-title').textContent"), "Your daemon is off");
  assert(await js("!document.querySelector('#daemon-start')"));
  for (const width of [1040, 960, 959, 720, 719, 520]) {
    win.setSize(width, width === 520 ? 520 : 720);
    await sleep(100);
    const sizes = await js(`[innerWidth, document.querySelector('.drag-space').clientWidth,
      document.querySelector('.side').offsetWidth, document.documentElement.clientWidth]`);
    assert.equal(sizes[0], width);
    assert(sizes[1] >= 64);
    assert.equal(sizes[2], width >= 960 ? 212 : width >= 720 ? 64 : sizes[3]);
    assert(sizes[3] >= width - 10, "Scrollbar is wider than 10px");
    for (let n = 0; n < count; n++) {
      await js(`document.querySelectorAll('.workspace-nav button')[${n}].click(); true`);
      await sleep(80);
      const page = await js("document.querySelector('.workspace-nav [aria-current=page]').textContent");
      const selected = await js(`document.querySelector('.workspace-nav [aria-current=page]').getBoundingClientRect().right`);
      assert(selected <= width, page + " selected offscreen");
      const overflow = await js("document.documentElement.scrollWidth - innerWidth");
      assert(overflow <= 1, page + " at " + width + "px overflows by " + overflow);
      if (page === "Agents") {
        assert(await js(`["wasm-inspect","wasm-create"].every(id => {
          const el = document.getElementById(id);
          return el && getComputedStyle(el).backgroundColor === (id === "wasm-create" ? "rgb(224, 30, 38)" : "rgb(5, 6, 8)") &&
            getComputedStyle(el).transitionDuration === "0s" && el.querySelector("svg");
        })`), "Missing flat WASM actions");
      }
      // Counts what is drawn, so a filled button that is styled by hand also fails.
      const filled = await js(`[...document.querySelectorAll("button")].filter(el => el.checkVisibility() &&
        getComputedStyle(el).backgroundColor === "rgb(224, 30, 38)").length`);
      assert(filled <= 1, page + " has " + filled + " filled buttons");
      if ([520,1040].includes(width) || (page === "Agents" && width === 720)) {
        const image = await win.webContents.capturePage();
        writeFileSync(join(dir, page + "-" + width + ".png"), image.resize({width}).toPNG(), {flag:"wx"});
      }
    }
    console.log("Checked", count, "pages at", width);
  }
  for (const id of ["settings-tab", "agents-tab"]) {
    await js(`document.querySelector('#${id}').click(); true`);
    await sleep(100);
  }
  await js("document.querySelector('#agents-create').click(); true");
  await sleep(160);
  assert.equal(await js("document.querySelector('#wasm-title').textContent"), "Deploy your agent");
  await js("document.querySelector('#wasm-write').click(); true");
  await sleep(160);
  assert(await js("!!document.querySelector('#agent-source')"));
  await js("document.querySelector('#agent-source').focus(); true");
  win.webContents.insertText("// draft retained\\n");
  await sleep(100);
  const text = await js("document.querySelector('#agent-source').value");
  assert(text.includes("// draft retained"));
  for (const width of [520, 1040]) {
    win.setSize(width,720);
    await sleep(160);
    assert(await js("document.documentElement.scrollWidth <= innerWidth"));
    assert(await js("document.querySelector('.agent-editor pre').clientWidth >= 48"));
    const image = await win.webContents.capturePage();
    writeFileSync(join(dir, `Builder-${width}.png`), image.resize({width}).toPNG(), {flag:"wx"});
  }
  for (const tab of ["settings", "wasm"]) {
    await js(`document.querySelector('#${tab}-tab').click(); true`);
    await sleep(80);
  }
  assert.equal(await js("document.querySelector('#agent-source').value"),text);
  console.log("Checked editor navigation and retention");
}
