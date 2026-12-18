// Temporary Electron entry. Only the native file chooser is substituted.
const assert = require("node:assert/strict");
const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { app, BrowserWindow, dialog, Menu } = require("electron");
const work = process.env.HOME;
assert.match(work, /^\/private\/tmp\/bunker-developer-[A-Za-z0-9]{6}$/);
assert.equal(app.getPath("userData"), join(work, "data"));
assert.equal(__dirname, join(work, "client"));
dialog.showOpenDialog = async () => ({ canceled: true, filePaths: [] });
const save = (name, data) => {
  const path = join(work, name);
  writeFileSync(path, data, { mode: 0o600, flag: "wx" });
  return path;
};
const source = save("private-fixture-index.ts", `// Public paper index
type Paper = {
  id: string;
  title: string;
};

export function searchPapers(corpus: Paper[], query: string) {
  const term = query.trim().toLowerCase();
  return corpus.filter(paper =>
    paper.title.toLowerCase().includes(term)
  );
}
`);
const plain = save("private-fixture-plain.log", "Reading the local index\nPLAIN_OK\n");
const hostile = save("private-fixture-output.log", [
  "paper-index  /  viewer fixture",
  "  01    \x1b[32mLoaded\x1b[0m public documents",
  "  02    \x1b]8;;https://fixture.invalid\x1b\\Matched p002 and p003\x1b]8;;\x1b\\",
  "  03    \x1b]52;c;Q0xJUEJPQVJE\x07\x1b[2JXTERM_SAFE",
  "  04    \x1b]0;UNSAFE_TITLE\x07Finished",
].join("\n"));

async function exercise(window) {
  const page = window.webContents;
  const js = (expr) => page.executeJavaScript(expr);
  const origin = "bunker-app://desktop/index.html";
  assert.equal(page.getURL(), origin);
  const violations = [];
  for (const event of ["did-start-navigation", "did-create-window", "will-navigate"]) {
    page.on(event, () => violations.push(event));
  }
  // Observe renderer clipboard events without ever reading the Mac pasteboard.
  await js(`window.observed = [];
    for (const method of ["write", "writeText"]) {
      if (navigator.clipboard) {
        Object.defineProperty(navigator.clipboard, method, {
          value: async () => { observed.push("clipboard-" + method); },
        });
      }
    }
    for (const event of ["securitypolicyviolation", "copy", "cut"])
      document.addEventListener(event, e => observed.push(e.violatedDirective || event), true);`);
  assert(await js('window.bunker?.platform === "darwin" && typeof require === "undefined"'));
  async function until(check, label) {
    const end = Date.now() + 5500;
    while (!(await check())) {
      if (Date.now() > end) throw new Error(label);
      await sleep(45);
    }
  }
  app.focus();
  window.focus();
  page.focus();
  await until(() => window.isFocused() && page.isFocused(), "No window focus");
  async function click(selector) {
    const el = `document.querySelector(${JSON.stringify(selector)})`;
    await until(() => js(`Boolean(${el} && !${el}.disabled)`), selector);
    const point = await js(`(() => {
      const el = ${el};
      el.scrollIntoView({block: "nearest", inline: "nearest"});
      const r = el.getBoundingClientRect();
      const x = Math.floor(r.left + r.width / 2), y = Math.floor(r.top + r.height / 2);
      return el.contains(document.elementFromPoint(x, y)) && {x, y};
    })()`);
    assert(point && window.isFocused() && page.isFocused(), selector);
    for (const type of ["mouseDown", "mouseUp"]) {
      page.sendInputEvent({ ...point, type, button: "left", clickCount: 1 });
    }
  }
  async function choose(kind, path) {
    let response = false;
    dialog.showOpenDialog = async (parent, options) => {
      assert.equal(parent, window);
      assert(!response);
      assert.deepEqual(options.properties, ["openFile", "noResolveAliases", "dontAddToRecent"]);
      assert.deepEqual(options.filters[0].extensions, kind === "source" ? ["rs", "ts", "wit", "yaml"] : ["log"]);
      response = true;
      return { canceled: !path, filePaths: path ? [path] : [] };
    };
    await click("#open-" + kind);
    await until(() => response && js(path
      ? '!!document.querySelector("#close-file")'
      : `!!document.querySelector("#open-${kind}:enabled")`), "No " + kind + " response");
    await check();
  }
  async function check() {
    assert.equal(page.getURL(), origin);
    assert.equal(BrowserWindow.getAllWindows().length, 1);
    assert.deepEqual(violations, []);
    assert.deepEqual(await js("window.observed"), []);
    assert(await js(`!/private-fixture-|\\/private\\/tmp\\/|fixture\\.invalid|Q0xJUEJPQVJE|UNSAFE_TITLE/.test(document.documentElement.outerHTML)`), "Unexpected file path or terminal control payload");
  }
  async function capture(name, width, height) {
    window.setSize(width, height);
    await sleep(250);
    await check();
    assert(await js("document.documentElement.scrollWidth <= window.innerWidth"), "Page overflow");
    save(name + ".png", (await page.capturePage()).toPNG());
  }
  async function close() {
    await click("#close-file");
    await until(() => js('!document.querySelector(".developer-source, .xterm, #close-file")'), "File still open");
    await check();
  }
  async function readOnly(selector, content) {
    await click(selector);
    const before = await js(content);
    for (const type of ["keyDown", "char", "keyUp"]) page.sendInputEvent({ type, keyCode: "z" });
    await sleep(100);
    assert.equal(await js(content), before, "Viewer accepted input");
  }

  await click("#settings-tab");
  await click("#developer-tab");
  assert(await js('window.bunker.openDeveloperFile("source").then((value) => value.state === "denied")'));
  await choose("source");
  assert(await js('!document.querySelector("#close-file, .developer-source, .xterm")'));
  await choose("source", source);
  const lines = 'document.querySelector(".developer-source")?.textContent';
  await until(() => js(lines + '?.includes("searchPapers")'), "Source missing");
  await js('window.beforeCancel = document.querySelector(".developer-source"); true');
  await choose("output");
  assert(await js('window.beforeCancel === document.querySelector(".developer-source")'));
  await js("delete window.beforeCancel");
  await capture("source", 1040, 720);
  assert(await js('!!document.querySelector(".developer-source .syntax-keyword")'));
  await readOnly(".developer-source", lines);
  await close();

  const rows = 'document.querySelector(".xterm-rows")?.textContent';
  await choose("output", plain);
  await until(() => js(rows + '?.includes("PLAIN_OK")'), "Plain output missing");
  await close();
  await choose("output", hostile);
  await until(() => js(rows + '?.includes("XTERM_SAFE")'), "Sanitized output missing");
  assert(await js('document.querySelector(".xterm textarea")?.readOnly && !document.querySelector(".xterm a")'));
  assert.match(await js(rows), /Loaded.*Matched.*XTERM_SAFE.*Finished/s);
  await capture("output", 1040, 720);
  await readOnly(".xterm-screen", rows);
  await capture("compact", 520, 670);
  await close();
  console.log("BUNKER_DEVELOPER_OK");
  Menu.getApplicationMenu().getMenuItemById("node-quit").click();
}

app.once("browser-window-created", (_, window) => {
  window.webContents.once("did-finish-load", () => exercise(window).catch((err) => {
    console.error("Developer check failed", err.message.slice(0, 160));
    app.exit(1);
  }));
});
require("./.vite/build/main.cjs");
