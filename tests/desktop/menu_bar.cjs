// Load the packaged app code and drive the small window under the menu bar
// icon. Only native dialogs, the native menu pop-up and notices are substituted.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { existsSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { BrowserWindow, Menu, Notification, Tray, app, dialog, nativeTheme, screen } = require("electron");

// biome-ignore lint/suspicious/noUndeclaredEnvVars: The Python fixture launches Electron directly outside Turbo.
const archive = process.env.BUNKER_TEST_ARCHIVE;
const work = process.env.HOME;
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
const data = join(work, "electron");
const profile = join(data, "local-node");
assert.equal(app.getPath("userData"), data);
assert(!existsSync(profile));
app.getAppPath = () => archive;

const entry = "bunker-app://desktop/index.html";
const notices = [];
Notification.prototype.show = function () { notices.push(this.title); };

// The tray the app makes, the native menus it pops up and any context menu it sets.
let tray;
const popups = [];
let contextMenus = 0;
const tip = Tray.prototype.setToolTip;
Tray.prototype.setToolTip = function (...args) {
  tray ??= this;
  return tip.apply(this, args);
};
Tray.prototype.popUpContextMenu = function (menu) { popups.push(menu); };
// Where the app was told the icon is, each time it asked.
const iconLog = [];
const bounds = Tray.prototype.getBounds;
Tray.prototype.getBounds = function (...args) {
  const value = bounds.apply(this, args);
  iconLog.push(value);
  return value;
};
const setContext = Tray.prototype.setContextMenu;
Tray.prototype.setContextMenu = function (...args) {
  contextMenus++;
  return setContext.apply(this, args);
};

let failed;
const asked = [];
let drainAnswer = 0;
dialog.showErrorBox = (title, body) => { failed = `${title}: ${body}`; };
dialog.showMessageBox = async (options) => {
  asked.push(options);
  if (options.message === "Start a local node on this Mac?") return { response: 1, checkboxChecked: false };
  if (options.message === "Drain node?") return { response: drainAnswer };
  if (options.message === "Stop node?") return { response: 1 };
  failed = `Unexpected question ${options.message}`;
  return { response: 0 };
};

const report = (...parts) => console.log("MENU", ...parts);
const failures = [];
function fail(check, message) {
  failures.push(`${check} ${message}`);
  report("FAIL", check, message);
}

// The small window: navigations its page started, which navigation events
// the main process heard, and its focus events.
const started = [];
const heardNav = { "will-frame-navigate": [], "will-navigate": [] };
const focusLog = [];
let windows = 0;
app.on("browser-window-created", (_, window) => {
  if (++windows !== 2) return;
  const page = window.webContents;
  page.on("did-start-navigation", (event, url) => started.push(event?.url ?? url));
  for (const name of Object.keys(heardNav)) page.on(name, (event, url) => heardNav[name].push(event?.url ?? url));
  for (const name of ["show", "focus", "blur", "hide"]) window.on(name, () => focusLog.push(name));
});

const item = (id) => Menu.getApplicationMenu()?.getMenuItemById(id);
const pop = () => BrowserWindow.getAllWindows()
  .find((w) => !w.isDestroyed() && w.webContents.getURL() === `${entry}?menu`);
const mains = () => BrowserWindow.getAllWindows()
  .filter((w) => !w.isDestroyed() && w.webContents.getURL() === entry);
const main = () => {
  const list = mains();
  assert.equal(list.length, 1, `Expected one main window, found ${list.length}`);
  return list[0];
};
const inPop = (expression) => pop().webContents.executeJavaScript(expression);
const inMain = (expression) => main().webContents.executeJavaScript(expression);
const said = () => inPop('[document.querySelector(".pop h2")?.textContent, document.querySelector(".pop .sky p")?.textContent]');
const rows = () => inPop(`Array.from(document.querySelectorAll(".pop li button"), (b) => ({
  label: Array.from(b.childNodes).filter((n) => n.nodeType === 3).map((n) => n.textContent).join(""),
  value: b.querySelector("span")?.textContent ?? "", disabled: b.disabled }))`);
const find = (label) => `Array.from(document.querySelectorAll(".pop li button")).find((b) => b.textContent.startsWith(${JSON.stringify(label)}))`;
const press = (label) => inPop(`(() => { ${find(label)}.click(); return true })()`);
const styles = () => inPop(`Array.from(document.querySelectorAll(".pop li button"), (b) => { const s = getComputedStyle(b);
  return { text: b.textContent, height: s.height, justify: s.justifyContent, shadow: s.boxShadow, background: s.backgroundColor,
    left: Math.round(b.querySelector("svg")?.getBoundingClientRect().left ?? -1), hover: b.matches(":hover") } })`);
// A screen of the main window that is drawn, not only mounted.
const shows = (screen) => inMain(`Array.from(document.querySelectorAll('[data-screen="${screen}"]')).some((el) => el.getClientRects().length > 0)`);

async function until(check, label, timeout = 12000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (failed) throw new Error(failed);
    if (await check()) return;
    await sleep(60);
  }
  throw new Error(label);
}

async function openPop() {
  assert(!pop()?.isVisible(), "The small window was already open");
  tray.emit("click");
  await until(() => pop()?.isVisible(), "A click on the icon opened nothing");
  await until(async () => (await said())[1] !== "Checking your daemon", "The small window was never told");
}

async function closePop() {
  if (!pop()?.isVisible()) return;
  tray.emit("click");
  await until(() => !pop().isVisible(), "Could not hide the small window");
}

// The small window hides when another app takes the focus, which this test
// cannot prevent on a Mac in use. Accept only that, and open it again.
async function keepOpen(mark, what) {
  if (pop().isVisible()) return;
  // The hide event can follow the state by a moment.
  await until(() => /blur,hide$/.test(focusLog.slice(mark).join(",")), "no hide event", 1000).catch(() => undefined);
  const events = focusLog.slice(mark).join(",");
  assert(/blur,hide$/.test(events), `${what} hid the small window (${events})`);
  report("NOTE", what, `: the small window lost focus to ${frontApp()} and hid; opened again`);
  await openPop();
}

// Put things back after a failed step: small window hidden, one main window shown.
async function recover() {
  await closePop();
  if (mains().length === 1 && !main().isVisible()) main().show();
}

function forbidden(text) {
  // Sample values of the drawing and money.
  return /All 9 clones|3 agents on 4 nodes|Prover agent|Forever|\$|BUNKER\b|\bOn\b/.test(text);
}

async function checkRows(canStop) {
  const list = await rows();
  assert.deepEqual(list.map((r) => [r.label, r.value]), [
    ["Wallet", "None yet"], ["Earned today", "Nothing yet"], ["Tor", "Off"],
    ["Open MoltBunker", ""], ["Stop taking work", ""],
  ]);
  assert.deepEqual(list.map((r) => r.disabled), [false, false, false, false, !canStop]);
  const text = await inPop("document.body.innerText");
  assert(!forbidden(text), `Sample value shown: ${text}`);
}

// Where the small window should be for the icon's current place.
function placeFor(icon) {
  const middle = Math.round(icon.x + icon.width / 2);
  const area = screen.getDisplayNearestPoint({ x: middle, y: icon.y + icon.height }).workArea;
  return {
    x: Math.min(Math.max(middle - 170, area.x + 8), area.x + area.width - 340 - 8),
    y: Math.max(icon.y + icon.height + 6, area.y + 4),
    area,
  };
}

// A row press hides the small window and opens the main one on a screen.
async function row(label, screen) {
  await openPop();
  main().hide();
  await until(() => !main().isVisible(), "Main window stayed visible");
  const mark = { started: started.length, frame: heardNav["will-frame-navigate"].length, nav: heardNav["will-navigate"].length };
  await press(label);
  try {
    await until(() => !pop().isVisible(), "left the small window open", 3000);
    await until(() => mains().length === 1 && main().isVisible(), "did not show the main window", 5000);
    if (screen) await until(() => shows(screen), `did not show the ${screen} screen`, 5000);
    report("PASS 3", label, "hides the small window and shows the main window", screen ? `on [data-screen="${screen}"]` : "");
  } catch (error) {
    fail(3, `${label} ${error.message}; page started ${JSON.stringify(started.slice(mark.started))}, ` +
      `will-frame-navigate heard ${JSON.stringify(heardNav["will-frame-navigate"].slice(mark.frame))}, ` +
      `will-navigate heard ${JSON.stringify(heardNav["will-navigate"].slice(mark.nav))}`);
    await recover();
  }
}

// The name of the app in front, as macOS reports it.
function frontApp() {
  try {
    const asn = execFileSync("/usr/bin/lsappinfo", ["front"], { encoding: "utf8" }).trim();
    return execFileSync("/usr/bin/lsappinfo", ["info", "-only", "name", asn], { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

// One read of the main window held open: the throwaway daemon is paused
// while something pokes, then resumed. A canceled read comes back as stale
// or denied instead of ok.
function daemonPid() {
  const found = execFileSync("/usr/bin/pgrep", ["-f", `${profile} --desktop-lifecycle`], { encoding: "utf8" })
    .trim().split(/\s+/).map(Number);
  assert.equal(found.length, 1, "Expected one throwaway daemon");
  return found[0];
}

async function heldRead(label, poke) {
  const pid = daemonPid();
  process.kill(pid, "SIGSTOP");
  try {
    await inMain("(() => { window.__held = window.bunker.getNodeReview(); return true })()");
    await sleep(150);
    await poke();
    await sleep(250);
  } finally {
    process.kill(pid, "SIGCONT");
  }
  const result = await inMain("window.__held");
  const said = result.ok ? "ok" : result.error;
  report("held read", label, said);
  return said;
}

async function exercise(first) {
  assert.equal(first.webContents.getURL(), entry);
  await until(() => item("node-start")?.enabled, "Daemon never read as off", 15000);
  assert(tray, "No tray");

  // 1 · Daemon off: a press opens a 340 px window fitted to its rows under the icon.
  await openPop();
  const small = pop();
  const [width, height] = small.getContentSize();
  const bounds = small.getBounds();
  const placedFor = iconLog.at(-1);
  const page = await inPop(`({ iw: innerWidth, ih: innerHeight, sh: document.documentElement.scrollHeight,
    sw: document.documentElement.scrollWidth, pop: document.querySelector(".pop").offsetHeight,
    bottom: Math.max(...Array.from(document.querySelectorAll(".pop li"), (li) => li.getBoundingClientRect().bottom)),
    stretch: getComputedStyle(document.querySelector(".pop h2")).fontStretch })`);
  const displays = screen.getAllDisplays().map((d) => ({ id: d.id, bounds: d.bounds, workArea: d.workArea }));
  report("geometry", JSON.stringify({ placedFor, displays, bounds, content: [width, height], page }));
  assert.equal(width, 340);
  assert.equal(bounds.width, 340);
  assert.equal(page.iw, 340);
  assert(page.sw <= page.iw && page.sh <= page.ih, "The small window scrolls");
  assert(page.bottom <= page.ih, "The last row is cut off");
  assert(Math.abs(height - page.pop) <= 1 && height >= 200 && height <= 360, `Height ${height} does not fit ${page.pop}`);
  const spot = placeFor(placedFor);
  if (spot.x !== bounds.x || spot.y !== bounds.y)
    fail(1, `window at ${bounds.x},${bounds.y}; expected ${spot.x},${spot.y} for icon ${JSON.stringify(placedFor)}`);
  const { area } = spot;
  assert(bounds.x >= area.x && bounds.y >= area.y && bounds.x + bounds.width <= area.x + area.width &&
    bounds.y + bounds.height <= area.y + area.height, "The small window is outside the nearest display's work area");
  const onScreen = displays.some(({ bounds: d }) => placedFor.x >= d.x && placedFor.x + placedFor.width <= d.x + d.width &&
    placedFor.y >= d.y && placedFor.y + placedFor.height <= d.y + d.height);
  if (!onScreen) report("NOTE the icon was reported outside every display when the window was placed");
  assert(small.isAlwaysOnTop() && !small.isResizable() && !small.isMovable(), "Window flags differ");
  assert.equal(small.webContents.session, first.webContents.session);
  const prefs = small.webContents.getLastWebPreferences();
  assert(!prefs.preload && prefs.sandbox && prefs.contextIsolation && !prefs.nodeIntegration, "Unsafe preferences");
  assert.equal(contextMenus, 0, "The native menu is still the icon's context menu");
  report("PASS 1 opens", width, "x", height, "at", bounds.x, bounds.y, "for icon", placedFor.x, placedFor.y,
    "centred under it on the nearest display's work area, no scroll");

  // 2 · Daemon off says nothing is confirmed, and stop is off.
  assert.deepEqual(await said(), ["Daemon off", "Nothing is confirmed right now"]);
  await checkRows(false);
  let mark = focusLog.length;
  await press("Stop taking work");
  await sleep(400);
  assert.equal(asked.length, 0, "A disabled stop row acted");
  await keepOpen(mark, "the disabled stop row");
  report("PASS 2 daemon off: Daemon off / Nothing is confirmed right now; rows as drawn, stop disabled");

  // Design · the drawing's rows are 34 px, left-aligned, without an outline, also on hover.
  const plain = await styles();
  report("row styles", JSON.stringify(plain.map(({ text, height, justify, shadow, left }) => [text, height, justify, shadow, left])));
  const at = await inPop(`(() => { const r = ${find("Wallet")}.getBoundingClientRect();
    return { x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2) } })()`);
  pop().webContents.sendInputEvent({ type: "mouseMove", ...at });
  await sleep(250);
  const hovered = (await styles())[0];
  pop().webContents.sendInputEvent({ type: "mouseMove", x: 20, y: 10 });
  await sleep(150);
  report("hover", JSON.stringify(hovered));
  const icons = new Set(plain.map((s) => s.left));
  if (plain.some((s) => s.height !== "34px" || s.justify === "center" || s.shadow !== "none") || icons.size !== 1)
    fail("design", `rows differ from the drawing: ${JSON.stringify(plain)}`);
  else if (!hovered.hover) report("NOT SHOWN hover: the synthetic mouse did not hover the row");
  else if (hovered.shadow !== "none" || hovered.height !== "34px") fail("design", `hovered row: ${JSON.stringify(hovered)}`);
  else report("PASS design rows 34px, left-aligned with icons in one column, no outline; hovered row no outline, background", hovered.background);

  // 5 · No bridge, no navigation, no new window.
  assert(await inPop('typeof window.bunker === "undefined"'), "The small window has a bridge");
  const count = BrowserWindow.getAllWindows().length;
  mark = focusLog.length;
  const opened = await inPop('window.open("https://example.com/") === null');
  for (const url of ["https://example.com/", entry, "bunker-app://desktop/menu/bogus", "file:///etc/hosts",
    "bunker-app://desktop/menu/wallet/", "bunker-app://desktop/menu/wallet?x"])
    await inPop(`(() => { location.href = ${JSON.stringify(url)}; return true })()`);
  await sleep(800);
  assert.equal(pop().webContents.getURL(), `${entry}?menu`);
  await keepOpen(mark, "an unknown address");
  assert.equal(BrowserWindow.getAllWindows().length, count, "A window was opened");
  assert(opened, "window.open returned a window");
  assert.equal(main().webContents.getURL(), entry);
  assert(await inMain('typeof window.bunker.getStatus === "function"'), "The main window lost its bridge");
  assert.equal(asked.length, 0);
  report("PASS 5 no window.bunker; window.open null; https, file, entry and unknown menu addresses stayed put; main unchanged");

  // 4 · A second press hides it; a right press pops up the native menu.
  tray.emit("click");
  await until(() => !pop().isVisible(), "A second press did not hide the small window");
  tray.emit("right-click");
  assert.equal(popups.length, 1, "A right press popped up no menu");
  assert(popups[0].getMenuItemById("node-drain") && !popups[0].getMenuItemById("node-wallet"), "Wrong native menu");
  assert.equal(contextMenus, 0);
  report("PASS 4 second press hides; right press pops up the native menu with node-drain and no node-wallet");

  // Focus with the main window open. First as this test finds the app, then
  // with the app in front and the main window focused, as after a real click.
  assert(main().isVisible());
  for (const how of ["as found", "app in front, main focused"]) {
    if (how !== "as found") {
      app.focus({ steal: true });
      await until(() => BrowserWindow.getFocusedWindow() !== null, "this app never came to the front", 4000)
        .catch((error) => report("NOTE", error.message));
      main().focus();
      await sleep(400);
    }
    const mark = focusLog.length;
    const mainFocused = main().isFocused();
    await openPop();
    await sleep(1500);
    report("focus", how, JSON.stringify({ mainFocusedBefore: mainFocused, events: focusLog.slice(mark).join(","),
      open: pop().isVisible(), smallFocused: pop().isFocused(),
      focused: BrowserWindow.getFocusedWindow()?.webContents.getURL() ?? "none" }));
    if (!pop().isVisible()) {
      const events = focusLog.slice(mark).join(",");
      if (BrowserWindow.getFocusedWindow() === null)
        report("NOT SHOWN focus", how, `: another app (${frontApp()}) took the focus and the small window hid (${events})`);
      else fail("focus", `${how}: the small window closed by itself within 1.5 s while this app kept the focus (${events})`);
      continue;
    }
    if (!pop().isFocused()) {
      report("NOTE", how, "the small window stayed open without focus, so losing focus cannot hide it");
      await closePop();
      continue;
    }
    const lose = focusLog.length;
    main().focus();
    try {
      await until(() => !pop().isVisible(), "left open", 3000);
      report("PASS focus", how, ": stayed open with focus; focusing the main window hid it", focusLog.slice(lose).join(","));
    } catch {
      fail("focus", `${how}: focusing the main window left the small window open (${focusLog.slice(lose).join(",")})`);
      await closePop();
    }
  }

  // 3 · Each row asks the main process, which shows that screen.
  await row("Wallet", "wallet");
  await row("Earned today", "provide");
  await row("Tor", "tor");
  await row("Open MoltBunker");
  // With the main window closed, Wallet opens a new one on that screen.
  main().close();
  await until(() => mains().length === 0, "Main window did not close");
  await openPop();
  await press("Wallet");
  try {
    await until(() => mains().length === 1 && main().isVisible(), "opened no main window", 5000);
    await until(() => shows("wallet"), "the new window never showed the wallet screen", 15000);
    await sleep(1000);
    assert(await shows("wallet"), "the new window left the wallet screen");
    report("PASS 3 with the main window closed, Wallet opened a new main window on the wallet screen");
  } catch (error) {
    const landed = mains().length ? await inMain('Array.from(document.querySelectorAll("[data-screen]"), (el) => el.dataset.screen).join(",")') : "";
    fail(3, `with the main window closed, Wallet ${error.message} (${landed})`);
    await recover();
  }
  if (mains().length === 0) {
    item("node-show").click();
    await until(() => mains().length === 1, "Open MoltBunker in the native menu opened nothing");
  }
  await until(() => !main().webContents.isLoadingMainFrame(), "Main window never loaded");

  // 6 · Light and dark, beside the main window.
  for (const source of ["light", "dark"]) {
    nativeTheme.themeSource = source;
    await sleep(400);
    const look = `({ dark: matchMedia("(prefers-color-scheme: dark)").matches, theme: document.documentElement.dataset.theme ?? "",
      ink: getComputedStyle(document.querySelector("h2, h1") ?? document.body).color,
      sheet: getComputedStyle(document.querySelector(".v2.screen") ?? document.body).backgroundColor })`;
    report("theme", source, "small", JSON.stringify(await inPop(look)), "main", JSON.stringify(await inMain(look)));
  }
  nativeTheme.themeSource = "system";

  // 2 · Start a throwaway node while the small window is open and watch what it says.
  await openPop();
  mark = focusLog.length;
  const heard = [];
  const listen = async () => {
    const now = (await said()).join(" / ");
    if (heard.at(-1) !== now) heard.push(now);
    return now;
  };
  item("node-start").click();
  await until(async () => (await listen()).startsWith("No clones yet"), "Never read the agent list", 30000);
  await keepOpen(mark, "starting the node");
  assert(heard.every((h) => !/alive/.test(h)), "Said alive");
  if (!heard.includes("Daemon live / Reading your agents…")) report("NOTE the reading state was too short to see");
  assert.equal(heard.at(-1), "No clones yet / 0 agents on this Mac");
  await checkRows(true);
  report("PASS 2 daemon online:", heard.join(" -> "));
  await keepOpen(mark, "reading the agents");
  pop().webContents.sendInputEvent({ type: "mouseMove", x: 20, y: 10 });
  await sleep(150);
  const ring = await inPop(`(() => { const el = document.activeElement;
    return el && el !== document.body ? el.textContent + (el.matches(":focus-visible") ? " (focus ring)" : " (focused, no ring)") : "" })()`);
  if (ring) report("NOTE when captured, keyboard focus was on", ring);
  const shot = await pop().webContents.capturePage();
  writeFileSync(join(work, "menubar.png"), shot.toPNG(), { flag: "wx", mode: 0o600 });

  // 3 · Stop taking work asks the drain question; Cancel changes nothing.
  const status = await inMain("window.bunker.getStatus()");
  assert(status.state === "online" && status.status.state === "ready");
  await press("Stop taking work");
  let fromPop;
  try {
    await until(() => asked.some((q) => q.message === "Drain node?"), "asked nothing", 3000);
    await until(() => !pop().isVisible(), "left the small window open", 3000);
    await until(() => item("node-drain")?.enabled, "Drain stayed busy after Cancel");
    fromPop = asked.find((q) => q.message === "Drain node?");
    await sleep(500);
    const after = await inMain("window.bunker.getStatus()");
    assert.equal(after.state, "online");
    assert.deepEqual({ ...after.status }, { ...status.status }, "The node changed after Cancel");
    report("PASS 3 Stop taking work asked", JSON.stringify(fromPop.message), JSON.stringify(fromPop.buttons),
      "and Cancel left the node as it was (ready, generation", `${after.status.generation})`);
  } catch (error) {
    fail(3, `Stop taking work ${error.message}; small window visible ${pop().isVisible()}`);
    await recover();
  }

  // Pending reads of the main window: a navigation of the main window itself
  // cancels them (the control); the small window's must not.
  await closePop();
  await sleep(1000);
  const quiet = await heldRead("no poke (baseline)", async () => {});
  const control = await heldRead("main window navigation (control)", () =>
    inMain('(() => { location.href = "bunker-app://desktop/nowhere"; return true })()'));
  const bogus = await heldRead("small window navigation to menu/bogus", () =>
    inPop('(() => { location.href = "bunker-app://desktop/menu/bogus"; return true })()'));
  await openPop();
  const pressed = await heldRead("Open MoltBunker pressed in the small window", async () => {
    await press("Open MoltBunker");
    await until(() => !pop().isVisible(), "Open MoltBunker left the small window open", 3000);
  });
  if (quiet !== "ok" || control === "ok")
    report("NOT SHOWN reads: baseline", quiet, "control", control, "so this cannot tell");
  else if (bogus === "ok" && pressed === "ok")
    report("PASS reads: a main-window navigation canceled the held read (" + control + "); a small-window navigation and a row press did not");
  else fail("reads", `the small window canceled a held main-window read: ${bogus}, ${pressed}`);

  // The menu's own drain: the same question, then the node drains and stops.
  drainAnswer = 1;
  item("node-drain").click();
  await until(() => item("node-stop")?.enabled, "Drain failed", 15000);
  const fromMenu = asked.filter((q) => q.message === "Drain node?").at(-1);
  if (fromPop) {
    assert.notEqual(fromMenu, fromPop);
    assert.deepEqual({ ...fromMenu }, { ...fromPop }, "The two drain questions differ");
    report("PASS 3 the small window's drain question equals node-drain's (message, detail, buttons, ids)");
  }
  await openPop();
  mark = focusLog.length;
  await until(async () => (await rows()).at(-1).disabled, "Stop stayed on while draining");
  report("PASS 2 stop row off while draining:", (await said()).join(" / "));
  item("node-stop").click();
  await until(() => item("node-start")?.enabled, "Stop failed", 15000);
  await until(async () => (await said())[0] === "Daemon off", "Still claims a count with the daemon off");
  assert.deepEqual(await said(), ["Daemon off", "Nothing is confirmed right now"]);
  await checkRows(false);
  report("PASS 2 after stop, the open window says: Daemon off / Nothing is confirmed right now");

  // 7 · Quit with the small window open.
  await keepOpen(mark, "stopping the node");
  report("pids", JSON.stringify(app.getAppMetrics().map((m) => m.pid)));
  report("notices", JSON.stringify(notices));
  console.log(failures.length ? "MENU_FAILED" : "MENU_OK", failures.length);
  item("node-quit").click();
}

app.once("browser-window-created", (_, window) => {
  window.webContents.once("did-finish-load", () => exercise(window).catch((err) => {
    console.error("MENU_CHECK", err.message.slice(0, 300));
    app.exit(1);
  }));
});
require(join(archive, ".vite/build/main.cjs"));
