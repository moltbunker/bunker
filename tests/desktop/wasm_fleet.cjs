// Run the packaged app in the pinned Electron host. Substitute native dialog
// choices and, in setup mode, drive secure fields inside a test-only helper.
// Signing, deployment and serving still use the real local implementations.
// The Python fixture starts the node on the app's profile before this runs.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { existsSync, readFileSync, readdirSync, statSync, writeFileSync } = require("node:fs");
const { dirname, join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { app, dialog, Menu, Notification } = require("electron");

// biome-ignore lint/suspicious/noUndeclaredEnvVars: The Python fixture launches Electron directly outside Turbo.
const archive = process.env.BUNKER_TEST_ARCHIVE;
// biome-ignore lint/suspicious/noUndeclaredEnvVars: The fixture passes the reviewed public build folder.
const build = process.env.BUNKER_TEST_BUILD;
const work = process.env.HOME;
const stop = process.argv.includes("--stop");
// Both ways: an agent from the command line is managed here, and one
// signed here is managed from the command line. The fixture checks the
// command line side after each step with the packaged CLI.
const bothWays = process.argv.includes("--both-ways");
const setup = process.argv.includes("--setup") || bothWays;
const profiles = {
  "--create": ["c", "c", "bunker.h", "C11"],
  "--create-rust": ["rust", "rs", "pub fn handle(", "Rust"],
  "--create-typescript": ["typescript", "ts", "route: Uint8Array", "TypeScript"],
  "--create-javascript": ["javascript", "js", "export function handle(route, input, reply)", "JavaScript"],
  "--create-python": ["python", "py", "def handle(", "Python"],
  "--create-go": ["go", "go", "func handle(", "Go via TinyGo"],
};
const modes = process.argv.filter((arg) => Object.hasOwn(profiles, arg));
assert(modes.length <= 1);
const create = modes[0];
const [language, extension, marker, languageLabel] = profiles[create] ?? [];
// An entry [label, 0] answers Cancel.
const approvals = bothWays
  ? [["Stop", 0], "Stop", "Start", "Restart", "Review signature", "Review signature", "Review activation"]
  : setup ? ["Review signature", "Review activation", "Stop"]
  : stop ? ["Stop"] : ["Start", "Restart"];
const destinations = bothWays ? [] : ["owner"];
if (create) {
  assert(setup && !stop && build === join(work, "Uppercase"));
  approvals.unshift("Build & test");
  destinations.unshift("Uppercase");
}
const audit = join(work, "native", "decisions");
const decisions = () => existsSync(audit) ? readFileSync(audit, "utf8").trim().split("\n") : [];
const helperCalls = () => decisions().slice(bothWays ? 4 : 0);
let stage = "initialization";
let selected = false;
let alertText = "";

function fail(error) {
  console.error("FLEET_CHECK", stage, alertText, helperCalls().join(" "), String(error?.message ?? "").slice(0, 160));
  app.exit(1);
}

function checkFixturePrompt() {
  assert(!stop && build);
  if (bothWays) assert.deepEqual(decisions(), ["init-new", "public-key", "approve-wasm", "activate-wasm"]);
  const child = require("node:child_process");
  const execFile = child.execFile;
  child.execFile = function (binary, ...rest) {
    assert(!binary.endsWith("/bunker-owner"), "The desktop called the signer directly");
    return execFile(binary, ...rest);
  };
}

const profile = join(work, "electron", "local-node");

async function exercise(window) {
  const page = window.webContents;
  const js = (expression) => page.executeJavaScript(expression);
  let source;
  let opened = 0;
  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  // Only setup chooses a folder. The node lists an existing agent by itself.
  dialog.showOpenDialog = async (parent, options) => {
    assert.equal(parent, window);
    assert(setup);
    opened++;
    if (bothWays && selected && opened === 2) {
      assert(options.properties.includes("openFile") && options.buttonLabel === "Unlock");
      return { canceled: false, filePaths: [join(work, "owner", "owner.vault")] };
    }
    if (create) {
      assert(!selected && options.properties.includes("openFile"));
      assert.deepEqual(options.filters[0].extensions, [extension]);
      return { canceled: false, filePaths: [join(work, `starter.${extension}`)] };
    }
    assert((bothWays || !selected) && opened === 1 && options.properties.includes("openDirectory"));
    assert(options.properties.includes("dontAddToRecent"));
    selected = true;
    return { canceled: false, filePaths: [build] };
  };
  if (setup) {
    dialog.showSaveDialog = async (parent, options) => {
      assert.equal(parent, window);
      assert(options.properties.includes("dontAddToRecent"));
      const dir = destinations.shift();
      assert(dir);
      if (dir === "Uppercase") {
        assert(!selected);
        assert.equal(options.buttonLabel, "Choose build folder");
        selected = true;
      } else {
        assert(selected);
        assert.equal(dir, "owner");
        assert.equal(options.buttonLabel, "Create owner folder");
      }
      return { canceled: false, filePath: join(work, dir) };
    };
  }
  dialog.showMessageBox = async (parent, options) => {
    assert.equal(parent, window);
    assert(selected && approvals.length);
    const [label, response] = [].concat(approvals[0], 1);
    assert.deepEqual(options.buttons, ["Cancel", label]);
    assert.equal(options.defaultId, 0);
    assert.equal(options.cancelId, 0);
    if (approvals[0] === "Build & test") {
      assert(options.detail.includes(build) && options.message.includes("upper"));
      assert(options.message.includes(`in ${languageLabel} and test`));
      for (const text of [source, "Bunker 2.0", "BUNKER 2.0"]) {
        assert(options.detail.includes(createHash("sha256").update(text).digest("hex")));
      }
    } else if (label.startsWith("Review ")) {
      assert.match(options.detail, /[a-f0-9]{64}/);
    } else {
      assert.match(options.detail, /Owner key\n[a-f0-9]{64}/);
      assert.match(options.detail, /Release SHA-256\n[a-f0-9]{64}/);
    }
    if (label === "Restart") assert.match(options.message, /clone 2/);
    approvals.shift();
    return { response };
  };

  // An agent from elsewhere is opened from the list. One signed here opens
  // by itself, and is announced on a screen of its own once it is alive.
  let wanted;
  let born = false;
  const follow = async () => {
    // The announcement is pictured once, before the check goes on to the agent.
    if (!born && await js('!!document.querySelector("[data-screen=born] #wasm-meet")')) {
      born = true;
      // Capture the complete diagram, including with reduced motion.
      const deadline = Date.now() + 5000;
      while (!await js(`(() => {
        const labels = [...document.querySelectorAll("[data-screen=born] .lives .late")];
        return labels.length === 3 && labels.every((el, i) => getComputedStyle(el).opacity === "1" &&
          el.querySelector(".b")?.textContent === "Clone " + (i + 1));
      })()`)) {
        assert(Date.now() < deadline, "Missing clone labels on the alive screen");
        await sleep(80);
      }
      writeFileSync(join(work, "born.png"), (await page.capturePage()).toPNG(), { mode: 0o600, flag: "wx" });
    }
    return js(`(() => {
    document.querySelector("#wasm-meet")?.click();
    document.querySelector(${JSON.stringify(setup ? `.agent[data-agent="${wanted ?? ""}"]` : ".agent[data-agent]")})?.click();
    return true;
  })()`);
  };

  async function until(label, check, timeout = 10000) {
    stage = label;
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      await follow();
      const message = await js('document.querySelector(".wasm-notice[role=alert], #agent-error")?.textContent');
      if (message) {
        if (/^[A-Za-z0-9 .,‘’'–-]{1,160}$/.test(message)) alertText = message;
        throw new Error();
      }
      if (await check()) return;
      await sleep(timeout > 100000 ? 400 : 80);
    }
    throw new Error();
  }

  async function press(id, keyboard = false) {
    const button = `document.getElementById(${JSON.stringify(id)})`;
    await until(id, () => js(`!!${button}?.matches("button:enabled")`));
    // A native sheet or the splash may return focus asynchronously.
    // Wait for this window to own the event before locating its target.
    if (!window.isFocused() || !page.isFocused()) await focus();
    stage = id;
    const point = await js(`(() => {
      const el = ${button};
      el.scrollIntoView({block:"nearest"});
      el.focus();
      const bounds = el.getBoundingClientRect();
      const x = Math.floor(bounds.x + bounds.width/2), y = Math.floor(bounds.y + bounds.height/2);
      const top = document.elementFromPoint(x, y);
      if (document.activeElement === el && el.contains(top)) return {x, y};
      return { why: document.activeElement !== el ? "not focused" : "covered by " + top?.tagName + "." + top?.className };
    })()`);
    assert(point.x !== undefined, `${id}: ${point.why}`);
    assert(window.isFocused() && page.isFocused(), `${id}: the window is not focused`);
    if (keyboard) {
      for (const type of ["keyDown", "keyUp"]) page.sendInputEvent({ type, keyCode: "Space" });
    } else {
      for (const type of ["mouseDown", "mouseUp"]) {
        page.sendInputEvent({ ...point, type, button: "left", clickCount: 1 });
      }
    }
  }

  // A brought build shows its reservation first. Continue opens the screen to sign.
  async function reserve() {
    await until("reservation", () => js('!!document.querySelector("#wasm-continue")'));
    await press("wasm-continue");
  }

  async function capture(name) {
    stage = "capture";
    await js("window.scrollTo(0, 0)");
    await sleep(160);
    assert(await js("document.documentElement.scrollWidth <= window.innerWidth"));
    assert(await js('!document.body.textContent.includes("/private/tmp/")'));
    if (setup) {
      assert(await js('!document.body.textContent.includes("/Users/")'));
      assert(await js('!document.querySelector("input[type=password]")'));
    }
    const picture = await page.capturePage();
    assert(!picture.isEmpty());
    writeFileSync(join(work, name), picture.toPNG(), { mode: 0o600, flag: "wx" });
  }

  async function focus() {
    app.focus({ steal: true });
    window.focus();
    page.focus();
    await until("focus", () => window.isVisible() && window.isFocused() && page.isFocused());
  }

  async function replaceText(id, text) {
    const field = `document.getElementById(${JSON.stringify(id)})`;
    await js(`${field}.focus(); ${field}.select()`);
    await page.insertText(text);
    await until(id, () => js(`${field}.value === ${JSON.stringify(text)}`));
  }

  async function createStarter() {
    await press("wasm-create", true);
    await until("ways in", () => js('!!document.querySelector("#wasm-write:enabled")'));
    await press("wasm-write", true);
    await until("starter", () => js('!!document.querySelector("#agent-compile:enabled")'));
    if (language !== "c") {
      await js(`(() => {
        const select = document.getElementById("agent-language");
        Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(
          select, ${JSON.stringify(language)});
        select.dispatchEvent(new Event("change", {bubbles:true}));
      })()`);
      await until("language switch", () => js(`
        document.getElementById("agent-language").value === ${JSON.stringify(language)} &&
        document.getElementById("agent-source").value.includes(${JSON.stringify(marker)})`));
    }
    const starter = await js(`["name", "route", "input", "expected", "source"]
      .map(id => document.getElementById("agent-" + id).value)`);
    source = starter.pop();
    assert.deepEqual(starter, ["Uppercase", "upper", "Bunker 2.0", "BUNKER 2.0"]);
    assert(source.includes(marker));
    source += language === "python" ? "# Public desktop check.\n" : "// Public desktop check.\n";
    writeFileSync(join(work, `starter.${extension}`), source, { flag: "wx", mode: 0o600 });
    await press("agent-open");
    await until("import", async () => await js('document.getElementById("agent-source").value') === source);
    await press("settings-tab");
    await press("agents-tab");
    await press("agents-create");
    await until("resume draft", () => js('!!document.querySelector("#agent-compile:enabled")'));
    assert.equal(await js('document.getElementById("agent-source").value'), source);
    // What the checks, the reply and Reserve runtime say, read from the window.
    const told = () => js(`(() => {
      const aside = document.querySelector("#wasm-builder aside");
      return { heading: aside.querySelector("h2").textContent,
        checks: [...aside.querySelectorAll("ul.done li")].map((li) => li.dataset.state).join(" "),
        says: aside.querySelector(".says").textContent, reserve: document.getElementById("agent-review").disabled };
    })()`);
    // Before a build nothing is claimed: no tick, no reply and nothing to reserve.
    assert.deepEqual(await told(), { heading: "Not built yet", checks: "wait wait wait", says: "—", reserve: true });
    await capture("editor.png");
    await focus();
    await press("agent-compile");
    await until("starter build", () => js(
      'document.getElementById("agent-reply")?.textContent === "BUNKER 2.0"'), 205000);
    assert.deepEqual(await told(), { heading: "It works", checks: "ok ok ok", says: "BUNKER 2.0", reserve: false });
    assert.equal(readFileSync(join(build, `agent.${extension}`), "utf8"), source);
    await focus();
    await replaceText("agent-input", "Second check 42!");
    await press("agent-test", true);
    await until("independent test", () => js(
      'document.getElementById("agent-reply")?.textContent === "SECOND CHECK 42!"'), 25000);
    await capture("builder.png");
    await js('document.getElementById("agent-review").scrollIntoView({block:"end"})');
    await sleep(120);
    writeFileSync(join(work, "results.png"), (await page.capturePage()).toPNG(), { mode: 0o600, flag: "wx" });
    await press("agent-review");
    await reserve();
    await until("prefilled probe", () => js(`document.getElementById("wasm-probe")?.value === "Bunker 2.0" &&
      document.getElementById("wasm-probe-status").dataset.status === "match"`));
    assert.equal(await js('document.querySelector("#wasm-draft .wasm-caption").textContent'),
      `${languageLabel} · Public WASM · This Mac`);
  }

  await focus();
  // The splash covers the window until the daemon's first answer.
  await until("splash", () => js('!document.querySelector(".splash")'), 20000);
  await press("wasm-tab");
  if (setup) {
    await until("agents page", () => js('!!document.querySelector("#wasm-create:enabled")'));
    await sleep(100); // Allow the initial list read to finish.
  } else {
    await until("agent record", () => js('!!document.querySelector("#wasm-record")'));
    selected = true;
  }
  const serving = `document.querySelector('#wasm-record[data-running="true"][data-active="true"]') &&
    document.querySelectorAll('.wasm-slots [data-state="serving"]').length === 3`;
  if (bothWays) return crossCheck();

  // The packaged CLI reads the same node as the app, with its own key.
  function cli(...args) {
    const out = execFileSync(join(dirname(archive), "bin", "bunker"), [...args, "--profile", profile],
      { cwd: "/", env: {}, encoding: "utf8", timeout: 15000 });
    return args.includes("--json") ? JSON.parse(out) : out;
  }
  function agents() {
    return cli("agents", "list", "--json");
  }
  function named(name) {
    const found = agents().filter((a) => a.name === name);
    assert.equal(found.length, 1, name);
    return found[0];
  }
  function clones(a) {
    return a.clones.map((c) => `${c.state}/${c.restarts}`).join(" ");
  }
  // Every clone of this node runs with a profile inside its agents folder.
  function clonePids() {
    try {
      return execFileSync("/usr/bin/pgrep", ["-f", join(profile, "agents") + "/"], { encoding: "utf8" })
        .trim().split(/\s+/).map(Number).sort((a, b) => a - b);
    } catch {
      return [];
    }
  }
  function report(step, value) {
    console.log("CHECK", step, JSON.stringify(value));
  }
  async function eventually(label, check, timeout = 15000) {
    stage = label;
    const end = Date.now() + timeout;
    while (!check()) {
      if (Date.now() > end) throw new Error();
      await sleep(250);
    }
  }

  async function crossCheck() {
    const restarts = 'Number(document.querySelector("#wasm-slot-2").dataset.restarts)';
    const fromCli = named("cli-shift");
    assert.equal(fromCli.state, "serving");
    wanted = fromCli.id;
    // 1. Deployed from the command line, shown without choosing a folder.
    await until("command line agent", () => js(`document.querySelector("#wasm-record")?.dataset.agent ===
      ${JSON.stringify(fromCli.id)} && Boolean(${serving})`), 20000);
    assert.equal(opened, 0);
    selected = true;
    await capture("agents-serving.png");
    report("1 app shows the CLI agent", {
      agent: fromCli.id.slice(0, 16), cli: clones(fromCli), foldersOpened: opened,
      page: await js(`[...document.querySelectorAll(".wasm-slots [data-state]")].map(e => e.dataset.state).join(" ")`),
    });

    // 5. Cancel a stop. Nothing changes.
    let pids = clonePids();
    assert.equal(pids.length, 3);
    await press("wasm-stop");
    await until("stop cancelled", async () => approvals.length === 6 &&
      await js('!!document.querySelector("#wasm-stop:enabled")'));
    await sleep(1500);
    const kept = named("cli-shift");
    assert(kept.state === "serving" && clones(kept) === clones(fromCli));
    assert.deepEqual(clonePids(), pids);
    report("5 cancelled stop", { cli: clones(kept), samePids: true });

    // 2. Stop, start and restart in the app. The command line sees each.
    await press("wasm-stop");
    await until("app stopped", () => js(`!!document.querySelector('#wasm-record[data-running="false"]')`), 32000);
    await eventually("CLI stopped", () => named("cli-shift").state === "stopped" && clonePids().length === 0);
    report("2 CLI after app stop", { state: named("cli-shift").state, clones: clonePids().length });
    await focus();
    await press("wasm-start");
    await until("app started", () => js(`Boolean(${serving})`), 45000);
    const started = named("cli-shift");
    assert(started.state === "serving" && started.activation_sha256 === fromCli.activation_sha256);
    assert.equal(helperCalls().length, 0);
    report("2 CLI after app start", {
      state: started.state, sameActivation: true, signerCalls: helperCalls().length,
    });
    const before = started.clones[1].restarts;
    await press("wasm-restart-2", true);
    await until("app restarted clone 2", () => js(`Boolean(${serving} && ${restarts} > ${before})`), 32000);
    await eventually("CLI restart", () => {
      const a = named("cli-shift");
      return a.state === "serving" && a.clones[1].restarts === before + 1;
    });
    report("2 CLI after app restart", { cli: clones(named("cli-shift")) });

    // 5 and 3. Sign a release here. The first native prompt is cancelled.
    pids = clonePids();
    await focus();
    wanted = undefined;
    await press("wasm-back");
    await press("wasm-create");
    await until("ways in", () => js('!!document.querySelector("#wasm-bring:enabled")'));
    await press("wasm-bring", true);
    await reserve();
    await until("build review", () => js('!!document.querySelector("#wasm-probe")'));
    await press("wasm-open-owner");
    await until("owner open", () => js('!!document.querySelector("#wasm-owner")'), 35000);
    await focus();
    await replaceText("wasm-probe", "xyz");
    await until("probe match", () => js('!!document.querySelector("#wasm-release:enabled")'));
    const vault = () => readdirSync(join(work, "owner")).map((name) => {
      const info = statSync(join(work, "owner", name));
      return `${name}:${info.size}:${info.mtimeMs}`;
    }).sort().join(" ");
    const signed = vault();
    writeFileSync(join(work, "native", "cancel-once"), "", { flag: "wx", mode: 0o600 });
    await press("wasm-release");
    await until("signature cancelled", async () => !existsSync(join(work, "native", "cancel-once")) &&
      await js('!!document.querySelector("#wasm-release:enabled")'), 45000);
    assert(!existsSync(join(work, "native", "cancel-once")));
    await sleep(1000);
    assert.deepEqual(agents().map((a) => a.name), ["cli-shift"]);
    assert.deepEqual(clonePids(), pids);
    assert.equal(vault(), signed);
    report("5 cancelled signature", {
      agents: agents().map((a) => `${a.name}:${a.state}`), samePids: true, vaultUnchanged: true,
    });
    await focus();
    await press("wasm-release");
    await until("signed release", () => js(`!!document.querySelector(
      '#wasm-record[data-running="true"][data-active="false"]')`), 45000);
    await focus();
    await until("three ready clones", () => js(`!!document.querySelector("#wasm-activate:enabled") &&
      document.querySelectorAll('.wasm-slots [data-state="ready"]').length === 3`), 45000);
    await press("wasm-activate", true);
    await until("signed activation", () => js(`Boolean(${serving})`), 55000);
    assert.deepEqual(helperCalls(),
      ["public-key", "approve-wasm", "approve-wasm", "activate-wasm"]);
    const fromApp = named(build.split("/").pop().toLowerCase());
    assert.equal(fromApp.state, "serving");
    report("3 CLI lists the app agent", { agents: agents().map((a) => `${a.name}:${a.state}`) });
    await focus();
    await capture("agents-two.png");

    // 4. The fixture compares these after the app has quit.
    report("4 clones before quit", clonePids());
    stage = "quit";
    assert.equal(approvals.length, 0);
    const quit = Menu.getApplicationMenu()?.getMenuItemById("node-quit");
    assert(quit?.enabled);
    console.log("FLEET_OK");
    quit.click();
  }

  if (setup) {
    if (create) await createStarter();
    else {
      await press("wasm-inspect", true);
      await reserve();
    }
    await until("build review", () => selected && js('!!document.querySelector("#wasm-probe")'));
    await press("wasm-new-owner");
    await until("owner creation", () => js('!!document.querySelector("#wasm-owner")'), 35000);
    await focus();
    await replaceText("wasm-probe", "xy");
    await until("probe mismatch", () => js(`document.getElementById("wasm-probe").value === "xy" &&
      document.getElementById("wasm-probe-status").dataset.status === "mismatch" &&
      document.getElementById("wasm-release").disabled`));
    await replaceText("wasm-probe", create ? "Bunker 2.0" : "xyz");
    await until("probe match", () => js('!!document.querySelector("#wasm-release:enabled")'));
    window.setSize(1040, 850);
    await capture("draft.png");
    await press("wasm-release");
    // Enrollment starts the clones. Requests stay blocked until activation.
    await until("signed release", () => js(`!!document.querySelector(
      '#wasm-record[data-running="true"][data-active="false"]')`), 45000);
    assert.equal(destinations.length, 0);
    await focus();
    await until("three ready clones", () => js(`!!document.querySelector("#wasm-activate:enabled") &&
      document.querySelectorAll('.wasm-slots [data-state="ready"]').length === 3`), 45000);
    await capture("ready.png");
    await press("wasm-activate", true);
    await until("signed activation", () => js(`Boolean(${serving})`), 55000);
    assert.deepEqual(helperCalls(),
      ["init-new", "approve-wasm", "activate-wasm"]);
    await focus();
    await capture("active.png");
  }
  if (stop) {
    await until("replacement serving", () => js(`Boolean(${serving} &&
      document.querySelector('#wasm-slot-1[data-replacement="true"]'))`), 45000);
    await capture("repaired.png");
  }
  if (stop || setup) {
    await press("wasm-stop");
    await until("agent stopped", () => js(`!!document.querySelector('#wasm-record[data-running="false"]')`), 32000);
  } else {
    // Starting again needs no new signature. The activation is kept.
    await press("wasm-start");
    await until("three activated clones", () => js(`Boolean(${serving})`), 45000);
    const restarts = 'Number(document.querySelector("#wasm-slot-2").dataset.restarts)';
    const before = await js(restarts);
    assert(Number.isSafeInteger(before) && before >= 0);
    await press("wasm-restart-2", true);
    await until("second clone restarted", () => js(`Boolean(${serving} && ${restarts} > ${before})`), 32000);
    await capture("fleet.png");
    window.setSize(520, 720);
    await until("compact window", () => js("window.innerWidth === 520"));
    await capture("fleet-narrow.png");
  }

  stage = "quit";
  assert.equal(approvals.length, 0);
  const quit = Menu.getApplicationMenu()?.getMenuItemById("node-quit");
  assert(quit?.enabled);
  console.log("FLEET_OK");
  quit.click();
}

try {
  assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
  assert.equal(app.getPath("userData"), join(work, "electron"));
  app.getAppPath = () => archive;
  if (setup) checkFixturePrompt();
  Notification.prototype.show = () => {};
  dialog.showErrorBox = fail;
  app.once("browser-window-created", (_, window) => {
    window.webContents.once("did-finish-load", () => exercise(window).catch(fail));
  });
  require(join(archive, ".vite/build/main.cjs"));
} catch {
  fail();
}
