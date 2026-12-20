// Run only under the disposable Electron test host. The packaged main,
// preload, renderer, native control transport and review broker stay intact.
const assert = require("node:assert/strict");
const children = require("node:child_process");
const { createHash } = require("node:crypto");
const { existsSync, lstatSync, realpathSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { app, dialog, Notification } = require("electron");

const work = process.env.HOME;
// biome-ignore lint/suspicious/noUndeclaredEnvVars: The fixture launches this host directly.
const { resources, owner, agent, device, address, forbidden } = JSON.parse(process.env.BUNKER_PRIVATE_WINDOW);
const archive = join(resources, "app.asar");
const vault = join(work, "first/keys/owner.vault");
const profile = join(work, "first/node");
const steps = [
  ["discover", "Find the stored agents and this device ID"],
  ["list", "Read the names of stored items"],
  ["secret-list", "Read local secret names and grants"],
  ["kit-check", "Verify all twelve recovery words"],
  ["wallet-address", "Read the recovery wallet address"],
];
let stage = "boot";
let host;
let expected;
let confirmed = 0;
const launchers = [];
const fail = () => {
  // Never send renderer content, signer output, paths or exceptions to logs.
  process.stdout.write(`FAILED ${stage}\n`);
  app.exit(1);
};
const refuse = () => { fail(); return { canceled: true, response: 0 }; };

function isolate() {
  assert.match(work, /^\/private\/tmp\/bks-[a-zA-Z0-9_-]+$/);
  assert.equal(app.getPath("userData"), join(work, "electron"));
  assert.equal(realpathSync(work), work);
  assert.equal(lstatSync(work).mode & 0o7777, 0o700);
  assert.equal(realpathSync(vault), vault);
  assert.deepEqual(process.argv.filter(v => v.startsWith("--profile")), [`--profile=${profile}`]);
  assert.equal(realpathSync(resources), resources);
  assert.match(resources, /\/Bunker\.app\/Contents\/Resources$/);
  for (const publicId of [owner, agent, device]) assert.match(publicId, /^[a-f0-9]{64}$/);
  assert.match(address, /^0x[0-9a-f]{40}$/);
  Object.defineProperty(process, "resourcesPath", { value: resources });
  app.getAppPath = () => archive;
  Notification.prototype.show = () => {};
  for (const name of ["showSaveDialog", "showSaveDialogSync", "showMessageBoxSync", "showErrorBox", "showOpenDialogSync"])
    dialog[name] = refuse;
  dialog.showOpenDialog = async (parent, options) => {
    if (expected?.phase !== "vault" || parent !== host ||
        options.title !== "Select the owner's encrypted vault file" || options.buttonLabel !== "Unlock" ||
        JSON.stringify(options.properties) !== JSON.stringify(["openFile", "noResolveAliases", "dontAddToRecent", "showHiddenFiles"]))
      return refuse();
    expected.phase = "confirm";
    return { canceled: false, filePaths: [vault] };
  };
  dialog.showMessageBox = async (parent, options) => {
    if (expected?.phase !== "confirm" || parent !== host || options.type !== "question" ||
        options.defaultId !== 0 || options.cancelId !== 0 || options.signal?.aborted ||
        options.message !== steps[confirmed][1] ||
        JSON.stringify(options.buttons) !== JSON.stringify(["Cancel", "Continue in Terminal"]) ||
        options.detail !== expected.detail) return refuse();
    expected.phase = "terminal";
    return { response: 1 };
  };
  const execFile = children.execFile;
  children.execFile = (file, ...rest) => {
    if (file !== "/usr/bin/open") return execFile(file, ...rest);
    const [args, options, done] = rest;
    if (expected?.phase !== "terminal" || args.length !== 3 ||
        args[0] !== "-b" || args[1] !== "com.apple.Terminal" ||
        !/^\/private\/tmp\/bnk-review-[a-zA-Z0-9]+\/Bunker\.command$/.test(args[2]) ||
        options.cwd !== "/" || Object.keys(options.env).length !== 0 || typeof done !== "function") return refuse();
    expected.phase = "launched";
    launchers.push(args[2]);
    // Python receives the path via an anonymous pipe and verifies the
    // launcher against this package before running it on a fresh PTY.
    process.stdout.write(`LAUNCH ${steps[confirmed][0]} ${args[2]}\n`);
    done(null, "", "");
  };
}

async function exercise(window) {
  host = window;
  const page = window.webContents;
  const js = code => page.executeJavaScript(code);
  const until = async (name, probe) => {
    stage = name;
    const end = Date.now() + 15000;
    while (Date.now() < end) {
      const result = await probe();
      if (result) return result;
      await sleep(70);
    }
    throw new Error("Timeout");
  };
  const press = async (name, selector, text = "") => {
    const point = await until(name, () => {
      if (!window.isVisible() || !window.isFocused() || !page.isFocused()) {
        app.focus({ steal: true });
        window.show();
        window.focus();
        page.focus();
        return;
      }
      return js(`(() => {
        const el = [...document.querySelectorAll(${JSON.stringify(selector)})].find(e =>
          !e.disabled && e.getClientRects().length && (!${JSON.stringify(text)} || e.textContent.trim() === ${JSON.stringify(text)}));
        if (!el) return;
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
  const section = "[data-screen=settings] .private-storage > details";
  async function check() {
    // Hash only in the test host. The page never receives even synthetic
    // values, and only the redacted success/failure marker leaves this process.
    const text = await js(`[document.body.textContent, ...[...document.querySelectorAll("input,textarea")].map(e=>e.value)].join("\\n")`);
    assert(!text.includes(work) && !text.includes("BUNKER_REVIEW_TOKEN"));
    for (const [size, digest] of forbidden) {
      for (let i = 0; i + size <= text.length; i++) {
        if (createHash("sha256").update(text.slice(i, i + size)).digest("hex") === digest) throw new Error("Private material");
      }
    }
  }
  async function request(ready, container = section) {
    const [action] = steps[confirmed];
    const discover = action === "discover";
    const vaultOnly = action === "kit-check" || action === "wallet-address";
    const detail = [
      ...(vaultOnly ? [] : [`Owner  ${owner}`]),
      ...(discover || vaultOnly ? [] : [`Agent  ${agent}`]),
      ...(discover ? [] : [`Vault  ${vault}`]),
      "The signed Bunker tools will open in Terminal. Enter private information only in the signer.",
    ].join("\n\n");
    expected = { phase: discover ? "confirm" : "vault", detail };
    const scope = vaultOnly ? ":not([data-bunker-owner]):not([data-bunker-agent])" :
      discover ? `[data-bunker-owner="${owner}"]` : `[data-bunker-agent="${agent}"]`;
    await press(action, `${container} [data-bunker-private="${action}"]${scope}`);
    await until(`${action}-result`, () => expected.phase === "launched" && js(ready));
    await check();
    expected = undefined;
    confirmed++;
  }
  assert.equal(page.getURL(), "bunker-app://desktop/index.html");
  await press("settings", "aside [data-page=settings]");
  await press("storage", `${section} > summary`);
  await press("owner", `${section} input[placeholder="64 lowercase hexadecimal characters"]`);
  await page.insertText(owner);
  await request(`!!document.querySelector('${section} option[value="${agent}"]') &&
    document.querySelector("${section}").textContent.includes("${device}")`);
  await press("agent", `${section} input[placeholder="Select above or paste a 64-character ID"]`);
  await page.insertText(agent);
  await request(`JSON.stringify([...document.querySelectorAll("${section} tbody tr")].map(row =>
    [...row.cells].slice(0,3).map(cell => cell.textContent.replace(/[^A-Za-z0-9]/g, "")))) ===
    JSON.stringify([["counter","Value","64"],["archive","File","1152000"]])`);
  await press("secrets", `${section} fieldset[aria-label="Agent data"] button`, "Secrets");
  await request(`document.querySelector("${section} .private-grant summary b")?.textContent === "credential" &&
    document.querySelector("${section} .private-grant summary").textContent.includes("No grant")`);
  await press("collapse", `${section} > summary`);
  await press("recovery", "[data-screen=settings] button", "Check kit");
  await request('!!document.querySelector("[data-screen=kitcheck] code.public-pin")', "[data-screen=kitcheck]");
  assert.equal(await js('document.querySelector("[data-screen=kitcheck] code.public-pin").textContent'), owner);
  await press("done", "[data-screen=kitcheck] button", "Done");
  await press("wallet", "aside [data-page=wallet]");
  const wallet = "[data-screen=wallet] .wallet-inspect";
  await request(`!!document.querySelector("${wallet} code.public-pin")`, wallet);
  assert.equal(await js(`document.querySelector("${wallet} code.public-pin").textContent`), address);
  stage = "cleanup";
  assert.equal(confirmed, steps.length);
  assert.equal(launchers.length, steps.length);
  assert(launchers.every(path => !existsSync(path)));
  process.stdout.write("WINDOW_OK\n");
  app.exit(0);
}

try {
  isolate();
  app.once("browser-window-created", (_, window) => {
    window.webContents.once("did-finish-load", () => exercise(window).catch(fail));
  });
  require(join(archive, ".vite/build/main.cjs"));
} catch {
  fail();
}
