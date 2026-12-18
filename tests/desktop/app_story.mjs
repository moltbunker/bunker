// Reads the packaged app's window over a private test pipe while the command
// line changes the node underneath it. See app_story.py.
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pipe, wait } from "../browser/chrome.mjs";

const [bundle, profile, cli, agent] = process.argv.slice(2);
const work = dirname(dirname(profile));
assert.equal(process.platform, "darwin");
assert.equal(realpathSync(work), work);
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
assert.equal(profile, join(work, "electron/local-node"));
assert.match(agent, /^[0-9a-f]{64}$/);
const base = realpathSync(new URL("../../.build/mac-app/", import.meta.url));
assert.equal(realpathSync(bundle), resolve(bundle));
assert(bundle === join(dirname(dirname(base)), "local/Bunker.app") ||
  (bundle.startsWith(`${base}/`) && bundle.endsWith("/out/Bunker-darwin-arm64/Bunker.app")));

const name = "story";
const bunker = (...args) => spawnSync(cli, [...args, "--node", profile], { cwd: work, env: {}, timeout: 60000 });
const clonePids = () => {
  try {
    return execFileSync("/usr/bin/pgrep", ["-f", `${join(profile, "agents")}/`], { encoding: "utf8" })
      .trim().split(/\s+/).map(Number);
  } catch {
    return [];
  }
};

const child = spawn(
  join(bundle, "Contents/MacOS/bunker-desktop"),
  [`--user-data-dir=${join(work, "electron")}`, "--disable-background-networking",
   "--disable-component-update", "--disable-sync", "--remote-debugging-pipe"],
  { cwd: work, env: { HOME: work, TMPDIR: work }, stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
);
await once(child, "spawn");
const exit = once(child, "exit");
const send = pipe(child, []);
const shots = mkdtempSync(join(base, "screen-"));
let forced = false;
let step = "start";
try {
  let page;
  for (const end = Date.now() + 12000; !page && Date.now() < end;) {
    await sleep(120);
    const { targetInfos } = await send("Target.getTargets");
    page = targetInfos.find((t) => t.type === "page" && t.url === "bunker-app://desktop/index.html");
  }
  assert(page, "No packaged renderer");
  const { sessionId } = await send("Target.attachToTarget", { targetId: page.targetId, flatten: true });
  const js = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true }, sessionId);
    assert(!exceptionDetails, `Renderer failed during ${step}`);
    return result.value;
  };
  const text = (selector) => js(`document.querySelector(${JSON.stringify(selector)})?.textContent ?? ""`);
  const click = (selector) => js(`document.querySelector(${JSON.stringify(selector)}).click(); true`);
  // Everything a person can read in the window right now.
  const shown = () => js(`(() => {
    const out = [];
    const walk = (node) => {
      if (node.nodeType === 3) return void out.push(node.data);
      if (node.nodeType !== 1 || node.hidden || node.getAttribute("aria-hidden") === "true") return;
      const label = node.getAttribute("aria-label");
      if (label) out.push(label);
      node.childNodes.forEach(walk);
    };
    walk(document.body);
    return out.join(" ").replace(/\\s+/g, " ");
  })()`);
  const until = async (label, check, timeout = 30000) => {
    step = label;
    for (const end = Date.now() + timeout; ;) {
      if (await check()) return;
      if (Date.now() > end) throw new Error(`Never saw: ${label}. Window says: ${(await shown()).slice(0, 600)}`);
      await sleep(250);
    }
  };
  const shot = async (file) => {
    await sleep(900);
    const { data } = await send("Page.captureScreenshot", { format: "png" }, sessionId);
    writeFileSync(join(shots, `${file}.png`), Buffer.from(data, "base64"), { flag: "wx", mode: 0o600 });
  };
  const stage = () => js('document.querySelector(".stage .say")?.getAttribute("aria-label") ?? ""');
  const told = () => js('Array.from(document.querySelectorAll(".stage .say, .events .what b"), (e) => e.getAttribute("aria-label") ?? e.textContent)');
  const row = `.agent[data-agent="${agent}"]`;

  // 1. Home tells the story the node recorded, and the foot counts the clones.
  await until("the story of a live agent", async () =>
    (await text("#home-title")) === "Encrypted messaging channel" && (await told()).includes(`${name} came alive`));
  assert((await told()).includes(`You deployed ${name}`));
  await until("three clones in the foot", async () => /Daemon live\s*3 clones, this Mac/.test(await text("#daemon-state")));
  await shot("1-home");

  // 2. The list and the agent's page say alive, with a line for each clone.
  await click("#wasm-tab");
  await until("the agent in the list", async () => (await text(`${row} .st`)) === "3 alive");
  await shot("2-agents");
  // The way in offers only what works today, and leads to the editor.
  await click("#wasm-create");
  await until("the ways to bring an agent", async () => (await text("#wasm-title")) === "Deploy your agent" &&
    await js('Boolean(document.querySelector("#wasm-write") && document.querySelector("#wasm-bring[data-bunker-setup=inspect]"))'));
  assert.equal(await js('document.querySelector(".trail [aria-current=step]").textContent'), "Bring it");
  await shot("2b-deploy");
  await click("#wasm-write");
  await until("the editor", async () => await js('!!document.querySelector("#wasm-builder")') && (await text("#wasm-title")) === "Uppercase");
  await shot("2c-editor");
  await click("#home-tab");
  await click("#wasm-tab");
  assert.equal(await text("#wasm-title"), "Uppercase", "The editor was lost by looking at another screen");
  await js('document.querySelector("#agent-close").click(); true');
  await until("back at the list", async () => (await text("#wasm-title")) === "Your agents");
  await click(row);
  await until("the agent's page", async () => (await text("#wasm-title")) === `${name} is alive`);
  assert.equal(await js('document.querySelectorAll(".lives .dot").length'), 3);
  assert.match(await js('document.querySelector(".lives").getAttribute("aria-label")'),
    /^Clone 1 alive since \d\d:\d\d\. Clone 2 alive since \d\d:\d\d\. Clone 3 alive since \d\d:\d\d\.$/);
  await shot("3-agent");

  // 3. One clone is killed. The story says it went dark, and that the agent
  // escaped only once the spare has answered.
  const before = clonePids();
  assert.equal(before.length, 3, "Expected three clone processes");
  process.kill(before[1], "SIGKILL");
  await click("#home-tab");
  await until("a clone went dark", async () => (await told()).includes(`A clone of ${name} went dark`));
  await until("the escape", async () => (await told()).includes(`${name} escaped`), 60000);
  const order = await told();
  assert(order.indexOf(`${name} escaped`) < order.indexOf(`A clone of ${name} went dark`), "The escape came before the loss");
  await shot("4-escaped");
  await click("#wasm-tab");
  await until("alive again", async () => (await text("#wasm-title")) === `${name} is alive`);
  assert.equal(await js('document.querySelectorAll(".lives .x").length'), 1, "No cross where the clone was lost");
  assert.equal(await js('document.querySelectorAll(".lives .dot").length'), 3);
  await shot("5-grown-back");

  // 4. The node stops. Nothing in the window says alive any more: only when
  // it was last seen alive.
  assert.equal(bunker("daemon", "stop").status, 0);
  await until("the agent's page without a live claim", async () =>
    /^story was last seen alive at \d\d:\d\d$/.test(await text("#wasm-title")));
  await until("the foot says off", async () => /Daemon off\s*Last seen \d\d:\d\d/.test(await text("#daemon-state")));
  let all = await shown();
  assert(!/is alive|\d alive\b|Alive \d|Now \d\d:\d\d/.test(all), `A stale screen still says alive: ${all.slice(0, 400)}`);
  assert.equal(await js('document.querySelectorAll(".lives .dot").length'), 0);
  await shot("6-agent-stale");
  await click("#wasm-back");
  await until("the list without a live claim", async () => /^Seen \d\d:\d\d$/.test(await text(`${row} .st`)));
  await click("#home-tab");
  await until("the daemon is off", async () => (await text("#home-title")) === "Your daemon is off");
  all = await shown();
  assert.match(all, /This Mac hosts nothing right now\. Your agents were last seen alive at \d\d:\d\d\./);
  assert(!/is alive|\d alive\b|Live from/.test(all), "The off screen still says alive");
  assert(await js('Boolean(document.querySelector("#daemon-start[data-bunker-node=start]:not(:disabled)"))'), "No Start daemon button");
  await shot("7-daemon-off");

  // 5. The node comes back, and so does the story: stopped, started, alive.
  assert.equal(bunker("daemon", "start").status, 0);
  await until("live again", async () => (await text("#home-title")) === "Encrypted messaging channel" &&
    (await stage()) === `${name} came alive`, 60000);
  const after = await told();
  assert(after.indexOf("Your daemon started") < after.indexOf("Your daemon stopped"), "The stop and the start are out of order");
  assert.equal(after.filter((line) => line === "Your daemon stopped").length, 1, "One stop was told twice");
  await shot("8-back");
  console.log("PASS the app told the agent's story: alive, a clone dark, escaped, daemon off with last seen, and back", shots);
} finally {
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGTERM");
    try {
      await wait(exit, 4000);
    } catch {
      child.kill("SIGKILL");
      await wait(exit, 2000);
      forced = true;
    }
  }
}
assert(!forced, "Packaged app did not stop");
