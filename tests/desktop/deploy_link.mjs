// Reads, in the packaged app's window, where an agent's source was fetched
// from, what it follows and the newer version that was built. See
// deploy_link.py.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pipe, wait } from "../browser/chrome.mjs";

const [bundle, profile, agent, words, follows = "", update = ""] = process.argv.slice(2);
const work = dirname(dirname(profile));
assert.equal(process.platform, "darwin");
assert.equal(realpathSync(work), work);
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
assert.equal(profile, join(work, "electron/local-node"));
assert.match(agent, /^[0-9a-f]{64}$/);
const base = realpathSync(new URL("../../.build/mac-app/", import.meta.url));
assert.equal(realpathSync(bundle), resolve(bundle));
assert(bundle.startsWith(`${base}/`) && bundle.endsWith("/out/Bunker-darwin-arm64/Bunker.app"));

const child = spawn(
  join(bundle, "Contents/MacOS/bunker-desktop"),
  [`--user-data-dir=${join(work, "electron")}`, "--disable-background-networking",
   "--disable-component-update", "--disable-sync", "--remote-debugging-pipe"],
  { cwd: work, env: { HOME: work, TMPDIR: work }, stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
);
await once(child, "spawn");
const exit = once(child, "exit");
const send = pipe(child, []);
let forced = false;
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
    assert(!exceptionDetails, "Renderer failed");
    return result.value;
  };
  const until = async (label, expression) => {
    for (const end = Date.now() + 30000; !(await js(expression));) {
      assert(Date.now() < end, `Never saw: ${label}`);
      await sleep(250);
    }
  };
  const row = `.agent[data-agent="${agent}"]`;
  await until("the menu", 'Boolean(document.querySelector("#wasm-tab"))');
  await js('document.querySelector("#wasm-tab").click(); true');
  await until("the agent in the list", `document.querySelector(${JSON.stringify(`${row} .st`)})?.textContent === "3 alive"`);
  await js(`document.querySelector(${JSON.stringify(row)}).click(); true`);
  await until("the agent's page", 'Boolean(document.querySelector("#wasm-where"))');
  const read = await js('Array.from(document.querySelectorAll("#wasm-source > *"), (e) => e.textContent)');
  assert.deepEqual(read, ["Built from", words]);
  const line = (id) => js(`document.querySelector("#${id} dd")?.textContent.replace(/\\s+/g, " ") ?? ""`);
  assert.equal(await line("wasm-follow"), follows);
  assert.equal(await line("wasm-update"), update);
  await js('document.querySelector("#wasm-where").scrollIntoView(); true');
  await sleep(900);
  const { data } = await send("Page.captureScreenshot", { format: "png" }, sessionId);
  const shots = mkdtempSync(join(base, "screen-"));
  writeFileSync(join(shots, "source.png"), Buffer.from(data, "base64"), { flag: "wx", mode: 0o600 });
  console.log(`CHECK the app's agent page reads: Built from ${read[1]}${follows && `. Follows ${follows}`}${update && `. New version: ${update}`} (${join(shots, "source.png")})`);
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
