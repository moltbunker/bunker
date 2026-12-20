// Use a private test pipe to the fresh child, with no debugging listener.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pipe, wait } from "./window-pipe.mjs";

const [bundle, profile, expected, generation, mode] = process.argv.slice(2);
assert(mode === undefined || mode === "--managed");
const work = mode === "--managed" ? dirname(dirname(profile)) : dirname(profile);
assert.equal(process.platform, "darwin");
assert.equal(realpathSync(work), work);
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
assert.equal(profile, join(work, mode === "--managed" ? "electron/local-node" : "node"));
assert.match(expected, /^[0-9a-f]{64}$/);
assert.match(generation, /^[1-9][0-9]*$/);
const base = realpathSync(new URL("../../.build/mac-app/", import.meta.url));
assert.equal(realpathSync(bundle), resolve(bundle));
assert(bundle === join(dirname(dirname(base)), "local/Bunker.app") ||
  (bundle.startsWith(`${base}/`) && bundle.endsWith("/out/Bunker-darwin-arm64/Bunker.app")));
const child = spawn(
  join(bundle, "Contents/MacOS/bunker-desktop"),
  [...(mode === "--managed" ? [] : ["--profile", profile]), `--user-data-dir=${join(work, "electron")}`,
   "--disable-background-networking", "--disable-component-update", "--disable-sync",
   "--remote-debugging-pipe"],
  { cwd: work, env: { HOME: work, TMPDIR: work },
    stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
);
await once(child, "spawn");
const exit = once(child, "exit");
const send = pipe(child, []);
let forced = false;
try {
  const end = Date.now() + 12000;
  let page;
  while (!page && Date.now() < end) {
    await sleep(120);
    const { targetInfos } = await send("Target.getTargets");
    page = targetInfos.find((target) =>
      target.type === "page" && target.url === "bunker-app://desktop/index.html");
  }
  assert(page, "No packaged renderer");
  const { sessionId } = await send("Target.attachToTarget", { targetId: page.targetId, flatten: true });
  const call = (name, args) => send(name, args, sessionId);
  let snapshot;
  while (Date.now() < end) {
    const { result } = await call("Runtime.evaluate", {
      expression: 'Array.from(document.querySelectorAll(".node-fields dd"), e => e.textContent)',
      returnByValue: true,
    });
    if (result.value?.length) {
      snapshot = result.value;
      break;
    }
    await sleep(100);
  }
  assert(snapshot && snapshot[0] === expected && snapshot[1] === generation, "Desktop status mismatch");
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await call("Runtime.evaluate", { expression, returnByValue: true });
    assert(!exceptionDetails, "Unexpected renderer failure");
    return result.value;
  };
  await evaluate('document.querySelector("#settings-tab").click()');
  await evaluate('document.querySelector("#overview-tab").click()');
  await sleep(220);
  assert(await evaluate('document.querySelector("#node-title").getClientRects().length > 0'), "No computer overview");
  if (process.argv.includes("--paper")) {
    const waitFor = async (expression) => {
      const stop = Date.now() + 8000;
      do {
        if (await evaluate(expression)) return;
        await sleep(80);
      } while (Date.now() < stop);
      throw new Error("Paper response missing. " +
        await evaluate('document.querySelector("#local-paper-feedback")?.textContent?.slice(0,100)'));
    };
    await waitFor('Boolean(document.querySelector("#local-paper-query"))');
    await evaluate(`(() => {
      const input = document.querySelector("#local-paper-query");
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, "search");
      input.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    })()`);
    await waitFor('!document.querySelector("#local-paper-search").disabled');
    await evaluate('document.querySelector("#local-paper-search").click()');
    await waitFor('Array.from(document.querySelectorAll("[data-paper-id]"), el => el.dataset.paperId).join() === "p002,p003"');
    await evaluate('document.querySelector("[data-paper-id]").click()');
    await waitFor('document.querySelector("#local-paper-document")?.textContent.trim() === "p002 Encrypted search"');
    await evaluate('document.querySelector("#local-paper-document").scrollIntoView({block:"nearest"})');
    await sleep(100);
  } else {
    assert(await evaluate('!document.querySelector("#local-paper-query")'), "Unexpected paper access");
  }
  const { data } = await call("Page.captureScreenshot", { format: "png" });
  const shot = join(mkdtempSync(join(base, "screen-")), "overview.png");
  writeFileSync(shot, Buffer.from(data, "base64"), { flag: "wx", mode: 0o600 });
  console.log("Matched the packaged window to CLI profile and generation", shot);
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
