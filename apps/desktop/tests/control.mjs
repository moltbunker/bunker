import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  readFileSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { buildMainEntry } from "../build.mjs";
import { buildNative } from "../native/build.mjs";
import { until, withDaemon } from "./daemon.mjs";
import { testPeer } from "./peer.mjs";

buildNative();
await buildMainEntry("client", "src/control/client.ts", ".vite/test");
const require = createRequire(import.meta.url);
const {
  getStatus,
  watchStatus,
  monitor,
  lifecycle,
  previewPlan,
} = require("../.vite/test/client.cjs");
await testPeer(getStatus);
const native = require("../.vite/native/control-peer.node");
for (const path of ["", "relative", "/tmp\0bad", `/${"x".repeat(102)}`]) {
  assert.throws(() => native.connectPeer(path), { code: "DENIED" });
}

await withDaemon(async ({ dir, profile, cli, start, stop, stopped, running }) => {
  const status = () => getStatus(profile, AbortSignal.timeout(6000));
  const assertMatches = async () => {
    const { major, state, capabilities, ...fields } = await cli("status", "--activity");
    assert.equal(major, 1);
    assert.equal(capabilities, 511);
    assert.equal(fields.reservedSlots, 0);
    const legacy = await cli("status");
    assert(!Object.hasOwn(legacy, "reservedSlots"));
    assert.equal(legacy.activeJobs, fields.activeJobs + fields.reservedSlots);
    const desktop = await status();
    assert.deepEqual(desktop, {
      ...fields,
      capabilities: capabilities & 15,
      state: state.slice(6).toLowerCase(),
    });
    return desktop;
  };

  await assert.rejects(status(), { state: "unavailable" });
  await assert.rejects(getStatus(profile, AbortSignal.abort()), { state: "cancelled" });
  await start();
  const first = await assertMatches();
  const example = fileURLToPath(new URL("../../../paper-index.yaml", import.meta.url));
  const yaml = readFileSync(example, "utf8");
  const preview = (value, status = first, signal = AbortSignal.timeout(6000)) =>
    previewPlan(profile, value, status, signal);
  async function checkPlan(file) {
    const expected = await cli("plan", file);
    const result = await preview(readFileSync(file, "utf8"));
    assert(
      isDeepStrictEqual(result, {
        ok: true,
        profile: first.profile,
        generation: first.generation,
        ...expected,
      }),
      "Desktop and CLI plan previews differ",
    );
    return result;
  }
  const original = await checkPlan(example);
  assert.equal(
    original.plan_sha256,
    "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f",
  );
  const changed = join(dir, "changed.yaml");
  writeFileSync(
    changed,
    yaml.replace("fuel_per_event: 10000000", "fuel_per_event: 9007199254740993"),
    {
      mode: 0o600,
      flag: "wx",
    },
  );
  const second = await checkPlan(changed);
  assert.notEqual(second.plan_sha256, original.plan_sha256);
  assert.equal(second.plan.service.limits.fuel_per_event, "9007199254740993");
  assert.deepEqual(await preview(`${yaml}\nname: duplicate\n`), { ok: false, error: "invalid" });
  assert.deepEqual(await preview(yaml, { ...first, capabilities: 511 }), {
    ok: false,
    error: "denied",
  });
  assert.deepEqual(await preview(yaml, first, AbortSignal.abort()), { ok: false, error: "stale" });
  const action = (kind, expected) => lifecycle(profile, kind, expected, AbortSignal.timeout(6000));
  await assert.rejects(action("drain", first), { state: "denied" });
  assert.equal((await status()).state, "ready");
  mkdirSync(join(dir, "isolated"), { mode: 0o700 });
  const standalone = join(dir, "isolated", "client.cjs");
  copyFileSync(new URL("../.vite/test/client.cjs", import.meta.url), standalone);
  await assert.rejects(require(standalone).getStatus(profile, AbortSignal.timeout(6000)), {
    state: "native",
  });
  const alias = join(dir, "alias");
  symlinkSync(profile, alias);
  await assert.rejects(getStatus(alias, AbortSignal.timeout(6000)), { state: "denied" });
  const socket = join(profile, "control.sock");
  const key = join(profile, "control-desktop.key");
  for (const [file, initial] of [
    [profile, 0o700],
    [socket, 0o600],
    [key, 0o600],
  ]) {
    chmodSync(file, initial | 0o040);
    await assert.rejects(status(), { state: "denied" });
    chmodSync(file, initial);
  }
  linkSync(key, `${key}.second`);
  await assert.rejects(status(), { state: "denied" });
  unlinkSync(`${key}.second`);
  renameSync(key, `${key}.original`);
  symlinkSync(`${key}.original`, key);
  await assert.rejects(status(), { state: "denied" });
  unlinkSync(key);
  // A different disposable credential must reject the server proof.
  writeFileSync(key, randomBytes(32), { mode: 0o600, flag: "wx" });
  await assert.rejects(status(), { state: "denied" });
  assert.deepEqual(await preview(yaml), { ok: false, error: "denied" });
  renameSync(`${key}.original`, key);
  await assertMatches();

  const controller = new AbortController();
  const snapshots = [];
  const task = monitor(profile, (next) => snapshots.push(next), controller.signal);
  try {
    await until(() => snapshots.at(-1)?.state === "online");
    await until(() => snapshots.length > 1, 15000);
    assert.deepEqual(
      snapshots.map((item) => item.state),
      ["online", "online"],
    );
    await cli("drain");
    await until(() => snapshots.at(-1)?.status?.state === "draining");
    const previous = await assertMatches();
    assert.deepEqual(snapshots.at(-1).status, previous);
    assert(BigInt(previous.cursor) > BigInt(first.cursor));
    await stop();
    await until(() => snapshots.at(-1)?.state !== "online");
    await sleep(450);
    assert(!running());
    await assert.rejects(status(), { state: "unavailable" });
    await start();
    const restarted = await assertMatches();
    assert.notEqual(restarted.generation, first.generation);
    assert.deepEqual(await preview(yaml), { ok: false, error: "stale" });
    const renewed = await preview(yaml, restarted);
    assert(renewed.ok && renewed.plan_sha256 === original.plan_sha256);
    await until(() => snapshots.at(-1)?.status?.generation === restarted.generation);
    const resume = new AbortController();
    const updates = [];
    await assert.rejects(
      watchStatus(
        profile,
        previous,
        (next) => {
          updates.push(next);
          resume.abort();
        },
        resume.signal,
      ),
      { state: "cancelled" },
    );
    assert.deepEqual(updates, [restarted]);
  } finally {
    controller.abort();
    await task;
  }
  assert(running());
  await stop();
  for (const role of ["desktop", "cli"]) {
    const credential = join(profile, `control-${role}.key`);
    renameSync(credential, `${credential}.missing`);
    await assert.rejects(start(), /control_unavailable/);
    renameSync(`${credential}.missing`, credential);
  }
  await start({ lifecycle: true });
  const granted = await assertMatches();
  await assert.rejects(action("stop", granted));
  await assert.rejects(action("stop", first), { state: "denied" });
  await assert.rejects(action("stop", { ...granted, profile: "other" }), { state: "denied" });
  assert.equal((await status()).state, "ready");
  await action("drain", granted);
  const drained = await assertMatches();
  assert.equal(drained.state, "draining");
  await action("stop", drained);
  await stopped();
  await start();
  await assert.rejects(action("stop", await status()), { state: "denied" });
  await stop();
});
console.log(
  "Passed desktop main ↔ Go daemon with CLI status and plan parity, role checks, renewal, drain, restart and cancellation.",
);
