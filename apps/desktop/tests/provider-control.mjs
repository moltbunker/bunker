// Headless Mac package smoke test. Only bootstrap can start a daemon. The
// running clients get one Unix socket and no access to the settings file.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { buildMainEntry } from "../build.mjs";
import { until } from "./daemon.mjs";

const resources = join(realpathSync(process.argv[2]), "Contents/Resources");
const daemon = join(resources, "bin/bunkerd");
const cli = join(resources, "bin/bunker");
const digest = createHash("sha256").update(readFileSync(daemon)).digest("hex");
const work = mkdtempSync("/private/tmp/bunker-provider-test-");
const profile = join(work, "local-node");
const socket = join(profile, "control.sock");
const desktop = join(work, "transport/desktop.cjs");
const execute = promisify(execFile);
const options = { cwd: work, timeout: 35000, env: {} };
const signal = () => AbortSignal.timeout(24000);
const policy = `(version 1)
  (allow default)
  (deny process-fork process-exec*)
  (allow process-exec* (literal (param "CLIENT")))
  (deny network*)
  (allow network-outbound (remote unix-socket (literal (param "SOCKET"))))
  (deny file-write* (subpath (param "PROFILE")))
  (deny file-read* (literal (param "SETTINGS")) (literal (param "DAEMON")))`;
const restricted = (client, args, endpoint = socket) =>
  execute(
    "/usr/bin/sandbox-exec",
    [
      "-D",
      `CLIENT=${client}`,
      "-D",
      `SOCKET=${endpoint}`,
      "-D",
      `PROFILE=${profile}`,
      "-D",
      `SETTINGS=${join(profile, "node.toml")}`,
      "-D",
      `DAEMON=${daemon}`,
      "-p",
      policy,
      client,
      ...args,
    ],
    options,
  );
const run = async (...args) => {
  const { stdout } = await restricted(cli, args);
  return JSON.parse(stdout);
};
const product = (...args) => run(...args, "--node", profile, "--json");
const activity = () => run("status", "--activity", "--profile", profile);
const stopped = () => until(() => !existsSync(socket), 12000);

// Runs in a fresh sandboxed Node process. The CLI status is the reference
// for the same boot, including generation, profile and activity counts.
async function connected() {
  const assert = require("node:assert/strict");
  const [entry, resources, profile, raw] = process.argv.slice(1);
  const { phase, current, previous, revision, maintenance } = JSON.parse(raw);
  const control = require(entry);
  const signal = () => AbortSignal.timeout(19000);
  const denied = ({ code }) => code === "EPERM" || code === "EACCES";
  assert.throws(() => require("node:fs").statSync(`${profile}/node.toml`), denied);
  assert.throws(() => require("node:child_process").execFileSync("/usr/bin/true"), denied);
  const probe = require("node:net").connect(1, "127.0.0.1");
  probe.on("connect", () => assert.fail("unexpected TCP access"));
  probe.on("error", (e) => assert(denied(e)));
  if (maintenance) {
    await assert.rejects(control.getStatus(maintenance, signal()), {
      state: "denied",
    });
    const saved = await control.providerCall(maintenance, signal(), "save", {
      preset: "local",
      revision,
    });
    assert.equal(saved.state, "ready");
    assert.equal(saved.preset, "local");
    process.stdout.write(JSON.stringify(saved.revision));
    return;
  }
  const status = () => control.getStatus(profile, signal());
  const node = await status();
  const { major, state, capabilities, ...fields } = current;
  assert.equal(major, 1);
  assert.deepEqual(node, {
    ...fields,
    capabilities: capabilities & 15,
    state: state.slice(6).toLowerCase(),
  });
  assert.equal(node.state, "ready");
  const action = (kind, snapshot) => control.lifecycle(profile, kind, snapshot, signal());
  const review = await control.getNodeReview(profile, node, signal());
  // An empty pin guarantees this client cannot fall back to maintenance.
  const limits = control.providerLimits(resources, profile, "");
  const check = () => control.checkLocalProvider(resources, profile, "", signal());
  if (phase === "disabled") {
    assert.deepEqual(review, { ok: false, error: "denied" });
    await assert.rejects(control.providerCall(profile, signal(), "read"), {
      state: "denied",
    });
    assert.deepEqual(await limits(signal()), { state: "unknown" });
    assert.deepEqual(await check(), { state: "unknown" });
    await assert.rejects(action("drain", node), { state: "denied" });
    assert.deepEqual(await status(), node);
  } else {
    assert.equal(review.ok, true);
    const provider = await control.getProviderStatus(profile, node, signal());
    assert.equal(provider.ok, true);
    assert.deepEqual(
      [provider.maxJobs, provider.memoryBytes, provider.storageBytes, provider.trafficBytesPerSecond],
      [2, 1 << 30, 256 << 20, 1 << 20],
    );
    assert.deepEqual(await limits(signal()), { state: "profile_busy" });
    assert.deepEqual(await limits(signal(), { preset: "paused", revision }), {
      state: "profile_busy",
    });
    if (phase === "desktop") {
      const result = await check();
      assert.equal(result.state, "passed");
      assert(result.storageBytes > 0);
    } else {
      assert.notEqual(node.generation, previous.generation);
      await assert.rejects(action("drain", previous), { state: "denied" });
      assert.deepEqual(await status(), node);
      await action("drain", node);
      const drained = await status();
      assert.equal(drained.state, "draining");
      assert.equal((await control.getProviderStatus(profile, drained, signal())).reason, "draining");
      await action("stop", drained);
    }
  }
  process.stdout.write(JSON.stringify(node));
}

const inspect = async (phase, revision, previous, maintenance) => {
  const current = maintenance ? undefined : await activity();
  const { stdout } = await restricted(
    realpathSync(process.execPath),
    [
      "-e",
      `(${connected})().catch((err) => { console.error(err); process.exitCode = 1; })`,
      desktop,
      resources,
      profile,
      JSON.stringify({ phase, current, revision, previous, maintenance }),
    ],
    maintenance ? join(maintenance, "control.sock") : socket,
  );
  return JSON.parse(stdout);
};

// Split bootstrap from the call to test the stopped writer inside the same
// sandbox as the online client. The daemon must close its one-use endpoint.
async function stoppedSave(revision) {
  const child = spawn(daemon, ["provider-control", "--profile", profile], {
    cwd: work,
    env: {},
    stdio: ["ignore", "pipe", "ignore"],
  });
  let line = "";
  child.stdout.on("data", (chunk) => {
    line += chunk.toString("latin1");
  });
  try {
    await until(() => line.includes("\n") || child.exitCode !== null);
    assert.match(line, /^\/(?:private\/)?tmp\/bunker-maint-[0-9]{1,10}\n$/);
    const dir = realpathSync(line.trim());
    const next = await inspect("maintenance", revision, undefined, dir);
    await until(() => child.exitCode !== null);
    assert.equal(child.exitCode, 0);
    assert(!existsSync(dir));
    return next;
  } finally {
    if (child.exitCode === null) child.kill("SIGTERM");
  }
}

let plain;
try {
  // Bundle only the transport into disposable storage. Use the signed
  // package's own peer verifier, leaving all app and native outputs alone.
  const entry = join(work, "transport.mjs");
  writeFileSync(
    entry,
    ["local-node", "control/client", "control/provider-control"]
      .map(
        (name) =>
          `export * from ${JSON.stringify(fileURLToPath(new URL(`../src/${name}.ts`, import.meta.url)))};`,
      )
      .join("\n"),
  );
  symlinkSync(join(resources, "app.asar.unpacked/.vite/native"), join(work, "native"));
  await buildMainEntry("desktop", entry, join(work, "transport"));
  const { startLocalNode, providerLimits, checkLocalProvider } = createRequire(import.meta.url)(desktop);
  const badPin = "1".repeat(64);
  await assert.rejects(startLocalNode(resources, profile, badPin, signal()), /setup unavailable/);
  await assert.rejects(providerLimits(resources, profile, badPin)(signal()), /setup unavailable/);
  const limits = providerLimits(resources, profile, digest);
  const before = await limits(signal());
  assert.equal(before.state, "ready");
  assert.equal(before.preset, "unset");
  assert.equal((await checkLocalProvider(resources, profile, digest, signal())).state, "passed");
  assert(!existsSync(profile));
  const saved = await limits(signal(), {
    preset: "standard",
    revision: before.revision,
  });
  assert.equal(saved.state, "ready");
  assert.equal(saved.preset, "standard");
  assert.deepEqual(await limits(signal(), { preset: "paused", revision: before.revision }), {
    state: "limits_conflict",
  });
  assert.deepEqual(await limits(signal()), saved);
  assert.equal((await product("status")).daemon, "off");
  assert(!existsSync(socket));

  await startLocalNode(resources, profile, digest, signal());
  await until(() => existsSync(socket), 12000);
  assert.equal((await product("status")).daemon, "on");
  const first = await inspect("desktop", saved.revision);
  await execute(cli, ["daemon", "restart", "--node", profile, "--json"], options);
  await inspect("cli", saved.revision, first);
  await stopped();
  assert.deepEqual(await limits(signal()), saved);

  // A new boot without desktop opt-ins must reject the old privileges even
  // though the credentials exist and the ordinary status channel works.
  plain = spawn(daemon, ["run", "--profile", profile], {
    cwd: work,
    env: {},
    stdio: "ignore",
  });
  await until(() => existsSync(socket) || plain.exitCode !== null, 12000);
  assert.equal(plain.exitCode, null);
  await inspect("disabled");
  assert.equal((await product("daemon", "stop")).daemon, "stopping");
  await until(() => plain.exitCode !== null, 12000);
  assert.equal(plain.exitCode, 0);
  await stopped();
  assert.deepEqual(await limits(signal()), saved);
  const revision = await stoppedSave(saved.revision);
  assert.notEqual(revision, saved.revision);
  assert.deepEqual(await limits(signal()), {
    state: "ready",
    preset: "local",
    revision,
  });
  console.log(
    "PASS provider checks, stopped-only settings, CLI/desktop status, restart, drain, stop and disabled permissions",
  );
} finally {
  if (plain && plain.exitCode === null) {
    plain.kill("SIGTERM");
    await until(() => plain.exitCode !== null || plain.signalCode !== null, 12000);
  } else if (existsSync(socket)) await execute(cli, ["daemon", "stop", "--node", profile], options);
  await stopped();
  rmSync(work, { recursive: true });
}
