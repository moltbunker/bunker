// Run after package_mac.py. Exercise the real desktop transport without
// opening Electron or asking an owner to approve anything.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import { buildMainEntry } from "../build.mjs";

const app = realpathSync(process.argv[2]);
const cli = join(app, "Contents/Resources/bin/bunker");
await buildMainEntry("authoring", "src/control/build-client.ts", ".vite/test-authoring");
const desktop = fileURLToPath(new URL("../.vite/test-authoring/authoring.cjs", import.meta.url));
const kitName = readdirSync(dirname(cli)).find((name) => /^kit-[0-9a-f]{64}$/.test(name));
assert(kitName);
const work = mkdtempSync("/private/tmp/bunker-build-");
const profile = join(work, "node");
const dest = join(work, "second");
const options = { cwd: work, timeout: 200_000, env: {} };
const execute = promisify(execFile);

// The unconfined fixture starts the disposable daemon and reads the files
// under test. After bootstrap, neither client can run a helper, contact
// peers or read the compiler kit, cached results or second build.
const rules = `(version 1)
  (allow default)
  (deny process-fork process-exec*)
  (allow process-exec* (literal (param "CLIENT")))
  (deny network*)
  (allow network-outbound (remote unix-socket (literal (param "SOCKET"))))
  (deny file-read* file-write*
    (subpath (param "KIT"))
    (subpath (param "CACHE"))
    (subpath (param "OUTPUT")))`;
const restricted = (client, args) => execute("/usr/bin/sandbox-exec", [
  "-D", `CLIENT=${client}`, "-D", `SOCKET=${join(profile, "control.sock")}`,
  "-D", `KIT=${join(dirname(cli), kitName)}`, "-D", `CACHE=${join(work, "starter/.bunker")}`,
  "-D", `OUTPUT=${dest}`, "-p", rules, client, ...args,
], options);
const run = async (...args) => {
  const cmd = [...args, "--node", profile, "--json"];
  const { stdout } = args[0] === "daemon" ? await execute(cli, cmd, options) : await restricted(cli, cmd);
  return JSON.parse(stdout);
};

const desktopCall = async (method, ...args) => {
  const { stdout } = await restricted(realpathSync(process.execPath), ["-e", `
    const [modulePath, method, profile, args] = process.argv.slice(1);
    const client = require(modulePath);
    client[method](profile, AbortSignal.timeout(180000), ...JSON.parse(args))
      .then((result) => process.stdout.write(JSON.stringify(result)))
      .catch((error) => { console.error(error); process.exitCode = 1; });
  `, desktop, method, profile, JSON.stringify(args)]);
  return JSON.parse(stdout);
};

let started = false;
try {
  // Verify restrictions inside the same policy the desktop transport uses.
  // The only TCP address attempted is loopback. A refused connection is
  // insufficient here, the OS must reject the attempt itself.
  await restricted(realpathSync(process.execPath), ["-e", `
    const assert = require("node:assert/strict");
    const denied = ({code}) => code === "EPERM" || code === "EACCES";
    assert.throws(() => require("node:fs").statSync(process.argv[1]), denied);
    assert.throws(() => require("node:child_process").execFileSync("/usr/bin/true"), denied);
    const socket = require("node:net").connect(1, "127.0.0.1");
    socket.on("connect", () => assert.fail("unexpected TCP access"));
    socket.on("error", (e) => assert(denied(e)));
  `, join(dirname(cli), kitName)]);
  await run("daemon", "start");
  started = true;
  const report = join(work, "report.json");
  const doctor = await run("doctor", "--export", report);
  assert(doctor.checks.some((c) => c.name === "Build kit" && c.ok));
  assert.deepEqual(JSON.parse(readFileSync(report, "utf8")).checks, doctor.checks);
  const create = (language) => run("new", "starter", "--lang", language, "--id", "example");
  const project = await create("c");
  await run("daemon", "restart");
  assert.deepEqual(await create("c"), project);
  await assert.rejects(create("python"), (e) => e.code === 1 && e.stderr.includes("--id"));
  const plan = await run("deploy", "./starter", "--plan");
  assert.equal(plan.deployed, false);
  const builds = join(work, "starter/.bunker");
  const folders = readdirSync(builds);
  assert.equal(folders.length, 1);
  const folder = join(builds, folders[0]);
  const review = await desktopCall("inspectBuild", folder);
  assert.equal(review.component, plan.component_sha256);
  const result = await desktopCall("testBuild", join(folder, "agent.wasm"), review, "abc");
  assert.equal(Buffer.from(result.data).toString(), "ABC");

  const source = readFileSync(join(work, "starter/agent.c"), "utf8");
  const built = await desktopCall("buildAgent", dest, {
    language: "c", name: "second", route: "upper", source, input: "xyz", expected: "XYZ",
  });
  assert.equal(Buffer.from(built.reply.data).toString(), "XYZ");
  await run("daemon", "restart");
  assert.deepEqual(await run("wasm", "inspect", dest), built.review);
  assert.deepEqual(await run("deploy", "./starter", "--plan"), plan);
  const retest = await run("wasm", "run", join(dest, "agent.wasm"),
    "--sha256", built.review.component, "--public", "--route", "upper", "--input", "abc");
  assert.equal(retest.reply, "ABC");
  console.log("PASS build, restart, inspect and retest in both directions");
} finally {
  if (started) await run("daemon", "stop");
  for (let i = 0; started && i < 80 && readdirSync(profile).includes("control.sock"); i++) await sleep(100);
  assert(!started || !readdirSync(profile).includes("control.sock"));
  rmSync(work, { recursive: true });
}
