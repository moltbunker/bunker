// Called only by headless_owner.py with a fresh, throwaway node and
// independent test authority. Each client invocation exits before the next.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { copyFileSync, mkdirSync, existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import { buildMainEntry } from "../../apps/desktop/build.mjs";

const [bundle, profile, daemon, work] = process.argv.slice(2);
assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
assert.equal(realpathSync(work), work);
assert.equal(profile, join(work, "electron/local-node"));
assert.equal(daemon, join(work, "native/bunkerd"));
const cli = join(bundle, "Contents/Resources/bin/bunker");
const node = realpathSync(process.execPath);
const socket = join(profile, "control.sock");
const project = join(work, "starter");
const output = join(work, "editor");
const vault = join(work, "owner/owner.vault");
const decisions = () => readFileSync(join(work, "native/decisions"), "utf8")
  .trim().split("\n").filter((line) => /^(?:approve|activate)-wasm$/.test(line));

const desktopRoot = join(work, "desktop");
mkdirSync(join(desktopRoot, "native"), { recursive: true, mode: 0o700 });
copyFileSync(join(bundle, "Contents/Resources/app.asar.unpacked/.vite/native/control-peer.node"),
  join(desktopRoot, "native/control-peer.node"));
for (const name of ["agent", "owner", "build"])
  await buildMainEntry(name, "src/control/" + name + "-client.ts", join(desktopRoot, name + "-client"));

const execute = promisify(execFile);
const run = async (client, args) => {
  const { stdout } = await execute("/usr/bin/sandbox-exec", [
    "-D", "CLIENT=" + client, "-D", "SOCKET=" + socket, "-D", "KIT=" + dirname(cli),
    "-D", "NATIVE=" + dirname(daemon), "-D", "OWNER=" + dirname(vault),
    "-D", "CACHE=" + join(project, ".bunker"), "-D", "OUTPUT=" + output,
    "-p", `(version 1)
      (allow default)
      (deny process-fork process-exec*)
      (allow process-exec* (literal (param "CLIENT")))
      (deny network*)
      (allow network-outbound (remote unix-socket (literal (param "SOCKET"))))
      (deny file-read* file-write* (subpath (param "NATIVE")) (subpath (param "CACHE"))
        (subpath (param "OWNER")) (subpath (param "OUTPUT")))
      (deny file-read-data (subpath (param "KIT")))
      (allow file-read-data (literal (param "CLIENT")))`,
    client, ...args,
  ], { cwd: work, timeout: 200_000, env: {} }).catch((e) => {
    const action = client === cli ? args[0] : args[3];
    throw new Error(String(action) + " failed (" + e.code + ") " + e.stderr?.slice(-350));
  });
  if (args[0] !== "stop") return stdout && JSON.parse(stdout);
};
const command = (...args) => run(cli, [...args, "--node", profile, "--json"]);
const desktop = (name, method, ...args) => run(node, ["-e", `
  const [path, method, profile, args] = process.argv.slice(1);
  require(path)[method](profile, AbortSignal.timeout(180000), ...JSON.parse(args))
    .then((r) => console.log(JSON.stringify(r, (_, v) => typeof v === "bigint" ? String(v) : v)))
    .catch((e) => { console.error(e); process.exitCode = 1; });
`, join(desktopRoot, name + "-client", name + ".cjs"), method, profile, JSON.stringify(args)]);
const fleets = async () => (await desktop("agent", "listAgents")).fleets;
const until = async (check) => {
  for (let n = 0; n < 100; ++n) {
    if (await check()) return;
    await sleep(200);
  }
  assert.fail("Timed out waiting for fixture");
};
const restart = async () => {
  await run(cli, ["stop", "--profile", profile]);
  await until(() => !existsSync(socket));
  await assert.rejects(desktop("agent", "listAgents"));
  await assert.rejects(command("ls"));
  assert(!existsSync(socket));
  const child = spawn(daemon, ["run", "--profile", profile, "--agents", "--desktop-review", "--desktop-lifecycle"],
    { cwd: "/", env: {}, stdio: "ignore", detached: true });
  child.unref();
  await until(() => fleets().then(() => true, () => false));
};

const match = (row, fleet) => {
  assert.equal(row.id, fleet.agent);
  assert.equal(row.owner, fleet.owner);
  assert.equal(row.release_sha256, fleet.release);
  assert.equal(row.component_sha256, fleet.component);
  assert.equal(row.expires_unix, fleet.expires);
  assert.equal(row.created_unix, fleet.created);
  assert.equal(row.name, fleet.name);
  assert.equal(row.state.toLowerCase(), fleet.state);
  assert.deepEqual(row.routes, fleet.routes);
};
const signatures = ["approve-wasm", "activate-wasm"];
const create = () => command("new", "starter", "--lang", "c", "--id", "starter");
const original = await create();
const source = readFileSync(join(project, "agent.c"), "utf8");
const { review } = await desktop("build", "buildAgent", output, {
  language: "c", name: "editor", route: "upper", source, input: "abc", expected: "ABC",
});
const status = await command("wasm", "resume", output);
assert.equal(status.component_sha256, review.component);
assert.equal(status.receipt_sha256, review.receipt);
const { key } = await desktop("owner", "openOwner", vault, true);
const { fleet: draft } = await desktop("agent", "prepareAgent", {
  name: "editor", buildDir: output, component: review.component, receipt: review.receipt, owner: key, input: "abc",
});
assert.equal(draft.state, "prepared");
assert.deepEqual(decisions(), []);
match((await command("ls"))[0], draft);

await restart();
assert.deepEqual(await create(), original);
assert.deepEqual(await command("wasm", "resume", "--operation-id", status.operation_id), status);
await assert.rejects(command("resume", draft.agent, "--vault", join(work, "wrong/owner.vault")));
assert.deepEqual(decisions(), []);
const resumed = await command("resume", draft.agent, "--vault", vault);
assert.equal(resumed.clones_alive, 3);
const [active] = await fleets();
match(resumed, active);
assert.equal(active.release, draft.release);
assert.equal(active.agent, draft.agent);
assert.equal(active.expires, draft.expires);
match(await command("resume", draft.agent, "--vault", vault), active);
assert.deepEqual(decisions(), signatures);
const stopped = await desktop("agent", "changeAgent", active, "stop");
match((await command("ls"))[0], stopped);
assert.equal(stopped.state, "stopped");
console.log("PASS CLI creation, editor build, daemon restart, CLI approval and desktop stop");

const plan = await command("deploy", project, "--minutes", "15", "--plan", "--build-id", "from-cli");
assert.equal(plan.deployed, false);
const pending = await command("deploy", project, "--minutes", "15", "--prepare-only", "--vault", vault, "--build-id", "from-cli");
assert.equal(pending.state.toLowerCase(), "prepared");
assert.deepEqual(decisions(), signatures);
await restart();
const other = (await fleets()).find((v) => v.agent === pending.id);
match(pending, other);
const recovered = await desktop("build", "buildStatus", { operationId: "from-cli" });
assert.equal(recovered.state, "built");
assert.equal(recovered.directory, project);
const imported = await desktop("build", "resumeBuild", project);
assert.equal(imported.review.component, pending.component_sha256);
assert.equal(plan.component_sha256, pending.component_sha256);
const terms = await desktop("agent", "existingTerms", other);
assert.equal(Number(terms.memoryBytes), plan.memory_bytes);
assert.equal(terms.seconds, plan.runtime_seconds);
assert.equal(terms.seconds, draft.expires - draft.created);
assert.equal((await desktop("owner", "openOwner", vault, false)).key, other.owner);
await assert.rejects(desktop("owner", "approveAgent", { ...other, component: "01".repeat(32) }));
assert.deepEqual(decisions(), signatures);
await desktop("owner", "approveAgent", other);
let ready;
await until(async () => {
  ready = (await fleets()).find((v) => v.agent === pending.id);
  return ready.state === "ready";
});
const proof = await desktop("agent", "proveAgent", ready);
const activated = await desktop("owner", "approveAgent", ready, proof.activation);
assert.equal(activated.release, ready.release);
let serving;
await until(async () => {
  serving = (await fleets()).find((v) => v.agent === pending.id);
  return serving.state === "serving";
});
assert.equal(serving.release, other.release);
assert.deepEqual(decisions(), [...signatures, ...signatures]);
const rows = await command("ls");
assert.equal(rows.length, 2);
match(rows.find((v) => v.id === pending.id), serving);
await run(cli, ["agents", "stop", serving.name, "--profile", profile, "--json"]);
assert((await fleets()).every((v) => v.state === "stopped"));
console.log("PASS CLI project build, desktop inspection and activation, CLI stop, two signatures per release");

// Stop the daemon while the real compiler owns the one-shot output.
// Both clients must see interruption, and neither can consume more attempts.
const partial = join(work, "partial");
const sourceFile = join(project, "agent.c");
const build = () => command("wasm", "build", sourceFile, "--public", "--sha256", review.source,
  "--out", partial, "--input", "abc", "--expect", "ABC", "--route", "upper", "--operation-id", "interrupted");
const attempt = build().then(() => false, () => true);
await until(() => existsSync(join(partial, "request.json")));
const running = await desktop("build", "buildStatus", { directory: partial });
assert.equal(running.state, "running");
assert.equal(running.operationId, "interrupted");
await restart();
assert(await attempt);
const interrupted = await command("wasm", "resume", "--operation-id", "interrupted");
assert.equal(interrupted.state, "interrupted");
assert.equal((await desktop("build", "buildStatus", { operationId: "interrupted" })).state, interrupted.state);
await assert.rejects(build());
await assert.rejects(desktop("build", "resumeBuild", partial));
assert(!existsSync(join(partial, "agent.wasm")));
assert.deepEqual(decisions(), [...signatures, ...signatures]);
console.log("PASS interrupted VM build retained its ID and consumed destination without another attempt");
