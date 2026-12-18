import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { buildDesktop } from "../build.mjs";
import { buildNative } from "../native/build.mjs";
import { until, withDaemon } from "./daemon.mjs";
import { installPaper } from "./paper.mjs";
import { checkPeerWindow } from "./mesh.mjs";
import { providerProfile, withReview } from "./review.cjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const jobs = process.argv.includes("--jobs");
const paper = process.argv.includes("--paper");
const planOnly = process.argv.includes("--plan");
const peers = process.argv.includes("--peers");
const provider = process.argv.includes("--provider");
const requester = process.argv.includes("--launch");
const availability = process.argv.includes("--availability") ? process.env.BUNKER_TEST_AVAILABILITY_ROLE : undefined;
if (process.argv.includes("--availability")) assert(["reader", "standby"].includes(availability));
const capture = process.argv.includes("--capture");
const visualOnly = process.argv.includes("--visual-only");
if (visualOnly) assert(requester && capture, "Visual review requires a launch capture");
assert(
  [jobs, paper, planOnly, peers, provider, requester, availability].filter(Boolean).length <= 1,
  "Choose one integration workflow",
);
if (capture) {
  assert(process.platform === "darwin" && process.getuid() !== 0, "Requires unprivileged macOS");
  assert(!jobs && !paper, "Capture is limited to the desktop, peer and provider checks");
}
const binary = join(
  root,
  ".vite/electron-test",
  process.platform === "darwin" ? "Electron.app/Contents/MacOS/Electron" : "electron",
);
if (peers || provider || requester || availability) {
  // Use the existing local application and daemon builds unchanged.
  assert.equal(process.platform, "darwin", "Requires macOS");
  assert.notEqual(process.getuid(), 0, "Requires an unprivileged user");
} else {
  buildNative();
  await buildDesktop();
}
const attachment =
  provider || requester || availability
    ? providerProfile(process.env.BUNKER_TEST_PROVIDER_PROFILE, requester, availability)
    : undefined;
const expected = availability ? process.env.BUNKER_TEST_AVAILABILITY_EXPECTED :
  requester ? process.env.BUNKER_TEST_LAUNCH_EXPECTED : undefined;
const launchState = requester ? process.env.BUNKER_TEST_LAUNCH_STATE : undefined;
if (requester) assert(["pending", "prepared", "committed"].includes(launchState));
const deadline = requester ? process.env.BUNKER_TEST_LAUNCH_DEADLINE : undefined;
if (requester || availability) assert(typeof expected === "string" && /^[a-f0-9]{64}$/.test(expected));
if (requester) assert(typeof deadline === "string" && /^(0|[1-9][0-9]{12})$/.test(deadline));

// The independent test signer sees only the fixed public plan. Run it
// after Electron exits. No test passphrase enters the Node process.
async function verifyPlanApproval({ dir, profile, stop }, example, edited, digest, { parts, form }) {
  assert.equal(parts.length, 3);
  assert.equal(parts[0], "research");
  assert.equal(parts[1], digest);
  assert.match(parts[2], /^[1-9][0-9]{9}$/);
  const normalized = join(dir, "public-form.json");
  writeFileSync(normalized, form, { flag: "wx", mode: 0o600 });
  const invoke = async (bin, args) => {
    const { stdout } = await promisify(execFile)(bin, args, {
      cwd: dir, env: {}, timeout: 45000, maxBuffer: 16384,
    });
    return JSON.parse(stdout);
  };
  const reviewed = await invoke(join(root, "../../.build/bin/bunker"), [
    "validate", "--node", profile, "--form", normalized,
  ]);
  await stop();
  assert.equal(reviewed.plan_sha256, digest);
  const { owner, signed, expires } = await invoke("/usr/bin/python3", [
    "-B", "-I", join(root, "../../tests/sdk/approval.py"), "--reviewed-plan", ...parts,
  ]);
  assert.equal(expires, parts[2]);
  const approval = join(dir, "approval.hex");
  writeFileSync(approval, `${signed}\n`, { flag: "wx", mode: 0o600 });
  await withDaemon(async (other) => {
    await other.start({ planOwner: owner });
    const checked = await other.cli("approve", example, approval);
    assert.equal(checked.plan_sha256, digest);
    assert.equal(checked.expires_at_unix, expires);
    await assert.rejects(other.cli("approve", edited, approval),
      (error) => error.code === 1 && !error.stdout);
    await other.stop();
  });
}

async function exercise(primary, reviewDir) {
  const { dir, cli, start, stop, stopped, running, pid } = primary;
  const profile = attachment ?? primary.profile;
  const app = join(dir, "client");
  const data = join(dir, "data");
  mkdirSync(data, { mode: 0o700 });
  mkdirSync(app, { mode: 0o700 });
  writeFileSync(
    join(app, "package.json"),
    JSON.stringify({
      name: "bunker-desktop-integration",
      version: "0.1.0",
      main: "electron-check.cjs",
    }),
  );
  cpSync(join(root, "tests/electron-check.cjs"), join(app, "electron-check.cjs"));
  if (reviewDir) cpSync(join(root, "tests/review.cjs"), join(app, "review.cjs"));
  for (const part of ["build", "renderer", "native"]) {
    cpSync(join(root, ".vite", part), join(app, ".vite", part), {
      recursive: true,
    });
  }
  const control = join(dir, "control");
  const steps = join(dir, "steps");
  if (jobs) mkdirSync(control, { mode: 0o700 });
  if (jobs || paper || peers) mkdirSync(steps, { mode: 0o700 });
  const application = new AbortController();
  async function launch(mode, comparison) {
    let output;
    try {
      output = await promisify(execFile)(
        binary,
        [
          `--user-data-dir=${data}`,
          "--disable-background-networking",
          "--disable-component-update",
          app,
          "--profile",
          profile,
        ],
        {
          env: {
            HOME: dir,
            TMPDIR: dir,
            XDG_CONFIG_HOME: data,
            XDG_CACHE_HOME: data,
            DISPLAY: process.env.DISPLAY,
            BUNKER_DESKTOP_FIXTURE: mode,
            BUNKER_TEST_PLAN_COMPARISON: comparison,
            BUNKER_TEST_LAUNCH_EXPECTED: requester ? expected : undefined,
            BUNKER_TEST_AVAILABILITY_EXPECTED: availability ? expected : undefined,
            BUNKER_TEST_LAUNCH_STATE: launchState,
            BUNKER_TEST_LAUNCH_VISUAL: visualOnly ? "1" : undefined,
            BUNKER_TEST_LAUNCH_DEADLINE: deadline,
            BUNKER_DESKTOP_STEPS: jobs || paper || peers ? steps : undefined,
            BUNKER_DESKTOP_CAPTURE_DIR: reviewDir,
          },
          signal: application.signal,
          timeout: jobs ? 65000 : paper ? 35000 : 25000,
          killSignal: "SIGKILL",
          maxBuffer: 32768,
        },
      );
    } catch (error) {
      const detail = error.stderr?.match(/DESKTOP_CHECK: [^\n]*/)?.[0];
      const result = error.signal || error.code || "unknown";
      throw new Error(detail || `Electron exited without confirmation (${result})`);
    }
    const { stdout } = output;
    assert(stdout.includes("BUNKER_DESKTOP_OK"), "Missing Electron confirmation");
    if (mode === "plan") {
      const prefix = "BUNKER_DESKTOP_REQUEST ";
      const requests = stdout.split("\n").filter((line) => line.startsWith(prefix));
      assert.equal(requests.length, 1, "Expected one public request");
      return JSON.parse(requests[0].slice(prefix.length));
    }
  }
  // The Go integration owns this daemon throughout. Only the temporary
  // Electron HOME comes from withDaemon. No lifecycle or CLI operations.
  if (availability) return launch(availability);
  if (provider) return launch("provider");
  if (requester) return launch("launch");
  if (peers) return checkPeerWindow(primary, steps, () => launch("peers"), application);
  const service = paper ? installPaper(profile) : undefined;
  const original = await start(
    service ? { paperPin: service.paperPin } : { lifecycle: !planOnly, jobs },
  );
  const initial = await cli("status", "--activity");
  assert.equal(initial.reservedSlots, 0);
  async function checkDaemon(activeJobs) {
    assert(running());
    assert.equal(pid(), original);
    const state = await cli("status", "--activity");
    assert.equal(state.state, "STATE_READY");
    assert.equal(state.generation, initial.generation);
    assert.equal(state.profile, initial.profile);
    assert.equal(state.activeJobs, activeJobs);
    assert.equal(state.reservedSlots, 0);
  }
  if (planOnly) {
    const example = join(root, "../../paper-index.yaml");
    const edited = join(dir, "edited.yaml");
    writeFileSync(edited, readFileSync(example, "utf8").replace("duration_seconds: 28800", "duration_seconds: 7200"),
      { flag: "wx", mode: 0o600 });
    const originalPlan = await cli("plan", example);
    const changedPlan = await cli("plan", edited);
    assert.notEqual(originalPlan.plan_sha256, changedPlan.plan_sha256);
    const request = await launch("plan", JSON.stringify([originalPlan.plan_sha256, changedPlan.plan_sha256]));
    await checkDaemon(0);
    await verifyPlanApproval(primary, example, edited, originalPlan.plan_sha256, request);
    return;
  }
  async function sequence(quit) {
    const signal = (base, name) => writeFileSync(join(base, name), "", { flag: "wx", mode: 0o600 });
    for (const id of [1, 2, 3]) {
      await until(() => existsSync(join(steps, `request-${id}`)), 15000);
      signal(control, `start-${id}`);
      await until(async () => (await cli("status", "--activity")).activeJobs === 1, 10000);
      signal(steps, `allow-${id}`);
      if (id === 3) await quit;
      else await until(() => existsSync(join(steps, `observed-${id}`)));
      await checkDaemon(1);
      await until(() => existsSync(join(control, `done-${id}`)), 10000);
      await checkDaemon(0);
      signal(steps, `complete-${id}`);
    }
  }
  if (service) {
    assert.equal(initial.capabilities, 511);
    await checkDaemon(0);
    const attached = join(steps, `attached-${initial.profile}-${initial.generation}`);
    async function queryWhileOpen() {
      await until(() => {
        application.signal.throwIfAborted();
        return existsSync(attached);
      }, 15000);
      await service.query(cli, initial.generation, "window-open");
      await checkDaemon(0);
      writeFileSync(join(steps, "query-finished"), "", {
        mode: 0o600,
        flag: "wx",
      });
    }
    try {
      await Promise.all([launch("paper"), queryWhileOpen()]);
    } catch (error) {
      application.abort();
      throw error;
    }
    // launch resolves only after the actual Electron process exits cleanly.
    await checkDaemon(0);
    await service.query(cli, initial.generation, "window-quit");
    await checkDaemon(0);
    await stop();
    return;
  }
  const quit = launch("close");
  try {
    await Promise.all([quit, jobs ? sequence(quit) : undefined]);
  } catch (error) {
    application.abort();
    throw error;
  }
  assert(running());
  assert.equal(pid(), original);
  await checkDaemon(0);
  await launch("control");
  await stopped();
}

if (capture) {
  await withReview(
    availability ?? (requester ? "launch" : provider ? "provider" : peers ? "peers" : planOnly ? "plan" : "close"),
    (dir) => withDaemon((primary) => exercise(primary, dir)),
  );
} else {
  await withDaemon(exercise);
}
if (planOnly) {
  console.log("Checked Electron form, Rust approval and CLI registration. Rejected reuse after editing the duration. Verified reconnect and expiry invalidation.");
} else if (availability) {
  console.log("Compared desktop availability with the CLI.");
} else if (requester) {
  console.log(visualOnly
    ? "Compared the rendered launch state to the CLI without keyboard input."
    : "Verified Electron launch state against the CLI on a disposable requester.");
} else if (provider) {
  console.log("Verified 0 active jobs and 2 reserved slots in Electron.");
} else if (peers) {
  console.log(
    "Electron rendered 0 then 1 peer. Both invited TCP loopback daemons stayed connected after quit. CLI watch observed disconnection after peer shutdown. No workloads ran.",
  );
} else if (paper) {
  console.log(
    "Verified two CLI paper-index replies from the same daemon PID and generation, with a read-only Electron window open and after Electron quit.",
  );
} else {
  if (jobs)
    console.log(
      "Verified three supervised jobs across window close, renderer crash and application quit using the same daemon PID and boot generation.",
    );
  console.log(
    "Passed Electron sandbox, IPC, close, renderer crash, reopen, quit, independent daemon lifetime, opt-in drain and stop. Confirmation choices and notification delivery were simulated.",
  );
}
