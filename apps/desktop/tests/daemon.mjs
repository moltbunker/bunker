import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const bin = fileURLToPath(new URL("../../../.build/bin/", import.meta.url));
const publicKey = /^[a-f0-9]{64}$/;
const loopback = /^\/ip4\/127\.0\.0\.1\/tcp\/([1-9][0-9]{0,4})$/;

function localAddress(address) {
  const port = typeof address === "string" && loopback.exec(address);
  return port && Number(port[1]) <= 65535;
}

// Only parse public contact information from a daemon that we spawned.
// No peer identity files or private control keys enter this test runner.
function readContact(logs, peer, pid) {
  const events = logs
    .split("\n")
    .slice(0, -1)
    .map((line) => JSON.parse(line));
  const contacts = events.filter((event) => event.msg === "contact");
  assert(contacts.length === 1, "Expected exactly one public contact");
  const [contact] = contacts;
  assert(typeof contact.public_key === "string" && publicKey.test(contact.public_key));
  const addresses = contact.addresses ?? [];
  assert(Array.isArray(addresses) && addresses.length === (peer.invite ? 1 : 0));
  if (peer.invite) assert(localAddress(addresses[0]), "Unexpected listener");
  const probes = events.filter((event) => event.msg === "peer_verified");
  assert(probes.length === (peer.probe ? 1 : 0), "Unexpected peer verification count");
  if (peer.probe) assert(probes[0].transport === "tcp", "Unexpected transport");
  return { pid, key: contact.public_key, address: addresses[0] };
}

export async function until(predicate, timeout = 5000) {
  const end = performance.now() + timeout;
  while (!(await predicate())) {
    if (performance.now() > end) throw new Error("Local condition timed out");
    await sleep(20);
  }
}

// Only ever control child processes we spawn and a freshly created profile.
export async function withDaemon(test) {
  const dir = realpathSync.native(mkdtempSync("/tmp/bunker-desktop-"));
  const profile = join(dir, "test");
  const env = { HOME: dir, TMPDIR: dir };
  let daemon;
  const running = () => daemon && daemon.exitCode === null && daemon.signalCode === null;
  const cli = async (command, ...args) => {
    const { stdout } = await promisify(execFile)(
      join(bin, "bunker"),
      [command, ...args, "--profile", profile],
      { env, timeout: command === "invoke" ? 10000 : 5000, maxBuffer: 4096 },
    );
    return JSON.parse(stdout);
  };
  const start = async ({ lifecycle = false, jobs = false, paperPin, peer, planOwner } = {}) => {
    assert(!running());
    const args = ["run", "--profile", profile];
    if (planOwner !== undefined) {
      assert(!jobs && !lifecycle && !peer && !paperPin);
      assert.match(planOwner, publicKey);
      args.push("--owner", planOwner, "--owner-network", "research");
    }
    if (lifecycle) args.push("--desktop-lifecycle");
    if (jobs) args.push("--fixture-control", join(dir, "control"));
    if (paperPin !== undefined) {
      assert(!jobs && !lifecycle);
      assert.match(paperPin, /^[0-9a-f]{64}$/);
      args.push("--paper-worker-sha256", paperPin);
    }
    if (peer) {
      assert(!jobs && !lifecycle && paperPin === undefined);
      args.push("--show-contact");
      if (peer.invite !== undefined) {
        assert(publicKey.test(peer.invite), "Invalid invitation");
        args.push(
          "--network",
          "desktop-test",
          "--listen",
          "/ip4/127.0.0.1/tcp/0",
          "--invite",
          peer.invite,
        );
      }
      if (peer.probe !== undefined) {
        assert(peer.invite && localAddress(peer.probe), "Invalid loopback probe");
        args.push("--probe-at", peer.probe);
      }
    }
    daemon = spawn(join(bin, jobs ? "bunkerd-fixture" : "bunkerd"), args, {
      env,
      cwd: join(bin, "../.."),
      stdio: ["ignore", "pipe", "pipe"],
    });
    let logs = "";
    let failure = "";
    daemon.stdout.on("data", (bytes) => {
      logs = (logs + bytes).slice(-4096);
    });
    daemon.stderr.on("data", (bytes) => {
      failure = (failure + bytes).slice(-4096);
    });
    await until(() => !running() || logs.includes('"msg":"ready"'), 12000);
    if (!running()) throw new Error(`Daemon startup failed: ${JSON.parse(failure).reason}`);
    if (paperPin) {
      // The control listener starts before the live capacity monitor. A
      // refused sample fails this check instead of substituting a fixture.
      const sample = () =>
        logs.split("\n").slice(0, -1).find((line) => line.includes('"msg":"provider_capacity"'));
      await until(() => !running() || sample());
      assert(running() && sample(), "No live provider sample");
      assert.equal(JSON.parse(sample()).reason, "ready", "Provider admission unavailable");
    }
    return peer ? readContact(logs, peer, daemon.pid) : daemon.pid;
  };
  const stopped = async () => {
    await until(() => !running());
    assert.equal(daemon.exitCode, 0);
  };
  const stop = async () => {
    await cli("stop");
    await stopped();
  };
  try {
    await test({ dir, profile, cli, start, stop, stopped, running, pid: () => daemon.pid });
  } finally {
    if (running()) daemon.kill("SIGKILL");
    await until(() => !running());
    rmSync(dir, { recursive: true, force: true });
  }
}
