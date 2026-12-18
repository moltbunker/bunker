import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { until, withDaemon } from "./daemon.mjs";

// Collect public pins independently with networking disabled. Both instances
// must retain their identities when restarted with mutual invitations.
async function enroll(node) {
  const identity = await node.start({ peer: {} });
  const state = await snapshot(node, identity, undefined, 0);
  await node.stop();
  return { key: identity.key, generation: state.generation };
}

async function snapshot(node, contact, generation, peers) {
  assert(node.running() && node.pid() === contact.pid, "Daemon process changed");
  const state = await node.cli("status", "--activity");
  const expected = createHash("sha256").update(node.profile).digest("hex");
  assert(state.profile === expected && state.capabilities === 511, "Wrong CLI session");
  assert(state.state === "STATE_READY" && state.activeJobs === 0 && state.reservedSlots === 0, "Expected an idle daemon");
  assert(state.connectedPeers === peers, "Unexpected peer count");
  if (generation !== undefined) assert(state.generation === generation, "Generation changed");
  return state;
}

async function transition(node, contact, before, peers) {
  const watched = await node.cli(
    "watch",
    "--activity",
    "--once",
    "--generation",
    before.generation,
    "--after-cursor",
    before.cursor,
  );
  const actual = await snapshot(node, contact, before.generation, peers);
  assert(
    watched.generation === before.generation &&
      watched.profile === before.profile &&
      watched.connectedPeers === peers &&
      watched.activeJobs === actual.activeJobs &&
      watched.reservedSlots === actual.reservedSlots &&
      watched.capabilities === 511 &&
      watched.cursor === actual.cursor &&
      BigInt(watched.cursor) > BigInt(before.cursor),
    "CLI watch missed the peer transition",
  );
  return actual;
}

export async function checkPeerWindow(primary, steps, launch, application) {
  const signal = (name) => writeFileSync(join(steps, name), "", { flag: "wx", mode: 0o600 });
  const wait = (name) =>
    until(() => {
      application.signal.throwIfAborted();
      return existsSync(join(steps, name));
    }, 15000);

  await withDaemon(async (other) => {
    const a = await enroll(primary);
    const b = await enroll(other);
    assert(a.key !== b.key, "Unexpected shared identity");
    const listener = await primary.start({ peer: { invite: b.key } });
    assert(listener.key === a.key, "Listener identity changed");
    const initial = await snapshot(primary, listener, undefined, 0);
    assert(initial.generation !== a.generation, "Listener failed to restart");

    async function joinWhileOpen() {
      await wait(`attached-${initial.profile}-${initial.generation}-${initial.cursor}`);
      const dialer = await other.start({ peer: { invite: a.key, probe: listener.address } });
      assert(dialer.key === b.key && listener.pid !== dialer.pid, "Wrong peer process");
      const peer = await snapshot(other, dialer, undefined, 1);
      assert(peer.generation !== b.generation, "Peer failed to restart");
      const connected = await transition(primary, listener, initial, 1);
      signal("joined");
      await wait(`visible-${connected.cursor}`);
      signal("quit");
      return { dialer, peer, connected };
    }

    const window = launch();
    const joining = joinWhileOpen();
    try {
      const [, { dialer, peer, connected }] = await Promise.all([window, joining]);
      // launch resolves only after Electron exits through its real quit menu.
      await snapshot(primary, listener, initial.generation, 1);
      await snapshot(other, dialer, peer.generation, 1);
      await other.stop();
      await transition(primary, listener, connected, 0);
      await primary.stop();
    } catch (error) {
      application.abort();
      await Promise.allSettled([window, joining]);
      throw error;
    }
  });
}
