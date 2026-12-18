import type { Connection, NodeStatus } from "@bunker/schemas";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { getLaunch } from "./control/client";
import { createLaunchHandler } from "./main-launch";

vi.mock("./control/client", () => ({ getLaunch: vi.fn() }));
const rpc = vi.mocked(getLaunch);
const status: NodeStatus = {
  profile: "lab",
  generation: "9007199254740993",
  cursor: "1",
  state: "ready",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};
const reply = {
  ok: true,
  profile: status.profile,
  generation: status.generation,
  deployment: `dep-${"1".repeat(32)}`,
  plan: "a".repeat(64),
  state: "prepared",
  release: "b".repeat(64),
  selection: "c".repeat(64),
  activation: "d".repeat(64),
  ready: 0,
  retained: 0,
} as const;
const denied = { ok: false, error: "denied" };
const stale = { ok: false, error: "stale" };
const busy = { ok: false, error: "busy" };

function fixture() {
  const senderFrame = { origin, url: entryURL, detached: false };
  const sender = { mainFrame: senderFrame, isDestroyed: () => false };
  const node: { current: Connection } = { current: { state: "online", status } };
  const handler = createLaunchHandler(
    "/selected",
    () => sender,
    () => node.current,
  );
  return { ...handler, node, caller: { sender, senderFrame } };
}

beforeEach(() => {
  rpc.mockReset().mockResolvedValue(reply);
});
afterEach(() => {
  vi.useRealTimers();
});

test("the renderer cannot choose a profile, deployment, caller, or operation", async () => {
  const { caller, handle } = fixture();
  for (const arg of [undefined, "/path", "cli", reply.deployment, { op: "stop" }])
    expect(await handle(caller, arg)).toEqual({ ok: false, error: "invalid" });
  expect(rpc).not.toHaveBeenCalled();
  expect(await handle(caller)).toEqual(reply);
  expect(rpc).toHaveBeenCalledExactlyOnceWith("/selected", status, expect.any(AbortSignal));
});

test("only an authorized main frame on the ready desktop connection can read", async () => {
  const { caller, handle, node } = fixture();
  expect(await handle({ ...caller, senderFrame: null })).toEqual(denied);
  expect(await handle({ ...caller, senderFrame: { ...caller.senderFrame } })).toEqual(denied);
  expect(await handle({ ...caller, sender: { ...caller.sender } })).toEqual(denied);
  node.current = { state: "online", status: { ...status, capabilities: 511 } };
  expect(await handle(caller)).toEqual(denied);
  for (const state of ["draining", "recovering", "degraded"] as const) {
    node.current = { state: "online", status: { ...status, state } };
    expect(await handle(caller)).toEqual({ ok: false, error: "unavailable" });
  }
  for (const state of ["native", "timeout", "denied", "incompatible"] as const) {
    node.current = { state };
    expect(await handle(caller)).toEqual({ ok: false, error: state });
  }
  expect(rpc).not.toHaveBeenCalled();
});

test("rechecks frame, profile, boot, connection and cancellation before returning any result", async () => {
  for (const change of [
    "navigate",
    "replace",
    "restart",
    "disconnect",
    "drain",
    "profile",
    "cancel",
  ]) {
    const { handle, node, caller, cancel } = fixture();
    const pending = handle(caller);
    if (change === "navigate") caller.senderFrame.url += "#changed";
    if (change === "replace") caller.sender.mainFrame = { ...caller.senderFrame };
    if (change === "restart")
      node.current = { state: "online", status: { ...status, generation: "2" } };
    if (change === "disconnect") node.current = { state: "unavailable" };
    if (change === "drain")
      node.current = { state: "online", status: { ...status, state: "draining" } };
    if (change === "profile")
      node.current = { state: "online", status: { ...status, profile: "new" } };
    if (change === "cancel") {
      cancel();
      expect(rpc.mock.lastCall?.[2].aborted).toBe(true);
    }
    expect(await pending).toEqual(change === "navigate" || change === "replace" ? denied : stale);
  }
  const { handle, caller } = fixture();
  for (const change of [{ profile: "other" }, { generation: "2" }]) {
    rpc.mockResolvedValueOnce({ ...reply, ...change });
    expect(await handle(caller)).toEqual(stale);
  }
});

test("drops expired counts and deadline together and rejects a clock rollback", async () => {
  vi.useFakeTimers();
  const { handle, caller } = fixture();
  const validUntilMS = Date.now() + 10;
  const schedule = {
    handoverMS: String(validUntilMS + 40),
    scheduleExpiresMS: String(validUntilMS + 10_000),
    clockErrorMS: "40",
  };
  rpc.mockResolvedValue({ ...reply, schedule, ready: 2, retained: 2, validUntilMS });
  const pending = handle(caller);
  vi.setSystemTime(validUntilMS);
  expect(await pending).toStrictEqual({ ...reply, schedule });
  const next = handle(caller);
  vi.setSystemTime(validUntilMS - 1);
  expect(await next).toEqual(stale);
});

test("bounds starts per minute and never forwards exceptions", async () => {
  vi.useFakeTimers();
  const { handle, caller } = fixture();
  rpc.mockRejectedValueOnce(new Error("synthetic private detail"));
  const first = handle(caller);
  expect(await handle(caller)).toEqual(busy);
  expect(await first).toEqual(denied);
  for (let i = 1; i < 12; i++) expect(await handle(caller)).toEqual(reply);
  vi.advanceTimersByTime(59_999);
  expect(await handle(caller)).toEqual(busy);
  expect(rpc).toHaveBeenCalledTimes(12);
  vi.advanceTimersByTime(1);
  expect(await handle(caller)).toEqual(reply);
});
