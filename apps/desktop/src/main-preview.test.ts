import { readFileSync } from "node:fs";
import { type Connection, type NodeStatus, parsePlanDraft } from "@bunker/schemas";
import { beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { manifestLimit } from "./bridge";
import { previewPlan } from "./control/client";
import { createPreviewHandler } from "./main-preview";

// Isolate the IPC authorization and cancellation races. The real wire client
// and CLI run separately against the daemon in tests/control.mjs.
vi.mock("./control/client", () => ({ previewPlan: vi.fn() }));
const rpc = vi.mocked(previewPlan);
const yaml = "name: example";
const status: NodeStatus = {
  profile: "lab",
  generation: "9007199254740993",
  cursor: "1",
  state: "ready",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};

function fixture() {
  const senderFrame = { origin, url: entryURL, detached: false };
  const sender = { mainFrame: senderFrame, isDestroyed: () => false };
  const node: { current: Connection } = { current: { state: "online", status } };
  const handler = createPreviewHandler(
    "/selected",
    () => sender,
    () => node.current,
  );
  return { ...handler, node, caller: { sender, senderFrame } };
}

beforeEach(() => {
  rpc.mockReset().mockResolvedValue({ ok: false, error: "invalid" });
});

test("forwards the preview only to its original node generation", async () => {
  const { handle, caller } = fixture();
  const plan = parsePlanDraft(
    readFileSync(new URL("../../../tests/fixtures/plan.json", import.meta.url), "utf8"),
  );
  const reply = {
    ok: true,
    profile: status.profile,
    generation: status.generation,
    plan_sha256: "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f",
    plan,
  } as const;
  rpc.mockResolvedValueOnce(reply);
  expect(await handle(caller, yaml.padEnd(manifestLimit))).toEqual(reply);
  for (const change of [{ profile: "other" }, { generation: "1" }]) {
    rpc.mockResolvedValueOnce({ ...reply, ...change });
    expect(await handle(caller, yaml)).toEqual({ ok: false, error: "stale" });
  }
});

test("rejects unexpected arguments, non-text and controls before any IPC work", async () => {
  const { handle, caller } = fixture();
  for (const args of [
    [],
    [yaml, "path"],
    [null],
    [new Uint8Array(100)],
    [{ yaml }],
    ["/path/to/manifest"],
    [`${yaml}\0`],
    [`${yaml}\uFFFD`],
    [`${yaml}\ud800`],
    [`${yaml}\u202e`],
    [yaml + "a".repeat(manifestLimit)],
    [yaml + "é".repeat(manifestLimit / 2)],
  ]) {
    expect(await handle(caller, ...args)).toEqual({ ok: false, error: "invalid" });
  }
  expect(rpc).not.toHaveBeenCalled();
});

test("rejects subframes, detached callers, offline snapshots and elevated roles", async () => {
  const { caller, handle, node } = fixture();
  const denied = { ok: false, error: "denied" };
  expect(await handle({ ...caller, senderFrame: null }, yaml)).toEqual(denied);
  expect(await handle({ ...caller, senderFrame: { ...caller.senderFrame } }, yaml)).toEqual(denied);
  node.current = { state: "paused" };
  expect(await handle(caller, yaml)).toEqual({ ok: false, error: "unavailable" });
  node.current = { state: "online", status: { ...status, capabilities: 511 } };
  expect(await handle(caller, yaml)).toEqual(denied);
  caller.senderFrame.detached = true;
  node.current = { state: "online", status };
  expect(await handle(caller, yaml)).toEqual(denied);
  expect(rpc).not.toHaveBeenCalled();
});

test("rechecks the original frame and current authority after the asynchronous call", async () => {
  for (const change of ["navigate", "replace", "restart", "disconnect", "cancel"]) {
    const { handle, node, caller, cancel } = fixture();
    const pending = handle(caller, yaml);
    if (change === "navigate") caller.senderFrame.url += "#changed";
    if (change === "replace") caller.sender.mainFrame = { ...caller.senderFrame };
    if (change === "restart")
      node.current = { state: "online", status: { ...status, generation: "2" } };
    if (change === "disconnect") node.current = { state: "unavailable" };
    if (change === "cancel") {
      cancel();
      expect(rpc.mock.lastCall?.[3].aborted).toBe(true);
    }
    expect(await pending).toEqual({
      ok: false,
      error: change === "navigate" || change === "replace" ? "denied" : "stale",
    });
  }
});

test.each(["draining", "recovering", "degraded"] as const)(
  "refuses new previews and drops in-flight results while %s",
  async (state) => {
    const { handle, caller, node } = fixture();
    const changed: Connection = { state: "online", status: { ...status, state } };
    node.current = changed;
    expect(await handle(caller, yaml)).toEqual({ ok: false, error: "unavailable" });
    expect(rpc).not.toHaveBeenCalled();

    node.current = { state: "online", status };
    const started = handle(caller, yaml);
    node.current = changed;
    expect(await started).toEqual({ ok: false, error: "stale" });
    expect(rpc).toHaveBeenCalledOnce();
  },
);

test("single-flight guard, bounded rate, and closed error values", async () => {
  const { handle, caller } = fixture();
  const busy = { ok: false, error: "busy" };
  rpc.mockRejectedValueOnce(new Error("synthetic private detail"));
  const first = handle(caller, yaml);
  expect(await handle(caller, yaml)).toEqual(busy);
  expect(await first).toEqual({ ok: false, error: "denied" });
  for (let i = 1; i < 12; i++) await handle(caller, yaml);
  expect(await handle(caller, yaml)).toEqual(busy);
  expect(rpc).toHaveBeenCalledTimes(12);
  expect(rpc).toHaveBeenCalledWith("/selected", yaml, status, expect.any(AbortSignal));
});
