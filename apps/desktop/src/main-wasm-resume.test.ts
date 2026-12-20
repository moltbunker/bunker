import { create } from "@bufbuild/protobuf";
import { beforeEach, expect, test, vi } from "vitest";
import { changeAgent, existingTerms, listAgents, prepareAgent, proveAgent } from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import { approveAgent, openOwner } from "./control/owner-client";
import { DeploymentTermsReplySchema } from "./generated/bunker/control/v1/control_pb";
import { WasmPreparation } from "./main-wasm-setup";
import type { Operation } from "./main-wasm-tools";
import type { WasmFleet } from "./wasm-bridge";
import { setupArgs, setupReply } from "./wasm-setup";

const { choose, confirm } = vi.hoisted(() => ({ choose: vi.fn(), confirm: vi.fn() }));
vi.mock("electron", () => ({
  app: { focus: vi.fn() }, dialog: { showOpenDialog: choose, showMessageBox: confirm },
}));
vi.mock("./local-node", () => ({ ownedDirectory: vi.fn() }));
vi.mock("./main-wasm-build", () => ({ contains: () => false }));
vi.mock("./control/agent-client", () => ({
  changeAgent: vi.fn(), existingTerms: vi.fn(), listAgents: vi.fn(), prepareAgent: vi.fn(), proveAgent: vi.fn(),
}));
vi.mock("./control/owner-client", () => ({ openOwner: vi.fn(), approveAgent: vi.fn() }));

const op: Operation = {
  window: { focus: vi.fn() } as unknown as Operation["window"], profile: "/private/tmp/node",
  signal: new AbortController().signal, current: () => true,
};
const created = Math.floor(Date.now() / 1000);
const original: WasmFleet = {
  agent: "a".repeat(64), owner: "b".repeat(64), component: "c".repeat(64), release: "d".repeat(64),
  source: "", follow: "", update: "", updateBuilt: false, name: "test", state: "prepared", active: false, running: false,
  routes: ["greet"], created, expires: created + 3600,
  slots: [1, 2, 3].map((slot) => ({
    slot, provider: String(slot).repeat(64), spare: "", state: "stopped", problem: "", replacement: false, restarts: 0,
  })),
};
const ready: WasmFleet = {
  ...original, state: "ready", running: true, slots: original.slots.map((slot) => ({ ...slot, state: "ready" })),
};
const active: WasmFleet = {
  ...ready, state: "serving", active: true, slots: ready.slots.map((slot) => ({ ...slot, state: "serving" })),
};
const activation = "e".repeat(64);
const select = (fleet: WasmFleet, generation = 1n) => {
  vi.mocked(listAgents).mockResolvedValue({ fleets: [fleet], generation, events: [] });
  vi.mocked(existingTerms).mockResolvedValue(create(DeploymentTermsReplySchema, { generation, seconds: 3600, memoryBytes: 1n << 30n }));
  vi.mocked(openOwner).mockResolvedValue({ key: original.owner, generation });
};

beforeEach(() => {
  vi.resetAllMocks();
  choose.mockResolvedValue({ canceled: false, filePaths: ["/private/tmp/synthetic/owner.vault"] });
  confirm.mockResolvedValue({ response: 1 });
  select(original);
  vi.mocked(proveAgent).mockResolvedValue({ activation, evidence: "fresh" });
});

test("the handoff reviews only the stored release, then gets a fresh proof and separate activation after restart", async () => {
  const preparation = new WasmPreparation();
  vi.mocked(approveAgent).mockResolvedValueOnce(ready).mockResolvedValueOnce(active);
  const signed = await preparation.perform(op, ["resume", original.agent]);
  expect(setupReply("resume", signed)).toEqual({ ok: true, fleet: ready });
  expect(approveAgent).toHaveBeenCalledWith(op.profile, op.signal, original);
  expect(proveAgent).not.toHaveBeenCalled();
  expect(confirm.mock.calls[0]?.[1].detail).toContain(original.release);
  expect(confirm.mock.calls[0]?.[1].detail).toContain("1073741824 bytes");
  expect(confirm.mock.calls[0]?.[1].detail).not.toContain("15 minutes");
  select(ready, 2n);
  await expect(preparation.perform(op, ["activate", original.agent])).resolves.toEqual({ ok: true, fleet: active });
  expect(openOwner).toHaveBeenCalledTimes(2);
  expect(openOwner).toHaveBeenLastCalledWith(op.profile, op.signal, "/private/tmp/synthetic/owner.vault", false, undefined);
  expect(proveAgent).toHaveBeenCalledWith(op.profile, op.signal, ready);
  expect(approveAgent).toHaveBeenLastCalledWith(op.profile, op.signal, ready, activation);
  select(active, 3n);
  await expect(preparation.perform(op, ["activate", original.agent])).resolves.toEqual({ ok: true, fleet: active });
  expect(approveAgent).toHaveBeenCalledTimes(2);
  expect(prepareAgent).not.toHaveBeenCalled();
  expect(changeAgent).not.toHaveBeenCalled();
});

test("wrong owner, cancellation, stale identity and a missing proof leave the previous draft intact", async () => {
  const resume = () => new WasmPreparation().perform(op, ["resume", original.agent]);
  vi.mocked(openOwner).mockResolvedValueOnce({ key: "f".repeat(64), generation: 1n });
  await expect(resume()).rejects.toMatchObject({ code: "owner" });
  confirm.mockResolvedValueOnce({ response: 0 });
  await expect(resume()).rejects.toMatchObject({ code: "cancelled" });
  select({ ...original, expires: created - 1 });
  await expect(resume()).rejects.toMatchObject({ code: "stale" });
  select({ ...original, agent: "f".repeat(64) });
  await expect(resume()).rejects.toMatchObject({ code: "stale" });
  select(ready);
  await expect(resume()).rejects.toMatchObject({ code: "stale" });
  vi.mocked(proveAgent).mockRejectedValueOnce(new AgentFailure("state"));
  await expect(new WasmPreparation().perform(op, ["activate", original.agent])).rejects.toMatchObject({ code: "proof" });
  expect(approveAgent).not.toHaveBeenCalled();
  expect(changeAgent).not.toHaveBeenCalled();
  expect(prepareAgent).not.toHaveBeenCalled();
  expect(setupArgs(["resume", original.agent])).toBe(true);
  for (const args of [["resume"], ["resume", "name"], ["resume", original.agent, 900]])
    expect(setupArgs(args)).toBe(false);
});
