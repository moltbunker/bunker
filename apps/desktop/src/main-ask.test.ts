import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog } from "electron";
import { beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { listAgents } from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import { queryAgent } from "./control/ask";
import { createAskHandler } from "./main-ask";
import type { WasmFleet } from "./wasm-bridge";

vi.mock("electron", () => ({ dialog: { showMessageBox: vi.fn() } }));
vi.mock("./control/agent-client", () => ({ listAgents: vi.fn() }));
vi.mock("./control/ask", async original => ({ ...await original<typeof import("./control/ask")>(), queryAgent: vi.fn() }));

const request = { agent: "a".repeat(64), release: "b".repeat(64), route: "shift", input: "xyz" };
const fleet = {
  agent: request.agent, release: request.release, name: "test", routes: ["shift"], running: true,
  active: true, expires: 253402300799,
} as WasmFleet;
const result = {
  ok: true, agent: request.agent, release: request.release, route: "shift", slot: 1,
  provider: "c".repeat(64), bytes: 3, reply: "abc",
} as const;
const approved = { response: 1, checkboxChecked: false };

function setup() {
  const session = {} as Session;
  const frame = { url: entryURL, origin, detached: false };
  const sender = { mainFrame: frame, session, isDestroyed: () => false, isLoadingMainFrame: () => false };
  const isFocused = vi.fn(() => true);
  const window = { webContents: sender, isDestroyed: () => false, isVisible: () => true, isFocused } as unknown as BrowserWindow;
  const event = { senderFrame: frame, sender } as unknown as IpcMainInvokeEvent;
  const status = { profile: "lab", generation: "7", cursor: "1", activeJobs: 0,
    connectedPeers: 2, state: "ready" as const, capabilities: 15 };
  const snapshot = () => ({ state: "online" as const, status });
  return { ...createAskHandler(() => window, session, "/lab", snapshot), event, status, frame, window, isFocused };
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(listAgents).mockResolvedValue({ generation: 7n, fleets: [fleet], events: [] });
  vi.mocked(dialog.showMessageBox).mockResolvedValue(approved);
  vi.mocked(queryAgent).mockResolvedValue(result);
});

test("a public ask requires native confirmation of the reviewed release, route and exact message", async () => {
  const { handle, event, window } = setup();
  expect(await handle(event, request)).toEqual(result);
  expect(dialog.showMessageBox).toHaveBeenCalledWith(window, expect.objectContaining({
    message: "Send to test on route shift?", cancelId: 0, defaultId: 0, buttons: ["Cancel", "Send public message"],
    detail: expect.stringContaining('Public message\n"xyz"'),
  }));
  expect(queryAgent).toHaveBeenCalledExactlyOnceWith("/lab", { profile: "lab", generation: 7n }, fleet, request,
    expect.any(AbortSignal), expect.any(Function));
});

test("reject a wrong caller, extra fields, stale release, unknown route and inactive agent before confirmation", async () => {
  const { handle, event, isFocused } = setup();
  const denied = { ok: false, error: "denied" };
  isFocused.mockReturnValueOnce(false);
  expect(await handle(event, request)).toEqual(denied);
  expect(await handle(event, request, "extra")).toEqual(denied);
  expect(await handle(event, { ...request, secret: "value" })).toEqual(denied);
  expect(await handle({ ...event, senderFrame: null } as IpcMainInvokeEvent, request)).toEqual(denied);
  expect(listAgents).not.toHaveBeenCalled();
  const stale = { ok: false, error: "stale" };
  expect(await handle(event, { ...request, release: "d".repeat(64) })).toEqual(stale);
  expect(await handle(event, { ...request, route: "other" })).toEqual(stale);
  for (const change of [{ active: false }, { running: false }, { expires: 1 }]) {
    vi.mocked(listAgents).mockResolvedValueOnce({ generation: 7n, fleets: [{ ...fleet, ...change }], events: [] });
    expect(await handle(event, request)).toEqual(stale);
  }
  expect(dialog.showMessageBox).not.toHaveBeenCalled();
  expect(queryAgent).not.toHaveBeenCalled();
});

test("signer dismissal, cancellation or boot change cannot send a pending question", async () => {
  const { handle, event, status, cancel } = setup();
  const cancelled = { ok: false, error: "cancelled" };
  vi.mocked(dialog.showMessageBox).mockResolvedValueOnce({ ...approved, response: 0 });
  expect(await handle(event, request)).toEqual(cancelled);
  const first = handle(event, request);
  const second = handle(event, request);
  cancel();
  expect(await first).toEqual(cancelled);
  expect(await second).toEqual({ ok: false, error: "busy" });
  vi.mocked(dialog.showMessageBox).mockImplementationOnce(async () => { status.generation = "8"; return approved; });
  expect(await handle(event, request)).toEqual({ ok: false, error: "stale" });
  expect(queryAgent).not.toHaveBeenCalled();
});

test("the native review bounds the preview, refuses late responses and never relays exceptions", async () => {
  const { handle, event, frame } = setup();
  vi.mocked(queryAgent).mockRejectedValueOnce(new AgentFailure("busy"))
    .mockRejectedValueOnce(new Error("untrusted detail"))
    .mockImplementationOnce(async () => { frame.detached = true; return result; });
  expect(await handle(event, { ...request, input: "x".repeat(4096) })).toEqual({ ok: false, error: "busy" });
  expect(dialog.showMessageBox).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
    detail: expect.stringMatching(/Preview of 4096 bytes\n"x{120}"…\nFull message SHA-256\n[0-9a-f]{64}$/),
  }));
  expect(await handle(event, request)).toEqual({ ok: false, error: "failed" });
  expect(await handle(event, request)).toEqual({ ok: false, error: "stale" });
});
