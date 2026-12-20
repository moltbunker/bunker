import type { BrowserWindow, IpcMainInvokeEvent, Session } from "electron";
import { beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { type BrowserDecision, browserSign } from "./browser-wallet";
import { purchase } from "./control/purchase";
import { signKit } from "./main-private";
import { createPurchaseHandler, purchaseContext } from "./main-purchase";
import type { Operation } from "./main-wasm-tools";

vi.mock("electron", () => ({ dialog: {}, shell: {} }));
vi.mock("./browser-wallet", () => ({ browserSign: vi.fn() }));
vi.mock("./main-private", () => ({ signKit: vi.fn() }));
vi.mock("./main-wasm-build", () => ({}));
vi.mock("./main-wasm-setup", () => ({}));
vi.mock("./local-node", () => ({ ownedDirectory: vi.fn() }));
vi.mock("./control/purchase", async original => ({
  ...await original<typeof import("./control/purchase")>(), purchase: vi.fn(),
}));

beforeEach(() => vi.resetAllMocks());

function pair(): BrowserDecision {
  const payer = `0x${"a".repeat(40)}`;
  const pins = ["1", "2", "3"].map(n => `0x${n.repeat(40)}`);
  return {
    payer,
    decision: ["Bunker-local-pair-v1", 31337, payer, `0x${"4".repeat(64)}`, ...pins, `0x${"5".repeat(64)}`,
      `0x${"6".repeat(64)}`, Math.floor(Date.now() / 1000) + 120].join(":"),
  };
}

test("built-in signing checks the decision before asking the terminal and never falls back to the browser", async () => {
  const current = vi.fn(() => true);
  const op: Operation = { window: {} as BrowserWindow, profile: "lab", signal: new AbortController().signal, current };
  const expected = { profile: op.profile, generation: 1n };
  const kit = purchaseContext(op, expected, "kit");
  const decision = pair();
  const proof = new Uint8Array(65).fill(1);
  vi.mocked(signKit).mockResolvedValueOnce(proof).mockRejectedValueOnce(new Error("private diagnostic"));
  for (const bad of [
    { ...decision, decision: decision.decision.replace("31337", "8453") },
    { ...decision, typedData: {} }, { ...decision, payer: `0x${"b".repeat(40)}` },
  ]) await expect(kit.signWallet(bad)).rejects.toMatchObject({ code: "wallet" });
  expect(signKit).not.toHaveBeenCalled();
  await expect(kit.signWallet(decision)).resolves.toBe(proof);
  expect(signKit).toHaveBeenCalledExactlyOnceWith(decision, op);
  await expect(kit.signWallet(decision)).rejects.toThrow("wallet");
  current.mockReturnValueOnce(false);
  await expect(kit.signWallet(decision)).rejects.toMatchObject({ code: "stale" });
  expect(browserSign).not.toHaveBeenCalled();
  vi.mocked(browserSign).mockResolvedValueOnce(proof);
  await expect(purchaseContext(op, expected).signWallet(decision)).resolves.toBe(proof);
  expect(browserSign).toHaveBeenCalledTimes(1);
  expect(signKit).toHaveBeenCalledTimes(2);
});

function setup() {
  const session = {} as Session;
  const frame = { url: entryURL, origin, detached: false };
  const sender = { mainFrame: frame, session, isDestroyed: () => false, isLoadingMainFrame: () => false };
  const isFocused = vi.fn(() => true);
  const window = { webContents: sender, isDestroyed: () => false, isVisible: () => true, isFocused } as unknown as BrowserWindow;
  const event = { senderFrame: frame, sender } as unknown as IpcMainInvokeEvent;
  const snapshot = () => ({
    state: "online", status: { profile: "lab", generation: "1", cursor: "1", activeJobs: 0,
      connectedPeers: 2, state: "ready", capabilities: 15 },
  } as const);
  return { ...createPurchaseHandler(() => window, session, "lab", snapshot), event, isFocused, frame };
}

test("both wallet channels share a lock and reject mixed activations or a lost document", async () => {
  const { handle, handleKit, event, isFocused, frame } = setup();
  const denied = { ok: false, error: "denied" };
  isFocused.mockReturnValueOnce(false);
  expect(await handleKit(event, "pair")).toEqual(denied);
  expect(await handleKit(event, "pair", "private")).toEqual(denied);
  expect(purchase).not.toHaveBeenCalled();

  vi.mocked(purchase).mockImplementationOnce(op => new Promise((_resolve, reject) => {
    expect(op.signer).toBe("kit");
    op.signal.addEventListener("abort", () => reject(new Error("gone")), { once: true });
  }));
  const pending = handleKit(event, "pair");
  expect(await handle(event, "pair")).toEqual({ ok: false, error: "busy" });
  expect(await handle(event, "cancel")).toEqual(denied);
  expect(await handleKit(event, "cancel")).toEqual({ ok: true });
  expect(await pending).toEqual({ ok: false, error: "cancelled" });
  vi.mocked(purchase).mockImplementationOnce(async op => {
    expect(op.signer).toBe("browser");
    frame.detached = true;
    expect(op.current()).toBe(false);
  });
  expect(await handle(event, "pair")).toEqual({ ok: false, error: "stale" });
  expect(purchase).toHaveBeenCalledTimes(2);
});
