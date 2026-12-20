import { EventEmitter } from "node:events";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { privateChannel } from "./private-bridge";
import { invalidateReadsChannel, launchChannel, localPaperChannel, previewChannel, startNodeChannel, statusChannel } from "./bridge";

// Exercise the real tray, IPC handlers and frame checks. Substitute only
// the OS event source, native UI and daemon transport.
const app = Object.assign(new EventEmitter(), {
  enableSandbox: vi.fn(),
  getAppPath: () => "/app",
  whenReady: async () => {},
});
const powerMonitor = new EventEmitter();
const local = Object.assign(new EventEmitter(), {
  setPermissionCheckHandler: vi.fn(),
  setPermissionRequestHandler: vi.fn(),
  webRequest: { onBeforeRequest: vi.fn() },
  protocol: { handle: vi.fn() },
});
// Stands in for the packaged mark that the tray draws its icon from.
const image = {
  isEmpty: () => false, resize: () => image, crop: () => image, getSize: () => ({ width: 22, height: 22 }),
  toPNG: () => new Uint8Array(), addRepresentation: vi.fn(), setTemplateImage: vi.fn(),
};
const frame = { url: entryURL, origin, detached: false, send: vi.fn() };
const sender = Object.assign(new EventEmitter(), {
  setWindowOpenHandler: vi.fn(),
  isDestroyed: vi.fn(() => false),
  isLoadingMainFrame: vi.fn(() => false),
  session: local as object,
  mainFrame: frame,
});
const caller = { sender, senderFrame: frame };
type Handler = (event: typeof caller, ...args: unknown[]) => unknown;
const handlers = new Map<string, Handler>();
let reconnect: (() => void) | undefined;
const monitor = vi.fn<
  (profile: string, update: (value: Connection) => void, signal: AbortSignal) => Promise<void>
>(async () => {});
const getLaunch = vi.fn();
const previewPlan = vi.fn();
const queryLocalPaper = vi.fn();
const showMessageBox = vi.fn();
const terminalReview = vi.fn();
vi.mock("./terminal-review", () => ({ terminalReview }));
vi.mock("./control/client", () => ({ monitor, getLaunch, previewPlan, queryLocalPaper, lifecycle: vi.fn() }));
vi.mock("electron", () => ({
  dialog: { showMessageBox },
  app,
  powerMonitor,
  BrowserWindow: class extends EventEmitter {
    webContents = sender;
    constructor() {
      super();
      app.emit("browser-window-created", {}, this);
    }
    isDestroyed() {
      return false;
    }
    isVisible() {
      return true;
    }
    isFocused() {
      return true;
    }
    setWindowButtonVisibility() {}
    async loadURL() {}
  },
  ipcMain: { handle: (channel: string, handler: Handler) => handlers.set(channel, handler) },
  protocol: { registerSchemesAsPrivileged: vi.fn() },
  session: { fromPartition: () => local },
  Tray: class extends EventEmitter {
    setToolTip() {}
    setContextMenu() {}
    destroy() {}
  },
  Menu: {
    buildFromTemplate(items: { id?: string; click?: () => void }[]) {
      const item = items.find((item) => item.id === "node-reconnect");
      if (item) reconnect = item.click;
      return items;
    },
    setApplicationMenu: vi.fn(),
  },
  Notification: { isSupported: () => false },
  nativeImage: { createFromPath: () => image, createEmpty: () => image },
}));
const status: NodeStatus = {
  profile: "lab",
  generation: "9007199254740993",
  cursor: "1",
  state: "ready",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};
const online = { state: "online", status } as const;
const stale = { ok: false, error: "stale" };
const response = { ok: false, error: "timeout" };
const invoke = (channel: string, ...args: unknown[]) => {
  const handle = handlers.get(channel);
  if (!handle) throw new Error("Missing handler");
  return handle(caller, ...args);
};
function watcher() {
  const call = monitor.mock.lastCall;
  if (!call) throw new Error("Monitor not running");
  const [, publish, signal] = call;
  return { publish, signal };
}
beforeEach(async () => {
  vi.stubGlobal("process", { ...process, argv: ["bunker", "--profile", "/selected"] });
  getLaunch.mockResolvedValue(response);
  previewPlan.mockResolvedValue(response);
  await import("./main");
  watcher().publish(online);
  expect(frame.send).toHaveBeenCalledExactlyOnceWith(invalidateReadsChannel);
  frame.send.mockClear();
});
afterEach(() => {
  app.emit("before-quit");
  for (const emitter of [app, powerMonitor, local, sender]) emitter.removeAllListeners();
  handlers.clear();
  reconnect = undefined;
  vi.unstubAllGlobals();
  vi.clearAllMocks();
  vi.resetModules();
});

test("a same-boot reconnect between the two RPC checks invalidates both reads", async () => {
  const launch = invoke(launchChannel);
  const preview = invoke(previewChannel, "name: sample");
  watcher().publish({ state: "unavailable" });
  watcher().publish(online);
  expect(getLaunch.mock.lastCall?.[2].aborted).toBe(true);
  expect(previewPlan.mock.lastCall?.[3].aborted).toBe(true);
  expect(await launch).toEqual(stale);
  expect(await preview).toEqual(stale);
  expect(frame.send.mock.calls).toEqual([[invalidateReadsChannel], [invalidateReadsChannel]]);
  expect(await invoke(launchChannel)).toEqual(response);
});

test("activity stays live but role, session and readiness transitions clear the renderer", async () => {
  const { publish } = watcher();
  const launch = invoke(launchChannel);
  publish({
    state: "online",
    status: { ...status, cursor: "2", activeJobs: 1, connectedPeers: 3 },
  });
  expect(await launch).toEqual(response);
  expect(frame.send).not.toHaveBeenCalled();
  for (const change of [
    { profile: "elsewhere" },
    { generation: "7" },
    { state: "draining" as const },
    { capabilities: 511 },
  ]) {
    frame.send.mockClear();
    const pending = invoke(launchChannel);
    publish({ state: "online", status: { ...status, ...change } });
    publish(online);
    expect(await pending).toEqual(stale);
    expect(frame.send.mock.calls).toEqual([[invalidateReadsChannel], [invalidateReadsChannel]]);
  }
});

test("manual reconnect aborts the old watch, including a late publication", async () => {
  const previous = watcher();
  const pending = invoke(launchChannel);
  if (!reconnect) throw new Error("Missing Reconnect menu");
  reconnect();
  expect(previous.signal.aborted).toBe(true);
  previous.publish(online);
  expect(invoke(statusChannel)).toEqual({ state: "connecting" });
  watcher().publish(online);
  expect(await pending).toEqual(stale);
  expect(frame.send.mock.calls).toEqual([[invalidateReadsChannel], [invalidateReadsChannel]]);
});

test("lock, user switching and suspend require a new watch after all holds release", async () => {
  const previous = watcher();
  const pending = invoke(launchChannel);
  for (const event of ["lock-screen", "suspend", "user-did-resign-active", "lock-screen"])
    powerMonitor.emit(event);
  expect(previous.signal.aborted).toBe(true);
  expect(await pending).toEqual(stale);
  previous.publish(online);
  reconnect?.();
  powerMonitor.emit("resume");
  powerMonitor.emit("unlock-screen");
  expect(monitor).toHaveBeenCalledOnce();
  expect(await invoke(launchChannel)).toEqual({ ok: false, error: "unavailable" });
  powerMonitor.emit("user-did-become-active");
  expect(monitor).toHaveBeenCalledTimes(2);
  expect(await invoke(launchChannel)).toEqual({ ok: false, error: "unavailable" });
  watcher().publish(online);
  expect(await invoke(launchChannel)).toEqual(response);
  expect(frame.send.mock.calls).toEqual([[invalidateReadsChannel], [invalidateReadsChannel]]);
});

test("no invalidation payload or IPC to a foreign, loading or detached document", () => {
  const { publish } = watcher();
  const reset = () => {
    publish({ state: "timeout" });
    publish(online);
  };
  sender.isLoadingMainFrame.mockReturnValueOnce(true).mockReturnValueOnce(true);
  reset();
  sender.isDestroyed.mockReturnValueOnce(true).mockReturnValueOnce(true);
  reset();
  sender.session = {};
  reset();
  sender.session = local;
  for (const change of [
    { origin: "https://other.invalid" },
    { url: `${entryURL}#other` },
    { detached: true },
  ]) {
    sender.mainFrame = { ...frame, ...change };
    reset();
  }
  sender.mainFrame = frame;
  expect(frame.send).not.toHaveBeenCalled();
  reset();
  expect(frame.send.mock.calls).toEqual([[invalidateReadsChannel], [invalidateReadsChannel]]);
});

test("the start question is refused to another document, with arguments, and beside a chosen profile", () => {
  // A profile named on the command line is never started by this app.
  expect(invoke(startNodeChannel)).toBe(false);
  expect(() => invoke(startNodeChannel, "/other")).toThrow();
  sender.mainFrame = { ...frame, origin: "https://other.invalid" };
  expect(() => invoke(startNodeChannel)).toThrow();
  sender.mainFrame = frame;
});

test("private discovery requires native consent and the original frame and daemon", async () => {
  const q = { action: "discover", owner: "b".repeat(64) };
  const report = { device: "a".repeat(64), agents: ["c".repeat(64)] };
  expect(await invoke(privateChannel, { ...q, vault: "/chosen" })).toEqual({ ok: false, error: "denied" });
  expect(showMessageBox).not.toHaveBeenCalled();
  showMessageBox.mockResolvedValueOnce({ response: 0 });
  expect(await invoke(privateChannel, q)).toEqual({ ok: false, error: "cancelled" });
  expect(terminalReview).not.toHaveBeenCalled();
  showMessageBox.mockResolvedValueOnce({ response: 1 });
  terminalReview.mockResolvedValueOnce(report);
  const active = invoke(privateChannel, q);
  expect(await invoke(privateChannel, q)).toEqual({ ok: false, error: "busy" });
  expect(await active).toEqual({ ok: true, report });
  expect(terminalReview.mock.calls[0]?.[0]).toEqual({
    ...q, profile: "/selected", profileID: status.profile, generation: status.generation,
  });
  showMessageBox.mockResolvedValueOnce({ response: 1 });
  terminalReview.mockResolvedValueOnce({ ...report, path: "/unexpected" });
  expect(await invoke(privateChannel, q)).toEqual({ ok: false, error: "failed" });
  showMessageBox.mockResolvedValueOnce({ response: 1 });
  const before = invoke(privateChannel, q);
  watcher().publish({ state: "online", status: { ...status, generation: "7" } });
  expect(await before).toMatchObject({ ok: false });
  expect(terminalReview).toHaveBeenCalledTimes(2);
});

test.each(["did-start-navigation", "destroyed"])(
  "cancels the pending signal on %s",
  async (event) => {
    const pending = invoke(launchChannel);
    sender.emit(event);
    expect(await pending).toEqual(stale);
    expect(getLaunch.mock.lastCall?.[2].aborted).toBe(true);
  },
);

test("paper queries require opt-in and discard a read across a same-boot reconnect", async () => {
  expect(await invoke(localPaperChannel, "search", "search")).toEqual({ ok: false, error: "denied" });
  const granted = { state: "online", status: { ...status, localPaper: true } } as const;
  watcher().publish(granted);
  for (const args of [["search", "a\tb"], ["document", "p01"], ["peer", "p001"], ["search", "a", true]]) {
    expect(await invoke(localPaperChannel, ...args)).toEqual({ ok: false, error: "invalid" });
  }
  expect(queryLocalPaper).not.toHaveBeenCalled();
  const reply = { ok: true, profile: "lab", generation: status.generation, route: "search", reply: "p002" };
  queryLocalPaper.mockResolvedValue(reply);
  const pending = invoke(localPaperChannel, "search", "search");
  watcher().publish({ state: "unavailable" });
  watcher().publish(granted);
  expect(queryLocalPaper.mock.lastCall?.[2].aborted).toBe(true);
  expect(await pending).toEqual(stale);
  expect(await invoke(localPaperChannel, "search", "search")).toEqual(reply);
});
