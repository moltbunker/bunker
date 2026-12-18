import { afterEach, expect, test, vi } from "vitest";
import { sourceWords, wasmFleetChannel } from "./wasm-bridge";
import { wasmSetupChannel } from "./wasm-setup";
import {
  type DesktopBridge,
  showScreenChannel,
  startNodeChannel,
  availabilityChannel,
  developerFileChannel,
  invalidateReadsChannel,
  launchChannel,
  previewChannel,
  providerChannel,
  reviewChannel,
} from "./bridge";

const { expose, invoke, on, removeListener } = vi.hoisted(() => ({
  expose: vi.fn(),
  invoke: vi.fn(),
  on: vi.fn(),
  removeListener: vi.fn(),
}));
vi.mock("electron", () => ({
  contextBridge: { exposeInMainWorld: expose },
  ipcRenderer: { invoke, on, removeListener },
}));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
  vi.resetModules();
});

async function load(flags: Record<string, unknown> = {}) {
  vi.stubGlobal("process", {
    ...process,
    isMainFrame: true,
    sandboxed: true,
    contextIsolated: true,
    platform: "darwin",
    ...flags,
  });
  await import("./preload");
}

test.each([
  { isMainFrame: false },
  { sandboxed: false },
  { contextIsolated: false },
  { platform: "unrecognized" },
])("preload stays closed with %j", async (flags) => {
  await load(flags);
  expect(expose).not.toHaveBeenCalled();
});

test("preload passes one bounded text argument on the fixed preview channel", async () => {
  await load();
  expect(expose).toHaveBeenCalledOnce();
  expect(expose.mock.calls[0]?.[0]).toBe("bunker");
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  expect(Object.isFrozen(bridge)).toBe(true);
  expect(Object.keys(bridge).sort()).toEqual([
    "appStart",
    "firstRun",
    "getAvailability",
    "getLaunch",
    "getNodeReview",
    "getProviderStatus",
    "getStatus",
    "onReadInvalidated",
    "onShowScreen",
    "openDeveloperFile",
    "platform",
    "previewPlan",
    "queryLocalPaper",
    "startNode",
    "wasmFleet",
    "wasmSetup",
  ]);
  const yaml = "name: example\r\n";
  for (const args of [[], [yaml, "stop"], ["/path"], [{ yaml }], [`${yaml}\0`]]) {
    expect(await Reflect.apply(bridge.previewPlan, bridge, args)).toEqual({
      ok: false,
      error: "invalid",
    });
  }
  expect(invoke).not.toHaveBeenCalled();
  invoke.mockRejectedValueOnce(new Error("synthetic private detail"));
  const pending = bridge.previewPlan(yaml);
  expect(await bridge.previewPlan(yaml)).toEqual({ ok: false, error: "busy" });
  expect(await pending).toEqual({ ok: false, error: "unavailable" });
  expect(invoke).toHaveBeenCalledExactlyOnceWith(previewChannel, yaml);
});

test("agent review has no selector, write surface or arbitrary diagnostics", async () => {
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  expect(await Reflect.apply(client.getNodeReview, client, ["approve"])).toEqual({
    ok: false,
    error: "invalid",
  });
  expect(invoke).not.toHaveBeenCalled();
  invoke.mockRejectedValueOnce(new Error("synthetic private detail"));
  const pending = client.getNodeReview();
  expect(await client.getNodeReview()).toEqual({ ok: false, error: "busy" });
  expect(await pending).toEqual({ ok: false, error: "unavailable" });
  expect(invoke).toHaveBeenCalledExactlyOnceWith(reviewChannel);
});

test("developer picker requires one matching trusted click and returns only bounded content", async () => {
  class Button {
    constructor(readonly kind: string) {}
    getAttribute(key: string) {
      return key === "data-bunker-open" ? this.kind : null;
    }
  }
  const addEventListener = vi.fn();
  vi.stubGlobal("window", { addEventListener });
  vi.stubGlobal("HTMLButtonElement", Button);
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  const click = (kind: string, isTrusted = true) =>
    addEventListener.mock.calls[0]?.[1]({ button: 0, isTrusted, composedPath: () => [new Button(kind)] });
  const denied = { state: "denied" };
  expect(await bridge.openDeveloperFile("source")).toEqual(denied);
  click("source", false);
  expect(await bridge.openDeveloperFile("source")).toEqual(denied);
  click("source");
  expect(await bridge.openDeveloperFile("output")).toEqual(denied);
  for (const args of [[], ["/path.rs"], ["source", "/path.rs"], [{ kind: "source" }]]) {
    click("source");
    expect(await Reflect.apply(bridge.openDeveloperFile, bridge, args)).toEqual(denied);
  }
  expect(invoke).not.toHaveBeenCalled();
  const source = { state: "opened", kind: "source", extension: "rs", text: "pub fn example() {}" };
  click("source");
  invoke.mockResolvedValueOnce(source);
  const first = bridge.openDeveloperFile("source");
  expect(await bridge.openDeveloperFile("source")).toEqual({ state: "busy" });
  expect(await first).toEqual(source);
  expect(await bridge.openDeveloperFile("source")).toEqual(denied);
  expect(invoke).toHaveBeenCalledExactlyOnceWith(developerFileChannel, "source");
  for (const result of [
    { ...source, path: "/private/path.rs" },
    { ...source, extension: "log" },
    { ...source, text: "\0" },
    { ...source, text: "é".repeat(65537) },
    { state: "cancelled", path: "hidden" },
  ]) {
    click("source");
    invoke.mockResolvedValueOnce(result);
    expect(await bridge.openDeveloperFile("source")).toEqual(denied);
  }
  click("output");
  invoke.mockRejectedValueOnce(new Error("synthetic private detail"));
  expect(await bridge.openDeveloperFile("output")).toEqual(denied);
});

async function setupBridge() {
  class Button {
    constructor(readonly action: string) {}
    getAttribute(key: string) {
      return key === "data-bunker-setup" ? this.action : null;
    }
  }
  const addEventListener = vi.fn();
  vi.stubGlobal("window", { addEventListener });
  vi.stubGlobal("HTMLButtonElement", Button);
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  const setup = client.wasmSetup;
  if (!setup) throw new Error("Missing setup bridge");
  const click = (action: string, isTrusted = true) =>
    addEventListener.mock.calls[0]?.[1]({ button: 0, isTrusted, composedPath: () => [new Button(action)] });
  return { client, setup, click };
}

test.each(["javascript", "python", "go"] as const)("WASM editor preserves %s through import, compile and review", async (language) => {
  const { setup, click } = await setupBridge();
  const draft = { language, name: "Uppercase", source: "public source", route: "upper", input: "a", expected: "A" };
  const pin = "a".repeat(64);
  const build = { language, component: pin, receipt: pin, source: pin, route: draft.route, input: pin, expected: pin };
  const opened = { ok: true, source: draft.source };
  const compiled = { ok: true, build, name: "uppercase", reply: draft.expected };
  const inspected = { ok: true, build, name: "uppercase" };
  invoke.mockResolvedValueOnce(opened).mockResolvedValueOnce(compiled).mockResolvedValueOnce(inspected);
  click("source");
  expect(await setup("source", language)).toEqual(opened);
  click("compile");
  expect(await setup("compile", draft)).toEqual(compiled);
  click("inspect");
  expect(await setup("inspect")).toEqual(inspected);
  expect(invoke.mock.calls).toEqual([
    [wasmSetupChannel, "source", language], [wasmSetupChannel, "compile", draft], [wasmSetupChannel, "inspect"],
  ]);
  // A build without the agent's name, or with one that could not be a name, is refused.
  for (const reply of [{ ok: true, build }, { ok: true, build, name: "../upper" }, { ok: true, build, name: "Upper" }, { ok: true, build, name: "" }]) {
    click("inspect");
    invoke.mockResolvedValueOnce(reply);
    expect(await setup("inspect")).toEqual({ ok: false, error: "denied" });
  }
});

test("WASM editor limits source, binds cancellation to a build and filters test replies", async () => {
  const { client, setup, click } = await setupBridge();
  const draft = { language: "c" as const, name: "Uppercase", source: "int f;", route: "upper", input: "a", expected: "A" };
  const denied = { ok: false, error: "denied" };
  for (const args of [
    ["source", "/tmp/file.c"], ["source", "constructor"], ["test", "é".repeat(513)], ["cancel-build", true],
    ...[{ language: "ruby" }, { language: "../rust" }, { path: "/tmp" }, { name: "../a" }, { route: "a/" }, { source: "é".repeat(32769) },
      { expected: "\0" }, { input: "\ud800" }].map((changes) => ["compile", { ...draft, ...changes }]),
  ]) {
    expect(await Reflect.apply(setup, client, args)).toEqual({ ok: false, error: "invalid" });
  }
  click("compile", false);
  expect(await setup("compile", draft)).toEqual(denied);
  expect(invoke).not.toHaveBeenCalled();
  let end!: (value: unknown) => void;
  invoke.mockReturnValueOnce(new Promise((done) => { end = done; }));
  click("compile");
  const pending = setup("compile", draft);
  expect(await setup("cancel-build")).toEqual(denied);
  click("cancel-build");
  invoke.mockResolvedValueOnce({ ok: true, cancelled: true });
  expect(await setup("cancel-build")).toEqual({ ok: true, cancelled: true });
  expect(await client.wasmFleet?.("list")).toEqual({ ok: false, error: "busy" });
  end({ ok: false, error: "cancelled" });
  expect(await pending).toEqual({ ok: false, error: "cancelled" });
  expect(invoke.mock.calls).toEqual([[wasmSetupChannel, "compile", draft], [wasmSetupChannel, "cancel-build"]]);
  click("test");
  invoke.mockResolvedValueOnce({ ok: true, reply: "A", path: "/tmp" });
  expect(await setup("test", "a")).toEqual(denied);
});

test("WASM signing binds the trusted gesture and rejects paths, extra arguments and raw authority replies", async () => {
  const { client, setup, click } = await setupBridge();
  const denied = { ok: false, error: "denied" };
  for (const args of [["init"], ["open-owner", "/tmp"], ["activate"], ["activate", "a"], ["release", "é".repeat(513)]]) {
    expect(await Reflect.apply(setup, client, args)).toEqual({ ok: false, error: "invalid" });
  }
  click("activate", false);
  expect(await setup("activate", "8".repeat(64))).toEqual(denied);
  click("activate"); // a button that names no agent
  expect(await setup("activate", "8".repeat(64))).toEqual(denied);
  click("new-owner");
  expect(await setup("open-owner")).toEqual(denied);
  expect(invoke).not.toHaveBeenCalled();
  click("new-owner");
  invoke.mockResolvedValueOnce({ ok: true, owner: "a".repeat(64), path: "/tmp" });
  expect(await setup("new-owner")).toEqual(denied);
  expect(await setup("new-owner")).toEqual(denied);
  expect(invoke).toHaveBeenCalledExactlyOnceWith(wasmSetupChannel, "new-owner");
  click("release");
  invoke.mockResolvedValueOnce({ ok: true, approval: "deadbeef" });
  expect(await setup("release", "xyz")).toEqual(denied);
});

test("WASM operations require a fresh trusted click for the exact action, agent and clone", async () => {
  class Button {
    constructor(readonly action: string, readonly agent?: string, readonly slot?: string) {}
    getAttribute(key: string) {
      if (key === "data-bunker-fleet") return this.action;
      if (key === "data-bunker-agent") return this.agent ?? null;
      if (key === "data-bunker-slot") return this.slot ?? null;
      return null;
    }
  }
  const addEventListener = vi.fn();
  vi.stubGlobal("window", { addEventListener });
  vi.stubGlobal("HTMLButtonElement", Button);
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  const fleet = client.wasmFleet;
  if (!fleet) throw new Error("Missing WASM bridge");
  const [agent, other] = ["8".repeat(64), "9".repeat(64)];
  const click = (action: string, agent?: string, slot?: string, isTrusted = true) =>
    addEventListener.mock.calls[0]?.[1]({
      button: 0, isTrusted, composedPath: () => [new Button(action, agent, slot)],
    });
  const denied = { ok: false, error: "denied" };
  for (const args of [
    [], ["choose"], ["list", agent], ["start"], ["start", "/tmp"], ["stop", agent, 1], ["restart", agent],
    ["restart", agent, "2"], ["restart", agent, 4], ["run", agent],
  ]) {
    expect(await Reflect.apply(fleet, client, args)).toEqual({ ok: false, error: "invalid" });
  }
  expect(await fleet("start", agent)).toEqual(denied);
  click("start", agent, undefined, false);
  expect(await fleet("start", agent)).toEqual(denied);
  click("start", agent);
  expect(await fleet("stop", agent)).toEqual(denied);
  click("remove", other);
  expect(await fleet("remove", agent)).toEqual(denied);
  click("restart", agent, "1");
  expect(await fleet("restart", agent, 2)).toEqual(denied);
  expect(invoke).not.toHaveBeenCalled();
  click("restart", agent, "2");
  const cancelled = { ok: false, error: "cancelled" };
  invoke.mockResolvedValueOnce(cancelled);
  const first = fleet("restart", agent, 2);
  expect(await fleet("list")).toEqual({ ok: false, error: "busy" });
  expect(await first).toEqual(cancelled);
  expect(await fleet("restart", agent, 2)).toEqual(denied);
  expect(invoke).toHaveBeenCalledExactlyOnceWith(wasmFleetChannel, "restart", agent, 2);
});

test("starting the node needs a fresh real click on its own button and takes no arguments", async () => {
  class Button {
    constructor(readonly node: string | null) {}
    getAttribute(key: string) {
      return key === "data-bunker-node" ? this.node : null;
    }
  }
  const addEventListener = vi.fn();
  vi.stubGlobal("window", { addEventListener });
  vi.stubGlobal("HTMLButtonElement", Button);
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  const start = client.startNode;
  if (!start) throw new Error("Missing start bridge");
  const click = (node: string | null, isTrusted = true) =>
    addEventListener.mock.calls[0]?.[1]({ button: 0, isTrusted, composedPath: () => [new Button(node)] });
  expect(await start()).toBe(false);
  click("start", false);
  expect(await start()).toBe(false);
  click("stop");
  expect(await start()).toBe(false);
  click("start");
  expect(await Reflect.apply(start, client, ["/profile"])).toBe(false);
  expect(await start()).toBe(false);
  click("start");
  click(null);
  expect(await start()).toBe(false);
  expect(invoke).not.toHaveBeenCalled();
  // The reply says only whether the Mac showed its question.
  invoke.mockResolvedValueOnce({ started: true });
  click("start");
  expect(await start()).toBe(false);
  invoke.mockResolvedValueOnce(true);
  click("start");
  expect(await start()).toBe(true);
  expect(await start()).toBe(false);
  expect(invoke.mock.calls).toEqual([[startNodeChannel], [startNodeChannel]]);
});

test("The agent list admits only bounded public records that agree with their clones", async () => {
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  const slots = [1, 2, 3].map((slot) => ({
    slot, provider: String(slot).repeat(64), spare: slot === 1 ? "4".repeat(64) : "",
    state: "serving", replacement: slot === 1, restarts: 0, problem: "",
  }));
  const fleet = {
    name: "prover", state: "serving", owner: "5".repeat(64), release: "6".repeat(64), component: "7".repeat(64), agent: "8".repeat(64),
    routes: ["shift"], created: 1_900_000_000, expires: 2_000_000_000, active: true, running: true, slots, source: "",
    follow: "", update: "", updateBuilt: false,
  };
  const commit = "ab".repeat(20);
  const event = { at: 1_900_000_100, kind: "clone-alive", agent: fleet.agent, name: "prover", slot: 1, spare: true };
  const daemon = { at: 1_900_000_200, kind: "daemon-stopped", agent: "", name: "", slot: 0, spare: false };
  const valid = { ok: true, fleets: [fleet], events: [event, daemon] };
  invoke.mockResolvedValueOnce(valid);
  expect(await client.wasmFleet?.("list")).toEqual(valid);
  expect(invoke).toHaveBeenCalledExactlyOnceWith(wasmFleetChannel, "list");
  // An agent built from a repository names one exact commit.
  const fetched = { ok: true, fleets: [{ ...fleet, source: `github.com/moltbunker/prover@${commit}/agents/one` }], events: [] };
  invoke.mockResolvedValueOnce(fetched);
  expect(await client.wasmFleet?.("list")).toEqual(fetched);
  expect(sourceWords(fetched.fleets[0]?.source ?? "")).toBe("github.com/moltbunker/prover, commit abababababab, folder agents/one");
  // A followed agent, and a newer commit of the same repository and folder.
  const from = { source: `github.com/moltbunker/prover@${commit}/agents/one`, follow: "main" };
  const newer = `github.com/moltbunker/prover@${"cd".repeat(20)}/agents/one`;
  for (const good of [
    { ...fleet, ...from },
    { ...fleet, ...from, follow: "HEAD", update: newer, updateBuilt: true },
    { ...fleet, ...from, update: newer },
  ]) {
    invoke.mockResolvedValueOnce({ ok: true, fleets: [good], events: [] });
    expect(await client.wasmFleet?.("list")).toEqual({ ok: true, fleets: [good], events: [] });
  }
  for (const bad of [
    { ...fleet, path: "/private/path" },
    { ...fleet, follow: "main" },
    { ...fleet, ...from, follow: "feature/x" },
    { ...fleet, ...from, follow: commit },
    { ...fleet, ...from, updateBuilt: true },
    { ...fleet, ...from, follow: "", update: newer },
    { ...fleet, ...from, update: from.source, updateBuilt: true },
    { ...fleet, ...from, update: newer.replace("prover", "other"), updateBuilt: true },
    { ...fleet, ...from, update: newer.replace("/one", "/two"), updateBuilt: true },
    { ...fleet, ...from, update: undefined },
    { ...fleet, source: "github.com/moltbunker/prover@main" },
    { ...fleet, source: `https://example.com/a/b@${commit}` },
    { ...fleet, source: `github.com/a/b@${commit}/../x` },
    { ...fleet, source: undefined },
    { ...fleet, name: "../prover" },
    { ...fleet, state: "stopped" },
    { ...fleet, active: false },
    { ...fleet, slots: slots.map((s) => ({ ...s, state: "checking" })) },
    { ...fleet, routes: ["a\nb"] },
    { ...fleet, created: 2_000_000_000 },
    { ...fleet, slots: slots.slice(1) },
    { ...fleet, slots: slots.map(s => ({ ...s, provider: "1".repeat(64) })) },
    { ...fleet, slots: slots.map(s => ({ ...s, diagnostic: "private" })) },
    { ...fleet, slots: slots.map(s => ({ ...s, spare: "", replacement: true })) },
  ]) {
    invoke.mockResolvedValueOnce({ ok: true, fleets: [bad], events: [] });
    expect(await client.wasmFleet?.("list")).toEqual({ ok: false, error: "denied" });
  }
  // History is bounded and typed too: no paths, no unknown kinds, no clone
  // without an agent, and never out of order.
  for (const bad of [
    [{ ...event, path: "/private/path" }],
    [{ ...event, kind: "attacked" }],
    [{ ...event, slot: 4 }],
    [{ ...event, agent: "" }],
    [{ ...event, name: "Prover\n" }],
    [{ ...event, kind: "clone-dark" }],
    [{ ...daemon, agent: fleet.agent, name: "prover" }],
    [{ ...daemon, slot: 1 }],
    [daemon, event],
    Array.from({ length: 513 }, () => daemon),
  ]) {
    invoke.mockResolvedValueOnce({ ok: true, fleets: [fleet], events: bad });
    expect(await client.wasmFleet?.("list")).toEqual({ ok: false, error: "denied" });
  }
  for (const reply of [{ ok: true, fleet }, { ok: true, fleets: [fleet] }, { ok: true, fleets: [fleet, fleet], events: [] }]) {
    invoke.mockResolvedValueOnce(reply);
    expect(await client.wasmFleet?.("list")).toEqual({ ok: false, error: "denied" });
  }
});

test("provider status accepts no arguments and gives the renderer no write channel", async () => {
  await load();
  const client: DesktopBridge = expose.mock.calls[0]?.[1];
  expect(await Reflect.apply(client.getProviderStatus, client, ["expanded"])).toEqual({
    ok: false,
    error: "invalid",
  });
  expect(invoke).not.toHaveBeenCalled();
  invoke.mockRejectedValueOnce(new Error("synthetic private detail"));
  const pending = client.getProviderStatus();
  expect(await client.getProviderStatus()).toEqual({ ok: false, error: "busy" });
  expect(await pending).toEqual({ ok: false, error: "unavailable" });
  expect(invoke).toHaveBeenCalledExactlyOnceWith(providerChannel);
});

test("invalidation reaches only the three mounted views without forwarding IPC arguments", async () => {
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  const observe = vi.fn();
  for (const args of [[], [null], ["bunker:other"], [observe, {}]]) {
    expect(() => Reflect.apply(bridge.onReadInvalidated, bridge, args)).toThrow();
  }
  const stop = bridge.onReadInvalidated(observe);
  expect(on).toHaveBeenCalledExactlyOnceWith(invalidateReadsChannel, expect.any(Function));
  const review = vi.fn();
  const stopReview = bridge.onReadInvalidated(review);
  const stopPaper = bridge.onReadInvalidated(vi.fn());
  expect(() => bridge.onReadInvalidated(observe)).toThrow();
  const notify = on.mock.calls[0]?.[1];
  notify({ sender: "private" }, "ignored");
  on.mock.calls[1]?.[1]({ sender: "private" }, "ignored");
  expect(review).toHaveBeenCalledExactlyOnceWith();
  expect(observe).toHaveBeenCalledExactlyOnceWith();
  expect(stop()).toBeUndefined();
  const end = bridge.onReadInvalidated(observe);
  stop();
  notify();
  expect(removeListener).toHaveBeenCalledExactlyOnceWith(invalidateReadsChannel, notify);
  expect(observe).toHaveBeenCalledOnce();
  on.mock.calls[3]?.[1]();
  expect(observe).toHaveBeenCalledTimes(2);
  end();
  stopReview();
  stopPaper();
  expect(removeListener).toHaveBeenCalledTimes(4);
  expect(invoke).not.toHaveBeenCalled();
});

test("the menu bar can open only a known screen, for one listener", async () => {
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  expect(bridge.firstRun).toBe(false);
  expect(bridge.appStart).toBe(false);
  const hear = vi.fn();
  for (const args of [[], [null], [hear, {}]]) {
    expect(() => Reflect.apply(bridge.onShowScreen as never, bridge, args)).toThrow();
  }
  const stop = bridge.onShowScreen?.(hear);
  expect(on).toHaveBeenCalledExactlyOnceWith(showScreenChannel, expect.any(Function));
  expect(() => bridge.onShowScreen?.(vi.fn())).toThrow();
  const notify = on.mock.calls[0]?.[1];
  for (const name of ["settings", "sign", "", 7, { screen: "wallet" }, undefined]) notify({ sender: "private" }, name);
  expect(hear).not.toHaveBeenCalled();
  notify({ sender: "private" }, "tor");
  expect(hear).toHaveBeenCalledExactlyOnceWith("tor");
  stop?.();
  notify({ sender: "private" }, "wallet");
  expect(hear).toHaveBeenCalledOnce();
  expect(removeListener).toHaveBeenCalledExactlyOnceWith(showScreenChannel, notify);
  expect(invoke).not.toHaveBeenCalled();
});

test("availability accepts only an enrolled role selector and one pending read", async () => {
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  for (const args of [[], ["cli"], [true], ["reader", "path"], [{ role: "standby" }]]) {
    expect(await Reflect.apply(bridge.getAvailability, bridge, args)).toEqual({
      ok: false,
      error: "invalid",
    });
  }
  invoke.mockResolvedValueOnce({ ok: false, error: "denied" });
  const result = bridge.getAvailability("standby");
  expect(await bridge.getAvailability("reader")).toEqual({
    ok: false,
    error: "busy",
  });
  expect(await result).toEqual({ ok: false, error: "denied" });
  expect(invoke.mock.calls).toEqual([[availabilityChannel, "standby"]]);
});

test("launch reads accept no renderer input and have an independent single-flight guard", async () => {
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  for (const value of [undefined, null, "/profile", "cli", { deployment: "other" }]) {
    expect(await Reflect.apply(bridge.getLaunch, bridge, [value])).toEqual({
      ok: false,
      error: "invalid",
    });
  }
  expect(invoke).not.toHaveBeenCalled();
  invoke.mockRejectedValueOnce(new Error("synthetic private detail"));
  const pending = bridge.getLaunch();
  const busy = bridge.getLaunch();
  const preview = bridge.previewPlan("name: example");
  expect(invoke.mock.calls).toEqual([[launchChannel], [previewChannel, "name: example"]]);
  expect(await busy).toEqual({ ok: false, error: "busy" });
  expect(await pending).toEqual({ ok: false, error: "unavailable" });
  await preview;
  invoke.mockResolvedValueOnce({ ok: false, error: "denied" });
  expect(await bridge.getLaunch()).toEqual({ ok: false, error: "denied" });
  expect(invoke).toHaveBeenLastCalledWith(launchChannel);
});

test("only bounded local queries reach the paper channel", async () => {
  await load();
  const bridge: DesktopBridge = expose.mock.calls[0]?.[1];
  for (const args of [
    [],
    ["document", "/tmp/file"],
    ["search", "é".repeat(129)],
    ["search", "a\n"],
    ["search", "search", "extra"],
    ["search", {}],
  ]) {
    expect(await Reflect.apply(bridge.queryLocalPaper, bridge, args)).toEqual({
      ok: false,
      error: "invalid",
    });
  }
  expect(invoke).not.toHaveBeenCalled();
  invoke.mockRejectedValueOnce(new Error("private detail"));
  const active = bridge.queryLocalPaper("search", "é".repeat(128));
  expect(await bridge.queryLocalPaper("document", "p002")).toEqual({ ok: false, error: "busy" });
  expect(await active).toEqual({ ok: false, error: "unavailable" });
  expect(invoke).toHaveBeenCalledExactlyOnceWith("bunker:local-paper", "search", "é".repeat(128));
});
