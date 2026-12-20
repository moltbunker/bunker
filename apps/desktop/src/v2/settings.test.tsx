import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, test, vi } from "vitest";
import type { Connection } from "@bunker/schemas";
import type { DesktopBridge } from "../bridge";
import type { Daemon } from "../home";
import { DaemonLine, SettingsPage } from "./settings";
import type { ScreenId, View } from "./view";

// The page is rendered for real and every button it draws is remembered, so
// a test can press one without a browser.
type Drawn = { label: string; onClick?: (() => void) | undefined };
const drawn = vi.hoisted(() => [] as Drawn[]);
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return { ...kit, Btn: (props: Parameters<typeof kit.Btn>[0]) => { drawn.push(props); return kit.Btn(props); } };
});
beforeEach(() => { drawn.length = 0; go.mockClear(); });

const go = vi.fn<(screen: ScreenId) => void>();
const version = "9.8.7-test";
function page(screen: ScreenId, over: Partial<View> = {}) {
  const view: View = {
    daemon: "live", fresh: true, checked: 120, fleets: [], events: [],
    connection: { state: "online" } as Connection, bridge: undefined, ...over,
  };
  return renderToStaticMarkup(<SettingsPage screen={screen} go={go} view={view} version={version} />);
}
function press(label: string) {
  const button = drawn.findLast((b) => b.label === label);
  expect(button?.onClick, label).toBeTypeOf("function");
  button?.onClick?.();
}
// The opening tag of the button that carries this label.
const tag = (html: string, label: string) =>
  html.split("<button").find((part) => part.split("</button>")[0]?.endsWith(label))?.split(">")[0] ?? "";
const off = (state: Connection["state"], bridge?: Partial<DesktopBridge>) =>
  ({ daemon: "off", fresh: false, checked: 0, fleets: [], events: [], connection: { state } as Connection, bridge: bridge as DesktopBridge | undefined }) satisfies View;

test("settings draws its sections with the real version and no sample value", () => {
  const html = page("settings");
  expect(html).toContain('data-screen="settings"');
  expect(html).toContain("<h1>Settings</h1>");
  for (const heading of ["Daemon", "Version", "Alerts", "Keys", "Browsers that can look in"])
    expect(html).toContain(`<h2>${heading}</h2>`);
  expect(html).toContain(`MoltBunker ${version}`);
  expect(html).toContain("No wallet yet");
  expect(html).toContain("None yet");
  expect(html).toContain("<code>bunker kit make</code>");
  for (const sample of ["MoltBunker 2.0", "Up to date", "2 December", "moltbunker.eth", "Safari on iPhone", "End access", "20:16"])
    expect(html).not.toContain(sample);
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html).not.toContain('role="dialog"');
});

test("settings can find stores after recovery, even with no running deployments", () => {
  const bridge = {
    privateAction: vi.fn(), startNode: vi.fn(), nodeAction: vi.fn(),
  } as unknown as DesktopBridge;
  const status = { profile: "a".repeat(64), generation: "12", capabilities: 15, activeJobs: 0, reservedSlots: 0 };
  const render = (state: string) => page("settings", { bridge, connection: { state: "online", status: { ...status, state } } as Connection });
  const html = render("ready");
  for (const label of ["Stored agents", "Public owner key", "Public agent ID", "Find stored agents", "Check kit", "Restore keys"])
    expect(html).toContain(label);
  expect(html).not.toContain("No wallet yet");
  expect(tag(html, "Stop taking work")).toContain('data-bunker-node="drain"');
  press("Restore keys");
  expect(go).toHaveBeenLastCalledWith("restore");
  press("Check kit");
  expect(go).toHaveBeenLastCalledWith("kitcheck");
  const draining = render("draining");
  expect(tag(draining, "Stop daemon")).toContain('data-bunker-node="stop"');
  expect(draining).not.toContain("Public agent ID");
  expect(tag(page("settings", off("local-offline", bridge)), "Start with storage")).toContain('data-bunker-node="storage"');
  expect(bridge.privateAction).not.toHaveBeenCalled();
});

test.each<[Daemon, string]>([
  ["live", "Daemon is live"],
  ["starting", "Daemon is starting"],
  ["paused", "Daemon is paused"],
  ["off", "Daemon is off"],
  ["silent", "Daemon isn’t answering"],
])("the daemon line follows a daemon that is %s", (daemon, words) => {
  const html = page("settings", { daemon, fresh: daemon === "live" });
  expect(html).toContain(`<b>${words}</b>`);
  expect(html.includes("Daemon is live")).toBe(daemon === "live");
  expect(html.includes("Keeps running after you close the app")).toBe(daemon === "live");
  expect(html.includes("Finish work and stop")).toBe(daemon !== "off");
});

test("what is not switched on is drawn, off and disabled", () => {
  const html = page("settings");
  for (const label of ["Finish work and stop", "Check for updates", "Pair a browser"]) {
    expect(tag(html, label), label).toContain('disabled=""');
    expect(tag(html, label), label).toContain('title="Not switched on yet"');
  }
  const switches = html.match(/<input[^>]*class="switch"[^>]*>/g) ?? [];
  expect(switches).toHaveLength(2);
  for (const input of switches) {
    expect(input).toContain('disabled=""');
    expect(input).not.toContain("checked");
  }
  expect(html).not.toMatch(/class="btn go/);
});

test("the buttons that open another screen do", () => {
  const html = page("settings");
  for (const label of ["Set up", "Make a new one", "Open"]) expect(tag(html, label), label).not.toContain("disabled");
  press("Set up");
  press("Make a new one");
  press("Open");
  expect(go.mock.calls).toEqual([["webhook"], ["kit"], ["wallet"]]);
});

test("a daemon that is off can be started when the app may start it", () => {
  const startNode = vi.fn(async function (this: unknown) { return this === bridge; });
  const bridge = { startNode } as Partial<DesktopBridge> as DesktopBridge;
  const view = off("local-offline", bridge);
  const html = page("settings", view);
  // The Mac takes the request only after a real click on a button with this mark.
  expect(tag(html, "Start daemon")).toContain('data-bunker-node="start"');
  expect(tag(html, "Start daemon")).not.toContain("disabled");
  expect(html.match(/class="btn go"/g)).toHaveLength(1);
  expect(html).not.toContain("bunker daemon start");

  const line = DaemonLine({ view }) as ReactElement<{ children: ReactElement<{ children: ReactElement<{ start: () => Promise<boolean> }> }> }>;
  return expect(line.props.children.props.children.props.start()).resolves.toBe(true);
});

test.each<[string, View]>([
  ["has no way to start it", off("local-offline", {})],
  ["did not set this node up", off("unconfigured", { startNode: async () => true })],
])("a daemon that is off gets the terminal command when the app %s", (_, view) => {
  const html = page("settings", view);
  expect(html).not.toContain("Start daemon");
  expect(html).toContain("Start it from a terminal with <code>bunker daemon start</code>");
});

test("the alerts sheet opens over settings, takes nothing and closes", () => {
  go.mockClear();
  const html = page("webhook");
  expect(html).toContain('data-screen="webhook"');
  expect(html).toContain("<h1>Settings</h1>");
  const sheet = html.slice(html.indexOf('role="dialog"'));
  expect(sheet).toContain('aria-label="Send alerts to a web address"');
  expect(sheet.match(/data-not-yet/g)).toHaveLength(1);
  expect(sheet).not.toContain("sample-only-address");
  const inputs = sheet.match(/<input[^>]*>/g) ?? [];
  expect(inputs).toHaveLength(5);
  for (const input of inputs) {
    expect(input).toContain('disabled=""');
    expect(input).not.toMatch(/checked|value=/);
  }
  for (const label of ["Send a test", "Turn on"]) expect(tag(sheet, label), label).toContain('disabled=""');
  expect(sheet.match(/class="btn go"/g)).toHaveLength(1);
  press("Cancel");
  expect(go.mock.calls).toEqual([["settings"]]);
});
