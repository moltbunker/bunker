import { isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import type { WasmFleet } from "../wasm-bridge";
import { Btn, Sheet, Tabs } from "./kit";
import { NetworkPage, Nodes, Share, Tor } from "./network";
import type { ScreenId, View } from "./view";

const fleet = (name: string, agent: string): WasmFleet => ({
  name, agent: agent.repeat(64), state: "serving", owner: "", release: "", component: "", routes: [], created: 1, expires: 2,
  active: true, running: true, source: "", follow: "", update: "", updateBuilt: false,
  slots: [1, 2, 3].map((slot) => ({ slot, provider: "", spare: "", state: "serving", replacement: false, restarts: 0, problem: "" })),
});
const view = (over: Partial<View> = {}): View => ({
  daemon: "live", fresh: true, checked: 1_800_000_000, fleets: [fleet("prover", "a"), fleet("sky-survey", "b")], events: [],
  connection: { state: "native" }, bridge: undefined, ...over,
});
const page = (screen: ScreenId, over: Partial<View> = {}) =>
  renderToStaticMarkup(<NetworkPage screen={screen} go={() => {}} view={view(over)} />);

type Props = Record<string, unknown>;
// Every element a component handed out, in its children and in its other
// props, without rendering it. Enough to press a button without a browser.
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...Object.values(node.props).flatMap((value) => elements(value as ReactNode))];
}
// Calls a handler of the first element that matches. A control without the
// handler does nothing, as a disabled one would.
function call(tree: ReactNode, match: (el: ReactElement<Props>) => boolean, handler: string, ...args: unknown[]) {
  const found = elements(tree).find(match);
  if (!found) throw new Error("no such element");
  (found.props[handler] as ((...given: unknown[]) => void) | undefined)?.(...args);
}
const press = (tree: ReactNode, label: string) => call(tree, (el) => el.type === Btn && el.props.label === label, "onClick");

// Sample values of the drawings. None may reach the app.
const samples = /northlight|harbor-mini|attic-m2|lantern|tidewater|kelvin-2|old-forge|P=NP|Dark Matter|Alien Signal|Europe|Americas|Asia Pacific|\d+ ms|Silver|Gold|Trusted|nw7q2k|\.onion<|localhost:\d|open-theorems|proof-viewer|amber-field|moltbunker\.dev|4 visitors|40 minutes|8 minutes|\$1|16 January|No single point of failure/;

test.each<[ScreenId, string]>([
  ["network", "A single point of failure"],
  ["share", "Share a website from this Mac"],
  ["port", "Share a website from this Mac"],
  ["tor", "Go dark"],
])("%s shows its heading, the three tabs, one note and no sample value", (screen, heading) => {
  const html = page(screen);
  expect(html).toContain(`<h1>${heading}</h1>`);
  expect(html).toContain(`data-screen="${screen}"`);
  expect(html).toContain(`data-tab="${screen === "port" ? "share" : screen}" aria-current="page"`);
  for (const tab of ["Nodes", "Shared from this Mac", "Tor"]) expect(html).toContain(`>${tab}</button>`);
  expect(html.match(/data-not-yet/g)).toHaveLength(screen === "port" ? 2 : 1);
  expect(html).not.toMatch(samples);
});

test("the nodes tab lists the owner’s agents on this Mac and nothing it can’t know", () => {
  const html = page("network");
  expect(html).toContain("Your 6 clones are all on this Mac.");
  expect(html).toContain("circle-check");
  expect(html).toMatch(/<b>This Mac<\/b><span class="st live">.*You<\/span>/);
  expect(html).toContain('<span class="holds">prover, sky-survey</span>');
  expect(html).toContain('aria-pressed="false"');
  expect(html).toContain("No other node yet.");
  expect(html).toMatch(/<button type="button" class="btn" disabled="" title="Not switched on yet">.*Invite a node<\/button>/);
});

test.each<[Partial<View>, string]>([
  [{ fresh: false }, "Checked "],
  [{ fresh: false, checked: 0, fleets: [] }, "Checking…"],
  [{ daemon: "off", fresh: false }, "Daemon off"],
  [{ daemon: "silent", fresh: false }, "Daemon silent"],
  [{ daemon: "paused", fresh: false }, "Paused"],
  [{ daemon: "starting", fresh: false }, "Daemon starting"],
])("without a fresh answer this Mac says what was last heard: %o", (over, label) => {
  const html = page("network", over);
  expect(html).toContain(label);
  expect(html).not.toContain("st live");
  expect(html).not.toMatch(/clones? (is|are all) on this Mac/);
  if (over.fleets) expect(html).toContain("Your daemon hasn’t answered yet.");
  else expect(html).toMatch(/At \d\d:\d\d your 6 clones were all on this Mac\./);
});

test("picking this Mac says every agent goes dark with it, and picking again undoes it", () => {
  const toggle = vi.fn();
  const props = { go: () => {}, view: view(), press: toggle };
  call(Nodes({ ...props, dark: false }), (el) => el.props.className === "node", "onClick");
  expect(toggle).toHaveBeenCalledOnce();

  const html = renderToStaticMarkup(<Nodes {...props} dark />);
  expect(html).toContain("<h1>This Mac goes dark. All 2 agents go dark with it.</h1>");
  expect(html).toContain("prover and sky-survey lose every clone, because no other node holds one.");
  expect(html).toContain('aria-pressed="true"');
  expect(html).toMatch(/class="st stop">.*Dark<\/span>/);
  expect(html).not.toContain("survive");

  const one = renderToStaticMarkup(<Nodes {...props} view={view({ fleets: [fleet("prover", "a")] })} dark />);
  expect(one).toContain("prover goes dark with it.");
  expect(one).toContain("prover loses every clone");
});

test("no agents and a read connection count are said in words", () => {
  const none = renderToStaticMarkup(<Nodes go={() => {}} view={view({ fleets: [] })} dark={false} press={() => {}}
    counted={{ count: 1, at: 1_800_000_000 }} />);
  expect(none).toContain("<h1>No clones yet</h1>");
  expect(none).toContain('<span class="holds">No agents</span>');
  expect(none).toMatch(/At \d\d:\d\d this Mac had 1 connection to other nodes\./);
  expect(page("network")).not.toContain("connection");
});

test("the tabs open each other", () => {
  const go = vi.fn();
  for (const tree of [Nodes({ go, view: view(), dark: false, press: () => {} }), Share({ go, port: false }), Tor({ go, view: view() })]) {
    // The tabs sit one component down, so render that one by hand.
    const own = elements(tree).find((el) => typeof el.type === "function" && el.props.on !== undefined);
    if (!own) throw new Error("no tabs");
    const tabs = (own.type as (props: Props) => ReactNode)(own.props);
    for (const id of ["network", "share", "tor", "wallet"]) call(tabs, (el) => el.type === Tabs, "go", id);
  }
  expect(go.mock.calls.flat()).toEqual(Array(3).fill(["network", "share", "tor"]).flat());
});

test("sharing is drawn off, and only its doors to other screens work", () => {
  const html = page("share");
  expect(html).toContain("Sharing is off");
  expect(html).toMatch(/<input type="checkbox" class="switch" readOnly="" disabled="" title="Not switched on yet" aria-label="Sharing"\/>/);
  expect(html).not.toContain("checked");
  expect(html).not.toContain('role="dialog"');
  for (const label of ["Copy", "In 1 hour", "Tonight", "When I say"]) expect(html).toMatch(new RegExp(`disabled=""[^>]*>(<svg.*?</svg>)?${label}</button>`));
  expect(html).not.toContain('aria-pressed="true"');
  expect(html).toContain("— a month");

  const go = vi.fn();
  const tree = Share({ go, port: false });
  press(tree, "Share something else");
  press(tree, "Deploy it");
  press(tree, "Copy");
  expect(go.mock.calls).toEqual([["port"], ["site"]]);
});

test("the sheet opens over sharing, lists nothing and closes back to it", () => {
  const html = page("port");
  expect(html).toContain('role="dialog" aria-modal="true" aria-label="Share something else"');
  expect(html).toContain("What do you want to share?");
  expect(html).not.toContain('type="radio"');
  expect(html).toMatch(/<button type="button" class="btn go" disabled="" title="Not switched on yet">.*Share it<\/button>/);
  expect(html.match(/class="btn go"/g)).toHaveLength(1);

  const go = vi.fn();
  const tree = Share({ go, port: true });
  press(tree, "Cancel");
  press(tree, "Share it");
  call(tree, (el) => el.type === Sheet, "close");
  expect(go.mock.calls).toEqual([["share"], ["share"]]);
});

test("Tor is drawn off: the picture, one switch per real agent, no address and no circuit", () => {
  const html = page("tor");
  expect(html).toContain("Tor is off");
  expect(html).not.toContain("Tor is on");
  expect(html).not.toContain("checked");
  expect(html.match(/<li class="dark">/g)).toHaveLength(3);
  expect(html).toContain("All traffic from this Mac");
  expect(html).toContain("prover has an .onion address");
  expect(html).toContain("sky-survey has an .onion address");
  expect(html.match(/class="switch" disabled="" title="Not switched on yet"/g)).toHaveLength(3);
  expect(html).toContain("None. Tor is off, so no circuit is in use.");
  expect(html).toMatch(/disabled="" title="Not switched on yet">.*New circuit<\/button>/);
  expect(page("tor", { fleets: [] }).match(/class="switch"/g)).toHaveLength(2);
});
