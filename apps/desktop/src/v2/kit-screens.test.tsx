import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { FindStorage, KitPage } from "./kit-screens";
import type { DesktopBridge } from "../bridge";
import type { ScreenId, View } from "./view";

// The page is rendered for real and every button it draws is remembered, so
// a test can press one without a browser.
type Drawn = { label: string; onClick?: (() => void) | undefined };
const drawn = vi.hoisted(() => [] as Drawn[]);
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return { ...kit, Btn: (props: Parameters<typeof kit.Btn>[0]) => { drawn.push(props); return kit.Btn(props); } };
});
beforeEach(() => { drawn.length = 0; });
afterEach(() => vi.unstubAllGlobals());

const go = vi.fn<(screen: ScreenId) => void>();
const view: View = { daemon: "off", fresh: false, checked: 0, fleets: [], events: [], connection: { state: "unconfigured" }, bridge: undefined };
const page = (screen: ScreenId) => renderToStaticMarkup(<KitPage screen={screen} go={go} view={view} />);
function press(label: string) {
  const button = drawn.findLast((b) => b.label === label);
  expect(button?.onClick, label).toBeTypeOf("function");
  button?.onClick?.();
}
// The words the drawings use as a sample kit.
const sample = ["raccoon", "midnight", "copper", "tunnel", "signal", "orbit", "lantern", "theorem", "harbor", "ember", "quartz", "willow"];

test.each<[ScreenId, string, string]>([
  ["kit", "Back up your keys", "make"],
  ["kitcheck", "Let’s check it", "check"],
  ["restore", "Welcome back", "restore"],
])("%s starts only its native action and never holds a word", (screen, heading, command) => {
  const privateAction = vi.fn();
  const bridge = { privateAction } as unknown as DesktopBridge;
  const html = renderToStaticMarkup(<KitPage screen={screen} go={go} view={{ ...view, bridge }} />);
  expect(html).toContain(`data-screen="${screen}"`);
  expect(html).toContain(`<h1>${heading}</h1>`);
  expect(html).toContain(`data-bunker-private="kit-${command}"`);
  expect(privateAction).not.toHaveBeenCalled();
  expect(html).toContain("never in this window");
  expect(html).not.toMatch(/<input|<textarea|<ol|contenteditable/);
  for (const word of sample) expect(html, word).not.toContain(word);
  expect(html).not.toContain("data-bunker-private=\"discover\"");
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
  const fallback = page(screen);
  expect(fallback).toContain(`<div class="term"><span>bunker kit ${command}</span></div>`);
  expect(fallback).not.toContain("data-bunker-private");
  expect(fallback).toContain("Copy</button>");
});

test("the buttons that open another screen do", () => {
  page("kit");
  press("I saved it");
  press("Not now");
  page("kitcheck");
  press("Show the words again");
  page("restore");
  press("I don’t have a kit");
  expect(go.mock.calls).toEqual([["kitcheck"], ["home"], ["kit"], ["welcome"]]);
});

test.each(["kit", "kitcheck", "restore"] as const)("%s can start an offline daemon without requesting a signature", screen => {
  const bridge = { startNode: vi.fn(), privateAction: vi.fn() } as unknown as DesktopBridge;
  const html = renderToStaticMarkup(<KitPage screen={screen} go={go}
    view={{ ...view, bridge, connection: { state: "local-offline" } }} />);
  expect(html).toContain('data-bunker-node="start"');
  expect(html).not.toContain("data-bunker-private");
  expect(bridge.startNode).not.toHaveBeenCalled();
  expect(bridge.privateAction).not.toHaveBeenCalled();
});

test("restoring says nothing about agents it has not heard from", () => {
  const html = page("restore");
  expect(html).not.toMatch(/stayed alive|are alive|is alive/);
  expect(html).toContain("Your storage group must still have the data.");
  expect(html).toContain("Add local secrets again");
});

test("discovery is a separate click for the restored owner and cannot change the writer", () => {
  const owner = "a".repeat(64);
  const call = vi.fn();
  const html = renderToStaticMarkup(<FindStorage owner={owner} call={call} />);
  expect(html).toContain('data-bunker-private="discover"');
  expect(html).toContain(`data-bunker-owner="${owner}"`);
  expect(html).not.toContain('data-bunker-private="recover"');
  expect(call).not.toHaveBeenCalled();
});
