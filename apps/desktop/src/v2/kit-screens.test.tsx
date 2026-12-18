import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { KitPage } from "./kit-screens";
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
const tag = (html: string, label: string) =>
  html.split("<button").find((part) => part.split("</button>")[0]?.endsWith(label))?.split(">")[0] ?? "";
// The words the drawings use as a sample kit.
const sample = ["raccoon", "midnight", "copper", "tunnel", "signal", "orbit", "lantern", "theorem", "harbor", "ember", "quartz", "willow"];

test.each<[ScreenId, string, string, string[]]>([
  ["kit", "One kit brings everything back", "bunker kit make", ["Print", "Hide words"]],
  ["kitcheck", "Let’s check it", "bunker kit check", ["Check my kit", "Add a device"]],
  ["restore", "Welcome back", "bunker kit restore", ["Bring it all back"]],
])("%s names its terminal command and never holds a word", (screen, heading, command, soon) => {
  const html = page(screen);
  expect(html).toContain(`data-screen="${screen}"`);
  expect(html).toContain(`<h1>${heading}</h1>`);
  expect(html).toContain(`<div class="term"><span>${command}</span></div>`);
  expect(html).toContain("never in this window");
  expect(html).not.toMatch(/<input|<textarea|<ol|contenteditable/);
  for (const word of sample) expect(html, word).not.toContain(word);
  for (const label of soon) {
    expect(tag(html, label), label).toContain('disabled=""');
    expect(tag(html, label), label).toContain('title="Not switched on yet"');
  }
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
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

test("restoring says nothing about agents it has not heard from", () => {
  const html = page("restore");
  expect(html).not.toMatch(/stayed alive|are alive|is alive/);
  expect(html).toContain("An old Mac with the same key should be switched off first.");
});

test("every kit screen offers to copy its command", () => {
  for (const screen of ["kit", "kitcheck", "restore"] as const) {
    expect(tag(page(screen), "Copy")).not.toContain("disabled");
  }
});
