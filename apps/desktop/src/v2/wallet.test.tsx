import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, test, vi } from "vitest";
import type { PageProps, ScreenId, View } from "./view";
import { WalletPage } from "./wallet";

// Tests render to text, so the kit is wrapped to keep what each working
// button, and Escape on a sheet, would do.
const { presses } = vi.hoisted(() => ({ presses: new Map<string, () => void>() }));
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return {
    ...kit,
    Btn(props: Parameters<typeof kit.Btn>[0]) {
      if (props.onClick && !props.soon) presses.set(props.label, props.onClick);
      return kit.Btn(props);
    },
    Sheet(props: Parameters<typeof kit.Sheet>[0]) {
      presses.set("Escape", props.close);
      return createElement(kit.Sheet, props);
    },
  };
});

const view: View = { daemon: "live", fresh: true, checked: 120, fleets: [], events: [], connection: { state: "local-offline" }, bridge: undefined };
const go = vi.fn<PageProps["go"]>();
const page = (screen: ScreenId) => renderToStaticMarkup(<WalletPage screen={screen} go={go} view={view} />);
const button = (html: string, label: string) => html.match(new RegExp(`<button[^>]*>(?:<svg(?:(?!<button).)*?</svg>)?${label}</button>`))?.[0] ?? "";
const press = (label: string) => {
  presses.get(label)?.();
  return go.mock.lastCall?.[0];
};
const samples = ["moltbunker.eth", "8,412,500", "0x7a3f", "Dark Matter", "P=NP", "Protein", "14 Jan", "Today 16:48", "Nothing has arrived"];

beforeEach(() => {
  presses.clear();
  go.mockClear();
});

test("the wallet shows no balance, no rows and one note that it isn’t switched on", () => {
  const html = page("wallet");
  expect(html).toMatch(/<h1><span class="big"><span aria-hidden="true">—<\/span>/);
  expect(html).toContain("No wallet yet.");
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html.match(/<b>—<\/b><span class="key"/g)).toHaveLength(3);
  for (const text of ["Available", "Staked", "Reserved for your agents", "Activity", "Reserved runtime", "Nothing yet", "None yet"])
    expect(html).toContain(text);
  expect(html).not.toContain('role="dialog"');
  expect(button(html, "Send")).toContain('disabled="" title="Not switched on yet"');
  expect(button(html, "Add money")).toMatch(/^<button type="button" class="btn">/);
  expect(press("Add money")).toBe("receive");
  for (const sample of samples) expect(html).not.toContain(sample);
});

test("Add money opens a sheet with no address, and Done or Escape goes back", () => {
  const html = page("receive");
  expect(html).toContain('role="dialog" aria-modal="true" aria-label="Add money"');
  expect(html).toContain("No address yet");
  expect(html.match(/data-not-yet/g)).toHaveLength(2);
  expect(button(html, "Copy address")).toContain('disabled=""');
  expect(html.match(/class="btn go"/g)).toHaveLength(1);
  expect(press("Done")).toBe("wallet");
  go.mockClear();
  expect(press("Escape")).toBe("wallet");
  for (const sample of samples) expect(html).not.toContain(sample);
});

test("the quick wallet draws no address or code and only its way out works", () => {
  const html = page("quick");
  expect(html).toContain('class="v2 screen full" data-screen="quick"');
  expect(html).toContain("<h1>Send some BUNKER.<br/>Start right away.</h1>");
  expect(html).toContain("hasn’t made you a wallet yet");
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html).not.toContain("<svg class=\"qr\"");
  expect(button(html, "Copy address")).toContain('disabled=""');
  expect(button(html, "Connect my own wallet")).toContain('disabled=""');
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
  expect(press("Make a recovery kit")).toBe("kit");
  expect(press("Look around first")).toBe("home");
  for (const sample of samples) expect(html).not.toContain(sample);
});
