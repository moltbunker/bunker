import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, test, vi } from "vitest";
import * as owner from "./owner-actions";
import type { PageProps, ScreenId, View } from "./view";
import { bunkerAmount, WalletPage, WalletSnapshot } from "./wallet";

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
test("local test balances preserve every token unit and closed orders leave escrow", () => {
  const payer = `0x${"a".repeat(40)}`;
  const html = renderToStaticMarkup(<WalletSnapshot screen="wallet" go={go} wallet={{
    payer, generation: "9", balance: "999700000000000000000001",
    orders: [
      { name: "shift", state: "refunded", hours: 722, deposited: "216600000000000000000000", spent: "300000000000000000000", refunded: "216300000000000000000000" },
      { name: "running", state: "active", hours: 2, deposited: "600000000000000000000", spent: "100000000000000000000", refunded: "0" },
    ],
  }} />);
  expect(bunkerAmount("1")).toBe("0.000000000000000001");
  expect(html).toContain("999700.000000000000000001");
  expect(html).toContain(payer);
  expect(html).toContain("Local test chain only");
  expect(html).toContain("216300");
  expect(html).toContain("<b>500</b>");
  expect(html).not.toContain("No wallet yet.");
  expect(html).not.toContain("Gas sponsor");
  expect(html).not.toContain("Disconnected");
});

test("sponsored wallet shows the current pairing and gas sponsor without payment controls", () => {
  const sponsor = `0x${"b".repeat(40)}`;
  for (const paired of [true, false]) {
    const html = renderToStaticMarkup(<WalletSnapshot screen="wallet" go={go} wallet={{
      payer: `0x${"a".repeat(40)}`, generation: "9", balance: "1", orders: [], sponsor, paired,
    }} />);
    expect(html).toContain(paired ? "Paired" : "Disconnected");
    expect(html).not.toContain(paired ? "Disconnected" : "Paired");
    expect(html).toContain("Gas sponsor");
    expect(html).toContain(sponsor);
    expect(html).toContain("0.000000000000000001");
    expect(button(html, "Send")).toContain('disabled=""');
    expect(button(html, "Add money")).toContain('disabled=""');
  }
});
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

test("without an installed signer the quick wallet offers no address or payment", () => {
  const html = page("quick");
  expect(html).toContain('class="v2 screen full" data-screen="quick"');
  expect(html).toContain("<h1>Your built-in wallet.<br/>Local tests only.</h1>");
  expect(html).toContain("local chain 31337");
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html).not.toContain("<svg class=\"qr\"");
  expect(html).not.toContain("Copy address");
  expect(html).not.toContain("data-bunker-private");
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
  expect(press("Make a recovery kit")).toBe("kit");
  expect(press("Open wallet")).toBe("wallet");
  expect(press("Look around first")).toBe("home");
  for (const sample of samples) expect(html).not.toContain(sample);
});

test("the built-in address always needs its own click and never substitutes for the connected payer", () => {
  const privateAction = vi.fn();
  const bridge = { privateAction } as unknown as View["bridge"];
  for (const screen of ["wallet", "receive", "quick"] as const) {
    const html = renderToStaticMarkup(<WalletPage go={go} view={{ ...view, bridge }} screen={screen} />);
    expect(html.match(/data-bunker-private="wallet-address"/g)).toHaveLength(1);
    expect(html).not.toContain("Copy address");
    expect(html).toContain("Never send real funds");
    expect(html).not.toContain("data-bunker-kit-purchase");
  }
  expect(privateAction).not.toHaveBeenCalled();
});

test.each(["quick", "wallet", "receive"] as const)("%s offers to start the daemon before checking the address", screen => {
  const startNode = vi.fn();
  const privateAction = vi.fn();
  const bridge = { startNode, privateAction } as unknown as View["bridge"];
  const html = renderToStaticMarkup(<WalletPage go={go} view={{ ...view, bridge }} screen={screen} />);
  expect(html.match(/data-bunker-node="start"/g)).toHaveLength(1);
  expect(html).not.toContain("data-bunker-private");
  expect(startNode).not.toHaveBeenCalled();
  expect(privateAction).not.toHaveBeenCalled();
});

test("the built-in signer is a separate choice only for a matching sponsored payer", () => {
  const payer = `0x${"a".repeat(40)}`;
  const sponsor = `0x${"b".repeat(40)}`;
  const browser = vi.fn();
  const kit = vi.fn();
  const inspect = vi.spyOn(owner, "useOwnerAction");
  function show(address: string, sponsored = true) {
    inspect.mockReturnValueOnce({
      report: { address }, request: { action: "wallet-address" }, pending: false, error: undefined, submit: vi.fn(),
    });
    const balance = { payer, generation: "7", balance: "1", orders: [] };
    const wallet = sponsored ? { ...balance, sponsor, paired: false } : balance;
    return renderToStaticMarkup(<WalletSnapshot screen="wallet" go={go} privateAction={vi.fn()} wallet={wallet}
      purchase={browser} kitPurchase={kit} refresh={vi.fn()} />);
  }
  try {
    const mismatch = show(sponsor);
    expect(mismatch).toContain("This vault belongs to a different payer.");
    expect(mismatch).not.toContain('aria-label="Payment signer"');
    expect(show(payer, false)).not.toContain('aria-label="Payment signer"');
    const match = show(`0x${"A".repeat(40)}`);
    expect(match).toContain('aria-label="Payment signer"');
    expect(match).toContain('aria-pressed="false">Built-in wallet');
    expect(match).toContain('data-bunker-purchase="pair"');
    expect(match).not.toContain("data-bunker-kit-purchase");
    expect(browser).not.toHaveBeenCalled();
    expect(kit).not.toHaveBeenCalled();
  } finally {
    inspect.mockRestore();
  }
});
