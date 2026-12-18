import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { DesktopBridge, ProviderView } from "../bridge";
import { current, Power, ProvidePage, type Reading, Taking, watchPower } from "./provide";
import type { PageProps, ScreenId, View } from "./view";

// Tests render to text, so the kit is wrapped to keep what each working
// button and tab, and Escape on a sheet, would do.
const { presses } = vi.hoisted(() => ({ presses: new Map<string, () => void>() }));
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return {
    ...kit,
    Btn(props: Parameters<typeof kit.Btn>[0]) {
      if (props.onClick && !props.soon) presses.set(props.label, props.onClick);
      return kit.Btn(props);
    },
    Tabs(props: Parameters<typeof kit.Tabs>[0]) {
      for (const [id, label] of props.items) presses.set(`tab ${label}`, () => props.go(id));
      return kit.Tabs(props);
    },
    Sheet(props: Parameters<typeof kit.Sheet>[0]) {
      presses.set("Escape", props.close);
      return createElement(kit.Sheet, props);
    },
  };
});

const session = { profile: "lab", generation: "7" };
const online: View["connection"] = {
  state: "online",
  status: { ...session, cursor: "1", state: "ready", activeJobs: 0, connectedPeers: 0, capabilities: 1 },
};
const reading: Reading = {
  ok: true, ...session, reason: "battery", maxJobs: 4, memoryBytes: 2 ** 31, storageBytes: 512 * 2 ** 20,
  trafficBytesPerSecond: 0, heldJobs: 1, heldMemoryBytes: 512 * 2 ** 20, heldStorageBytes: 0, heldTrafficBytesPerSecond: 0,
};
const client = { onReadInvalidated: vi.fn(() => () => {}), getProviderStatus: vi.fn<() => Promise<ProviderView>>() };
const view: View = { daemon: "live", fresh: true, checked: 120, fleets: [], events: [], connection: online, bridge: client as unknown as DesktopBridge };
const go = vi.fn<PageProps["go"]>();
const page = (screen: ScreenId) => renderToStaticMarkup(<ProvidePage screen={screen} go={go} view={view} />);
const button = (html: string, label: string) => html.match(new RegExp(`<button[^>]*>(?:<svg(?:(?!<button).)*?</svg>)?${label}</button>`))?.[0] ?? "";
const press = (label: string) => {
  presses.get(label)?.();
  return go.mock.lastCall?.[0];
};
const samples = ["$5.07", "2,218,125", "Protein", "Prime Hunter", "17 Nov", "5 of 8 cores", "22:00", "You’re Bronze", "Go Silver", "$100", "$400", "Trusted"];

beforeEach(() => {
  presses.clear();
  go.mockClear();
  client.getProviderStatus.mockReset();
});
afterEach(() => vi.useRealTimers());

// Starts the Power reader on a daemon whose answers the test decides.
function watching() {
  vi.useFakeTimers();
  const daemon = { invalidate: () => {}, visible: true, events: new EventTarget() };
  const shown = vi.fn<(reading: Reading | undefined) => void>();
  const stop = watchPower({
    getProviderStatus: client.getProviderStatus,
    onReadInvalidated(heard) {
      daemon.invalidate = heard;
      return () => {};
    },
  }, session, shown, daemon.events, () => daemon.visible);
  return { daemon, shown, stop, asked: () => client.getProviderStatus.mock.calls.length };
}

test("Power draws only its own sections, with nothing made up and no older limits page", () => {
  const html = page("provide");
  expect(html).toContain("<h1>Lend runtime power. Earn BUNKER.</h1>");
  expect(html).toMatch(/data-tab="provide" aria-current="page">Power/);
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html).toContain("its limits are changed from the menu bar.");
  expect(html.match(/<h2>[^<]*<\/h2>/g)).toEqual(
    ["Power", "Living on your Mac", "Earned in 30 days", "Step back when"].map((heading) => `<h2>${heading}</h2>`));
  for (const older of ["Limits", "Provider capacity", "provider-page", "Refresh"]) expect(html).not.toContain(older);
  for (const meter of ["CPU", "Memory", "Storage", "Job slots", "Traffic"]) expect(html).toContain(`aria-label="${meter}: —"`);
  expect(html).toContain(">Not known yet</b>");
  expect(html).toContain('<div class="days" role="img" aria-label="No daily earnings yet"></div>');
  expect(html).not.toContain('role="dialog"');
  expect(html.match(/class="switch"[^>]*disabled=""/g)).toHaveLength(4);
  expect(html).not.toContain('checked="" disabled="" readOnly=""');
  expect(press("tab Staking")).toBe("staking");
  for (const sample of samples) expect(html).not.toContain(sample);
});

test("the meters show what the daemon holds of each limit, and nothing without a reading", () => {
  const html = renderToStaticMarkup(<Power reading={reading} />);
  expect(html).toContain('aria-label="Memory: 512 MiB of 2 GiB"');
  expect(html).toContain('<i class="mine" style="width:25%"></i>');
  expect(html).toContain('aria-label="Storage: 0 B of 512 MiB"');
  expect(html).toContain('aria-label="Job slots: 1 of 4"');
  expect(html).toContain('aria-label="Traffic: Off"');
  expect(html).toContain('aria-label="CPU: —"');
  expect(renderToStaticMarkup(<Power reading={undefined} />)).toContain('aria-label="Job slots: —"');
});

test("the switch says Taking work only when the daemon says ready, and Not taking work otherwise", () => {
  const taking = (r: Reading | undefined, daemon: View["daemon"] = "live") => renderToStaticMarkup(<Taking reading={r} daemon={daemon} />);
  expect(taking({ ...reading, reason: "ready" })).toMatch(/<b id="[^"]*" style="[^"]*">Taking work<\/b><input[^>]*checked=""/);
  expect(taking(reading)).toContain('title="Paused on battery">Not taking work</b>');
  expect(taking({ ...reading, reason: "disabled" })).toContain('title="New jobs disabled">Not taking work</b>');
  expect(taking(reading)).not.toContain('checked=""');
  expect(taking(undefined, "off")).toContain(">Your daemon is off</b>");
  expect(taking(undefined)).not.toMatch(/checked=""|aking work</);
  expect(taking(reading)).toContain('disabled="" readOnly="" title="Not switched on yet"');
});

test("a reading counts only for the connected daemon", () => {
  expect(current(reading, online)).toBe(reading);
  expect(current({ ...reading, generation: "8" }, online)).toBeUndefined();
  expect(current(reading, { state: "paused" })).toBeUndefined();
  expect(current({ ok: false, error: "busy" }, online)).toBeUndefined();
  expect(current({ ...reading, reason: "other" as Reading["reason"] }, online)).toBeUndefined();
});

test("the reader asks once, again when the answer is 15 seconds old, and keeps one read going at a time", async () => {
  let answer!: (value: ProviderView) => void;
  client.getProviderStatus
    .mockResolvedValueOnce(reading)
    .mockReturnValueOnce(new Promise<ProviderView>((resolve) => { answer = resolve; }));
  const { daemon, shown, stop, asked } = watching();
  expect(shown).not.toHaveBeenCalledWith(reading);
  await vi.advanceTimersByTimeAsync(1);
  expect(shown).toHaveBeenLastCalledWith(reading);
  await vi.advanceTimersByTimeAsync(14_000);
  expect(asked()).toBe(1);
  await vi.advanceTimersByTimeAsync(1_500);
  expect(asked()).toBe(2);
  // The next answer is on its way: no second read, and no blink yet.
  daemon.events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(400);
  expect(asked()).toBe(2);
  expect(shown).toHaveBeenLastCalledWith(reading);
  // Two seconds after it turned old, the old numbers go.
  await vi.advanceTimersByTimeAsync(1_200);
  expect(shown).toHaveBeenLastCalledWith(undefined);
  answer({ ...reading, heldJobs: 2 });
  await vi.advanceTimersByTimeAsync(1);
  expect(shown).toHaveBeenLastCalledWith({ ...reading, heldJobs: 2 });
  stop();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(asked()).toBe(2);
});

test("a failed read, another daemon’s answer or a disconnect never leaves old numbers up", async () => {
  let answer!: (value: ProviderView) => void;
  client.getProviderStatus
    .mockResolvedValueOnce(reading)
    .mockResolvedValueOnce({ ok: false, error: "busy" })
    .mockResolvedValueOnce({ ...reading, generation: "8" })
    .mockResolvedValueOnce(reading)
    .mockReturnValueOnce(new Promise<ProviderView>((resolve) => { answer = resolve; }))
    .mockResolvedValueOnce({ ok: false, error: "denied" });
  const { daemon, shown, stop, asked } = watching();
  await vi.advanceTimersByTimeAsync(1);
  expect(shown).toHaveBeenLastCalledWith(reading);
  // The answer turns old and the next read fails.
  await vi.advanceTimersByTimeAsync(15_001);
  expect(asked()).toBe(2);
  expect(shown).toHaveBeenLastCalledWith(undefined);
  // It asks again later. An answer for another boot is not shown.
  await vi.advanceTimersByTimeAsync(15_000);
  expect(asked()).toBe(3);
  expect(shown).toHaveBeenLastCalledWith(undefined);
  await vi.advanceTimersByTimeAsync(15_000);
  expect(asked()).toBe(4);
  expect(shown).toHaveBeenLastCalledWith(reading);
  // A disconnect takes the numbers down at once, with the answer it interrupted.
  daemon.events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(10_300);
  daemon.events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(300);
  expect(asked()).toBe(5);
  daemon.invalidate();
  expect(shown).toHaveBeenLastCalledWith(undefined);
  answer({ ...reading, reason: "ready" });
  await vi.advanceTimersByTimeAsync(300);
  expect(shown).not.toHaveBeenCalledWith(expect.objectContaining({ reason: "ready" }));
  // A read the daemon denies is not asked again.
  expect(asked()).toBe(6);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(asked()).toBe(6);
  expect(shown).toHaveBeenLastCalledWith(undefined);
  stop();
});

test("a hidden window lets the answer run out and asks nothing", async () => {
  client.getProviderStatus.mockResolvedValue(reading);
  const { daemon, shown, stop, asked } = watching();
  await vi.advanceTimersByTimeAsync(1);
  daemon.visible = false;
  await vi.advanceTimersByTimeAsync(15_000);
  expect(shown).toHaveBeenLastCalledWith(reading);
  await vi.advanceTimersByTimeAsync(2_000);
  expect(shown).toHaveBeenLastCalledWith(undefined);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(asked()).toBe(1);
  daemon.visible = true;
  daemon.events.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(300);
  expect(asked()).toBe(2);
  expect(shown).toHaveBeenLastCalledWith(reading);
  stop();
});

test("Staking marks no step as yours and opens the sheet", () => {
  const html = page("staking");
  expect(html).toContain("<h1>No stake yet. Starter is first.</h1>");
  expect(html).toMatch(/data-tab="staking" aria-current="page">Staking/);
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  for (const tier of ["Starter", "Bronze", "Silver", "Gold", "Platinum"]) expect(html).toContain(`<b>${tier}</b>`);
  expect(html).not.toMatch(/class="(mine|past)"|<img|aria-current="true"/);
  expect(html).toContain(">None</p>");
  expect(html).toContain("No record yet.");
  expect(button(html, "Unstake")).toContain('disabled=""');
  expect(html).not.toContain('role="dialog"');
  expect(press("Go Starter")).toBe("stake");
  expect(press("tab Power")).toBe("provide");
  for (const sample of samples) expect(html).not.toContain(sample);
});

test("the stake sheet can’t sign anything, and Cancel or Escape goes back to Staking", () => {
  const html = page("stake");
  expect(html).toContain('role="dialog" aria-modal="true" aria-label="Go Starter"');
  expect(html).toContain(">$30</p>");
  expect(html.match(/data-not-yet/g)).toHaveLength(2);
  expect(button(html, "Sign and go Starter")).toContain('disabled="" title="Not switched on yet"');
  expect(press("Cancel")).toBe("staking");
  go.mockClear();
  expect(press("Escape")).toBe("staking");
  for (const sample of samples) expect(html).not.toContain(sample);
});
