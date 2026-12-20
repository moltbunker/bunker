import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { clock } from "../agent-history";
import type { PrivateCall } from "../private-bridge";
import { type WasmFleet, validFleet } from "../wasm-bridge";
import { AgentTab, agentTabs, tabOf } from "./agent-tabs";
import type { ScreenId } from "./view";

// The tests render to text, so nothing can be clicked. The kit's buttons
// and sheets are watched instead, and their handlers are called directly.
const seen = vi.hoisted(() => ({
  buttons: [] as { label: string; soon?: boolean; onClick?: (() => void) | undefined }[],
  sheets: [] as { label: string; close: () => void }[],
}));
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return {
    ...kit,
    Btn: (props: Parameters<typeof kit.Btn>[0]) => { seen.buttons.push(props); return kit.Btn(props); },
    Sheet: (props: Parameters<typeof kit.Sheet>[0]) => { seen.sheets.push(props); return kit.Sheet(props); },
  };
});

const noon = new Date(2026, 5, 10, 12).getTime();
const created = noon / 1000 - 7200;
const pin = (c: string) => c.repeat(64);
const fleet: WasmFleet = {
  name: "prover", state: "serving", owner: pin("a"), release: pin("b"), component: pin("c"), agent: pin("d"),
  routes: ["ask", "index"], created, expires: created + 86400, active: true, running: true,
  slots: [1, 2, 3].map((slot) => ({
    slot, provider: pin(String(slot)), spare: "", state: "serving" as const, replacement: false, restarts: 0, problem: "" as const,
  })),
  source: "", follow: "", update: "", updateBuilt: false,
};
const resting: WasmFleet = {
  ...fleet, state: "stopped", active: false, running: false, slots: fleet.slots.map((slot) => ({ ...slot, state: "stopped" as const })),
};

const tabs: ScreenId[] = ["agent", "talk", "web", "storage", "connect", "versions", "snapshots", "inbox", "rights"];
const sheets: [ScreenId, ScreenId, string][] = [
  ["extend", "agent", "Extend runtime"], ["name", "web", "Choose a name"], ["unlock", "storage", "Let the agent open its data"],
  ["models", "connect", "AI models"], ["secret", "connect", "Add a secret"], ["helper", "rights", "Let someone update it"],
];

function show(screen: ScreenId, over: { fleet?: WasmFleet; fresh?: boolean; privateAction?: PrivateCall } = {}) {
  seen.buttons.length = 0;
  seen.sheets.length = 0;
  const go = vi.fn<(screen: ScreenId) => void>();
  const html = renderToStaticMarkup(
    <AgentTab screen={screen} go={go} fleet={over.fleet ?? fleet} fresh={over.fresh ?? true}
      privateAction={over.privateAction} clones={<p id="real-clones">The real clones</p>} />);
  const press = (label: string) => {
    const button = seen.buttons.find((b) => b.label === label);
    expect(button?.onClick, label).toBeTypeOf("function");
    button?.onClick?.();
  };
  return { html, go, press };
}
const count = (html: string, part: string) => html.split(part).length - 1;

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(noon); });
afterEach(() => vi.useRealTimers());

test("the fixtures are agents the daemon could send", () => {
  expect(validFleet(fleet)).toBe(true);
  const hosting = { nodes: 4, epoch: 2, holders: 4, confirmed: 3 };
  expect(validFleet({ ...fleet, hosting })).toBe(true);
  for (const change of [{ epoch: 0 }, { nodes: 7 }, { holders: 5 }, { confirmed: 5 }, { nodes: 0 }, { key: "unexpected" }])
    expect(validFleet({ ...fleet, hosting: { ...hosting, ...change } })).toBe(false);
  expect(validFleet(resting)).toBe(true);
});

test("the site name stays visible when local access is unavailable", () => {
  const siteUrl = `https://dawn-bird-${"a".repeat(52)}.moltbunker.dev/`;
  const site = { ...fleet, routes: ["site"], siteUrl };
  expect(validFleet(site)).toBe(true);
  for (const change of [
    { routes: ["index"] }, { extra: 1 }, { siteUrl: `${siteUrl}path` },
    { siteUrl: siteUrl.replace("https", "http") }, { siteUrl: siteUrl.replace(".dev/", ".dev.example/") },
  ]) expect(validFleet({ ...site, ...change })).toBe(false);
  const render = (fresh: boolean) => renderToStaticMarkup(
    <AgentTab screen="web" fleet={site} fresh={fresh} clones={null}
      go={vi.fn()} openSite={vi.fn()} />);
  const allowed = render(true);
  expect(allowed).toContain(siteUrl);
  expect(allowed).toContain("Access not checked");
  expect(allowed).toContain("Copy address");
  expect(allowed).toContain(`data-bunker-release="${fleet.release}"`);
  expect(allowed).not.toMatch(/href=|id="site-serve"[^>]*disabled/);
  const stale = render(false);
  expect(stale).toContain(siteUrl);
  expect(stale).toMatch(/id="site-serve"[^>]*disabled/);
});

test("the nine tabs come in the drawn order and every screen knows its tab", () => {
  expect(agentTabs.map(([id]) => id)).toEqual(tabs);
  expect(agentTabs.map(([, label]) => label)).toEqual(
    ["Clones", "Talk", "Web address", "Storage", "Connections", "Versions", "Snapshots", "Inbox", "Permissions"]);
  for (const tab of tabs) expect(tabOf(tab)).toBe(tab);
  for (const [sheet, tab] of sheets) expect(tabOf(sheet)).toBe(tab);
  expect(tabOf("home")).toBe("agent");
});

test.each<[ScreenId, string]>([
  ["agent", "The real clones"], ["talk", "Say something to prover"], ["web", "Its names"], ["storage", "Who holds the key"],
  ["connect", "Sites it can reach"], ["versions", "What changed"], ["snapshots", "Sealed copies of its memory"],
  ["inbox", "Sealed messages for you"], ["rights", "Who else can update it"],
])("the %s tab draws its own body and no sheet", (screen, words) => {
  const { html } = show(screen);
  expect(html).toContain(words);
  expect(html).toContain('<div class="body" style="padding-top:20px">');
  expect(html).not.toContain('role="dialog"');
  expect(html.includes("The real clones")).toBe(screen === "agent");
});

test.each(sheets)("the %s sheet opens over the %s tab and closes back to it", (screen, tab, label) => {
  const under = show(tab).html;
  const { html, go, press } = show(screen);
  expect(html.startsWith(under)).toBe(true);
  expect(count(html, 'role="dialog"')).toBe(1);
  expect(html).toContain(`aria-label="${label}"`);
  expect(seen.sheets).toHaveLength(1);
  seen.sheets[0]?.close();
  press(screen === "unlock" ? "Keep it sealed" : "Cancel");
  expect(go.mock.calls).toEqual([[tab], [tab]]);
});

test.each<[ScreenId, string, ScreenId]>([
  ["web", "Choose a name", "name"], ["storage", "Let the agent open it", "unlock"], ["connect", "Change", "models"],
  ["connect", "Add a secret", "secret"], ["rights", "Let someone update it", "helper"],
])("on the %s tab “%s” opens the %s sheet", (screen, label, sheet) => {
  const { go, press } = show(screen);
  press(label);
  expect(go).toHaveBeenCalledExactlyOnceWith(sheet);
});

test("nothing from the drawings’ sample world is shown on any screen", () => {
  const all = [...tabs, ...sheets.map(([id]) => id)].map((screen) => show(screen).html).join("\n");
  for (const sample of [
    "P=NP", "attic-m2", "northlight", "harbor-mini", "lantern", ".onion", "bunker://", "Any luck today", "84 ms",
    "findtheproof", "quiet-river", "openproof", "38% used", "212 MB", "reading-list.pdf", "$0.42",
    "Paper archive key", "Mail sender", "papers.example.org", "sample-only", "Checks every idea twice", "Go back to",
    "Before cloning", "4.1 MB", "I think I found a proof", "Codex on studio-mac", "End access", "helper-4k9d",
    "Clone itself", "Save up to", "Send an email", "Spend more BUNKER",
  ]) expect(all, sample).not.toContain(sample);
  expect(all).not.toMatch(/value="/);
});

test("what isn’t switched on is disabled and says so once per screen or sheet", () => {
  const notes: Partial<Record<ScreenId, number>> = {
    talk: 1, web: 1, storage: 1, connect: 1, snapshots: 1, inbox: 1,
    extend: 1, name: 2, unlock: 2, models: 2, secret: 2, helper: 1,
  };
  for (const screen of [...tabs, ...sheets.map(([id]) => id)]) {
    const { html } = show(screen);
    expect(count(html, 'data-not-yet="true"'), screen).toBe(notes[screen] ?? 0);
    expect(html.match(/<input/g)?.length ?? 0, screen).toBe(html.match(/<input[^>]* disabled=""/g)?.length ?? 0);
    expect(html.match(/<button/g)?.length ?? 0, screen).toBe(seen.buttons.length + (html.match(/aria-pressed="false" disabled=""/g)?.length ?? 0));
    for (const button of seen.buttons) expect(button.soon || !!button.onClick, `${screen}: ${button.label}`).toBe(true);
    expect(html, screen).not.toContain('aria-pressed="true"');
    expect(html, screen).not.toMatch(/checked=""/);
  }
  const soon = (screen: ScreenId) => { show(screen); return seen.buttons.filter((b) => b.soon).map((b) => b.label); };
  expect(soon("talk")).toEqual(["Send"]);
  expect(soon("storage")).toEqual(["Download everything"]);
  expect(soon("snapshots")).toEqual(["Take snapshot"]);
  expect(soon("extend")).toEqual(["Sign and extend"]);
  expect(soon("name")).toEqual(["Sign and buy"]);
  expect(soon("unlock")).toEqual(["Download everything", "Sign and allow"]);
  expect(soon("models")).toEqual(["Sign and save"]);
  expect(soon("secret")).toEqual(["Sign and add"]);
  expect(soon("helper")).toEqual(["Sign and allow"]);
});

test("each sheet has one filled red button and the tabs have none", () => {
  for (const tab of tabs) expect(show(tab).html, tab).not.toContain('class="btn go"');
  for (const [sheet] of sheets) expect(count(show(sheet).html, 'class="btn go"'), sheet).toBe(1);
});

test("versions lists the one signed version and says alive only from a fresh list", () => {
  const { html } = show("versions");
  expect(count(html, "<tr>")).toBe(2);
  expect(html).toContain(`<td><b>1</b></td><td>Today ${clock(created)}</td><td>—</td>`);
  expect(html).toMatch(/class="st live">.*Alive<\/span>/);
  expect(html).not.toContain("<button");

  const stale = show("versions", { fresh: false }).html;
  expect(stale).toContain("Last seen alive");
  expect(stale).not.toContain("st live");

  const rest = show("versions", { fleet: resting }).html;
  expect(rest).toMatch(/class="st off">.*Resting<\/span>/);
  expect(rest).not.toContain("Alive");

  vi.setSystemTime(noon + 2 * 86_400_000);
  const later = show("versions").html;
  expect(later).toMatch(/class="st off">.*Ended<\/span>/);
  expect(later).not.toContain("Alive");
  expect(later).not.toContain("Today");
});

test("extend shows the real end of runtime and no price", () => {
  const { html } = show("extend");
  expect(html).toContain("Give prover more time");
  expect(html).toMatch(new RegExp(`<span>Lives until</span><span>[^<]+, ${clock(fleet.expires)}</span>`));
  expect(html).toContain("<span>Cost</span><span>—</span>");
  expect(html).not.toMatch(/\$\d+\.\d\d|BUNKER/);

  vi.setSystemTime(noon + 2 * 86_400_000);
  const later = show("extend").html;
  expect(later).toContain("<span>Ended</span>");
  expect(later).not.toContain("Lives until");
});

test("storage is empty, and the unlock sheet keeps the drawn words", () => {
  const { html } = show("storage");
  expect(html).toContain("Nothing stored yet.");
  expect(html).toContain("Only your devices. We can’t read it, and neither can the nodes that keep it.");
  const sheet = show("unlock").html;
  for (const words of [
    "Let prover open its own data?", "The people running its node could see this data while the agent uses it.",
    "Only on MoltBunker’s trusted nodes", "Only this agent’s data", "You can take the key back, but not what was already read",
    "Keep it sealed", "Sign and allow",
  ]) expect(sheet).toContain(words);
});

test("the private bridge enables reviews on the existing routes without signing on navigation", () => {
  const privateAction = vi.fn<PrivateCall>();
  const storage = show("storage", { privateAction });
  expect(storage.html).toContain(`data-bunker-private="list" data-bunker-agent="${fleet.agent}"`);
  expect(storage.html).toContain('data-bunker-private="discover">');
  expect(storage.html).not.toContain("Nothing stored yet");
  storage.press("Let the agent open it");
  expect(storage.go).toHaveBeenCalledExactlyOnceWith("unlock");
  const allow = show("unlock", { privateAction });
  expect(allow.html).toContain("Let prover open its own data?");
  expect(allow.html).toContain(`data-bunker-private="allow" data-bunker-agent="${fleet.agent}"`);
  allow.press("Keep it sealed");
  expect(allow.go).toHaveBeenCalledExactlyOnceWith("storage");
  const connect = show("connect", { privateAction });
  expect(connect.html).toContain(`data-bunker-private="secret-list" data-bunker-agent="${fleet.agent}"`);
  connect.press("Add a secret");
  expect(connect.go).toHaveBeenCalledExactlyOnceWith("secret");
  const secret = show("secret", { privateAction });
  expect(secret.html).toContain(`data-bunker-private="secret-set" data-bunker-agent="${fleet.agent}" disabled`);
  expect(secret.html).toContain("Secret name");
  expect(secret.html).not.toMatch(/type="(?:password|file)"/);
  secret.press("Cancel");
  expect(secret.go).toHaveBeenCalledExactlyOnceWith("connect");
  expect(count(show("models", { privateAction }).html, 'role="dialog"')).toBe(1);
  expect(privateAction).not.toHaveBeenCalled();
});

test("stale, expired and prepared agents cannot sign hosting key changes", () => {
  const privateAction = vi.fn<PrivateCall>();
  for (const over of [{ fresh: false }, { fleet: { ...fleet, expires: noon / 1000 } },
    { fleet: { ...fleet, state: "prepared" as const } }]) {
    const { html } = show("unlock", { ...over, privateAction });
    expect(html).toContain(`data-bunker-private="allow" data-bunker-agent="${fleet.agent}" disabled`);
  }
  expect(show("connect", { fresh: false, privateAction }).html)
    .toContain(`data-bunker-private="secret-list" data-bunker-agent="${fleet.agent}" disabled`);
  expect(privateAction).not.toHaveBeenCalled();
});

test("permissions say only what an agent does today", () => {
  const { html } = show("rights");
  expect(html).toContain("Answer on its routes: ask, index");
  expect(html).toContain("Release a new version");
  expect(html).toContain("Nobody yet.");
  expect(count(html, "<li>")).toBe(2);
  expect(show("rights", { fleet: { ...fleet, routes: ["ask"] } }).html).toContain("Answer on its route: ask");
});
