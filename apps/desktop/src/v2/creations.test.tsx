import { NodeConsole } from "@bunker/ui";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import type { CreationCall, CreationData, Market } from "../creations-bridge";
import type { WasmFleet } from "../wasm-bridge";
import { AccountResults, Creations, DirectLaunch, ManualFields, MarketRow } from "./creations";
import type { View } from "./view";

const creator = `0x${"a".repeat(40)}`;
const market: Market = {
  poolId: `0x${"b".repeat(64)}`, creator, agentId: `0x${"c".repeat(64)}`, token: `0x${"d".repeat(40)}`,
  name: "Pulse", symbol: "PULS", earned: "100000.000000000000000001", claimed: "100000", claimable: "0.000000000000000001",
};

test("the Creations page starts a local draft with the selected label and makes no implicit calls", () => {
  const view: View = { daemon: "live", fresh: true, checked: 1, fleets: [{ name: "pulse" } as WasmFleet],
    events: [], connection: { state: "online" } as View["connection"], bridge: undefined };
  const call = vi.fn<CreationCall>();
  const html = renderToStaticMarkup(<NodeConsole platform="Mac" route="creations" wasm={<div />}
    creations={<Creations view={view} go={vi.fn()} call={call} sourceAgent="pulse" />} />);
  expect(html).toMatch(/id="creations-tab"[^>]*aria-current="page"/);
  expect(html).toMatch(/<option value="pulse" selected="">pulse/);
  expect(html).toMatch(/id="creation-save" disabled/);
  expect(html).not.toContain("creation-review");
  for (const label of ["Launch token", "New agent", "Website", "My tokens", "Earnings", "Drafts", "Activity"])
    expect(html).toContain(label);
  expect(call).not.toHaveBeenCalled();
});

test("manual entry offers only public fields and excludes the local label and ID", () => {
  const fields = { name: "Pulse", symbol: "PULS", category: "Research", description: "Test survey",
    agent: "local-project", id: "c".repeat(32) } as const;
  const html = renderToStaticMarkup(<ManualFields fields={fields} />);
  for (const value of ["Pulse", "PULS", "Research", "Test survey", "Copy symbol"]) expect(html).toContain(value);
  expect(html).not.toContain(fields.agent);
  expect(html).not.toContain(fields.id);
});

test("earnings show every decimal and only offer review for a positive balance", () => {
  const send = vi.fn();
  const render = (claimable: string, earnings = true) => renderToStaticMarkup(
    <MarketRow market={{ ...market, claimable }} earnings={earnings} send={send} busy={false} />);
  const html = render(market.claimable);
  for (const field of [creator, market.poolId, market.token, market.claimable, market.earned, "Review claim"])
    expect(html).toContain(field);
  expect(render("0.000")).not.toContain("Review claim");
  expect(render("1", false)).not.toContain("Review claim");
  expect(send).not.toHaveBeenCalled();
});

test("activity lists transactions without clickable URLs or wallet actions", () => {
  const data = { version: 1, action: "activity" } as const;
  const html = renderToStaticMarkup(<AccountResults section="activity" data={{ ...data,
    events: [{ kind: "launch", hash: market.poolId, block: 42, time: 1800000000 }] }} busy={false} send={vi.fn()} />);
  expect(html).toContain("launch · Block 42");
  expect(html).toContain(market.poolId);
  expect(html).not.toMatch(/href=|<button/);
});

test("Base Sepolia needs an explicit issuer, and only the checked draft shows its market", () => {
  const draft = { id: "c".repeat(32), name: market.name, symbol: market.symbol,
    category: "Other", description: "", createdAt: 1800000000 } as const;
  const status = { version: 1, action: "launch_status", account: creator, drafts: [draft], chainId: 84532,
    deployment: `0x${"1".repeat(64)}`, token: market.token, poolId: market.poolId, agentId: market.agentId, status: "recent" } as const;
  const send = vi.fn();
  const render = (account: string, result?: CreationData) => renderToStaticMarkup(
    <DirectLaunch draft={draft} issuer={{ account, result, edit: vi.fn() }} busy={false} send={send} />);
  expect(render("")).toMatch(/id="creation-launch" disabled/);
  expect(render(creator)).toContain("Review V3 launch");
  expect(render(creator)).toContain("Check status");
  expect(render(creator, { ...status, drafts: [draft] })).toContain("Recent · awaiting finality");
  const final = render(creator, { ...status, status: "finalized", drafts: [draft] });
  for (const value of ["Finalized", status.token, status.poolId, status.agentId, status.deployment]) expect(final).toContain(value);
  expect(final).not.toContain("creation-launch");
  expect(render(`0x${"2".repeat(40)}`, { ...status, drafts: [draft] })).not.toContain(status.token);
  expect(render(creator, { ...status, drafts: [{ ...draft, id: "d".repeat(32) }] })).not.toContain(status.token);
  expect(send).not.toHaveBeenCalled();
});
