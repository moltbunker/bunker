import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import type { PrivateCall, PrivateRequest, PrivateResult } from "../private-bridge";
import { OwnerButton, OwnerStatus, ownerNodeStart, useOwnerAction } from "./owner-actions";
import type { View } from "./view";

const owner = "a".repeat(64);
type Decision = ReturnType<typeof useOwnerAction>;

test("the daemon click starts only an offline managed node and never continues into a vault", async () => {
  const bridge = {
    privateAction: vi.fn(),
    startNode: vi.fn(async function (this: unknown) { return this === bridge; }),
  };
  const prepare = (state: string) => ownerNodeStart({ connection: { state }, bridge } as unknown as View);
  for (const state of ["unconfigured", "online", "connecting"]) expect(prepare(state)).toBeUndefined();
  const start = prepare("local-offline");
  expect(bridge.startNode).not.toHaveBeenCalled();
  expect(await start?.()).toBe(true);
  expect(bridge.startNode).toHaveBeenCalledOnce();
  expect(bridge.privateAction).not.toHaveBeenCalled();
});

function Capture({ call, request, bind }: { call: PrivateCall; request: PrivateRequest; bind: (value: Decision) => void }) {
  bind(useOwnerAction(call, request));
  return null;
}

function capture(call: PrivateCall, request: PrivateRequest) {
  let decision!: Decision;
  renderToStaticMarkup(<Capture call={call} request={request} bind={value => { decision = value; }} />);
  return decision;
}

test("a confirmed new owner opens the next screen exactly once", async () => {
  const call = vi.fn<PrivateCall>();
  const done = vi.fn();
  const decision = capture(call, { action: "owner-create" });
  const click = OwnerButton({ decision, done, children: "Create my key" }).props.onClick;
  let resolve!: (result: PrivateResult) => void;
  call.mockReturnValueOnce(new Promise<PrivateResult>(reply => { resolve = reply; }));
  const first = click();
  await click();
  expect(call.mock.calls).toEqual([[{ action: "owner-create" }]]);
  expect(done).not.toHaveBeenCalled();
  resolve({ ok: true, report: { owner } });
  await first;
  expect(done).toHaveBeenCalledOnce();
});

test("cancelled, malformed and stale replies never complete a recovery", async () => {
  const call = vi.fn<PrivateCall>();
  const decision = capture(call, { action: "kit-restore" });
  const done = vi.fn();
  const click = OwnerButton({ decision, done, children: "Restore" }).props.onClick;
  call.mockResolvedValueOnce({ ok: false, error: "cancelled" })
    .mockResolvedValueOnce({ ok: true, report: { kit: "restore" } })
    .mockResolvedValueOnce({ ok: true, report: { owner, kit: "check" } })
    .mockResolvedValueOnce({ ok: false, error: "stale" })
    .mockRejectedValueOnce(new Error("untrusted detail"));
  for (let i = 0; i < 5; i++) await click();
  expect(done).not.toHaveBeenCalled();
  call.mockResolvedValueOnce({ ok: true, report: { owner, kit: "restore" } });
  await click();
  expect(done).toHaveBeenCalledOnce();
  for (const args of call.mock.calls) expect(args).toEqual([{ action: "kit-restore" }]);
});

test("discovery is owner-bound and only returns the device ID and agents", async () => {
  const call = vi.fn<PrivateCall>();
  const decision = capture(call, { action: "discover", owner });
  const report = { device: "b".repeat(64), agents: ["c".repeat(64)] };
  call.mockResolvedValueOnce({ ok: true, report: { ...report, owner } })
    .mockResolvedValueOnce({ ok: true, report });
  expect(await decision.submit()).toBeUndefined();
  expect(await decision.submit()).toEqual(report);
  expect(call).toHaveBeenCalledWith({ action: "discover", owner });
});

test("a different payer is a visible warning, never a successful match", () => {
  const decision = capture(vi.fn(), { action: "wallet-address" });
  const html = renderToStaticMarkup(<OwnerStatus decision={{ ...decision, report: { address: `0x${"a".repeat(40)}` } }}
    mismatch="Different payer" success="Match" />);
  expect(html).toContain('class="st stop"');
  expect(html).toContain("Different payer");
  expect(html).not.toContain("Match");
});
