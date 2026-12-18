import type { NodeStatus } from "@bunker/schemas";
import { expect, test } from "vitest";
import { allowAction, notice, sameTarget, statusLabel } from "./lifecycle";

const ready: NodeStatus = {
  profile: "fixture",
  generation: "9007199254740993",
  cursor: "1",
  activeJobs: 1,
  reservedSlots: 0,
  connectedPeers: 0,
  capabilities: 15,
  state: "ready",
};
const draining: NodeStatus = { ...ready, state: "draining" };
const idle: NodeStatus = { ...draining, activeJobs: 0 };

test("drain and stop are separate actions with different prerequisites", () => {
  expect(allowAction(ready, "drain")).toBe(true);
  expect(allowAction(ready, "stop")).toBe(false);
  expect(allowAction(draining, "drain")).toBe(false);
  expect(allowAction(draining, "stop")).toBe(false);
  expect(allowAction(idle, "stop")).toBe(true);
  expect(allowAction({ ...idle, reservedSlots: 1 }, "stop")).toBe(false);
  expect(allowAction({ ...idle, reservedSlots: undefined }, "stop")).toBe(true);
  expect(allowAction({ ...draining, reservedSlots: undefined }, "stop")).toBe(false);
  expect(allowAction({ ...idle, capabilities: 511 }, "stop")).toBe(false);
  expect(allowAction({ ...ready, state: "recovering" }, "drain")).toBe(false);
});

test("rechecks the selected node and boot generation after the prompt", () => {
  for (const change of [
    { profile: "elsewhere" },
    { generation: "9007199254740992" },
    { activeJobs: 2 },
    { reservedSlots: 2 },
  ]) {
    expect(sameTarget(idle, { state: "online", status: { ...idle, ...change } }, "stop")).toBe(
      false,
    );
  }
  expect(sameTarget(idle, { state: "unavailable" }, "stop")).toBe(false);
  expect(sameTarget(idle, { state: "online", status: { ...idle, cursor: "2" } }, "stop")).toBe(
    true,
  );
});

test("tray and notifications contain no profile details", () => {
  const online = { state: "online", status: ready } as const;
  expect(statusLabel(online)).toContain("1 job");
  expect(statusLabel(online)).toContain("0 reserved slots");
  expect(statusLabel({ ...online, status: { ...ready, activeJobs: 0, reservedSlots: 2 } }))
    .toContain("0 jobs · 2 reserved slots");
  expect(statusLabel({ ...online, status: { ...ready, reservedSlots: undefined } }))
    .toContain("1 total (jobs + reserved slots)");
  expect(statusLabel(online)).not.toContain(ready.profile);
  expect(notice(online, online)).toBeUndefined();
  expect(notice(online, { state: "online", status: draining })).toContain("draining");
  expect(notice(online, { state: "timeout" })).toContain("Lost");
  expect(notice({ state: "timeout" }, online)).toContain("Reconnected");
  expect(notice({ state: "connecting" }, online)).toBeUndefined();
});
