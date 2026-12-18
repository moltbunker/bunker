import { readFileSync } from "node:fs";
import { type NodeStatus, parsePlanDraft } from "@bunker/schemas";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { approvalExpiry, signingFields } from "./approval-request";
import type { DesktopBridge, PlanPreview } from "./bridge";
import { PlanReview, updateReview } from "./plan-review";

const ready: NodeStatus = {
  profile: "lab",
  generation: "7",
  state: "ready",
  cursor: "42",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};
const reply: PlanPreview = {
  ok: true,
  profile: ready.profile,
  generation: ready.generation,
  plan: parsePlanDraft(
    readFileSync(new URL("../../../tests/fixtures/plan.json", import.meta.url), "utf8"),
  ),
  plan_sha256: "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f",
};

test("owner handoff uses only public signer arguments and the normalized plan", () => {
  const start = { wall: 1_800_000_000_999, elapsed: 10 };
  const expiry = approvalExpiry(start, { wall: start.wall + 10, elapsed: 20 });
  expect(expiry).toBe(1800000300);
  if (!expiry || !reply.ok) throw new Error("Missing review");
  const handoff = signingFields(reply, expiry);
  expect(handoff.arguments).toBe(`research ${reply.plan_sha256} 1800000300`);
  expect(parsePlanDraft(handoff.form)).toEqual(reply.plan);
  expect(Object.keys(handoff)).toEqual(["form", "arguments"]);
  expect(approvalExpiry(start, { ...start, wall: expiry * 1000 })).toBeUndefined();
  expect(approvalExpiry(start, { ...start, elapsed: 299_011 })).toBeUndefined();
  expect(approvalExpiry(start, { ...start, wall: start.wall - 1 })).toBeUndefined();
  expect(approvalExpiry(start, { ...start, elapsed: 9 })).toBeUndefined();
  expect(updateReview({ phase: "idle", result: reply }, "expire")).toEqual({
    phase: "idle",
    result: { ok: false, error: "stale" },
  });
  expect(updateReview({ phase: "checking" }, "expire")).toEqual({ phase: "checking" });
});

test("editing or changing sessions keeps the slot until the old RPC finishes", () => {
  for (const late of [reply, { ok: false, error: "timeout" }] as const) {
    const started = updateReview({ phase: "idle" }, "start");
    const edited = updateReview(started, "invalidate");
    expect(edited.phase).toBe("waiting");
    const editedAgain = updateReview(edited, "invalidate");
    expect(updateReview(editedAgain, "start")).toEqual({ phase: "waiting" });
    const finished = updateReview(editedAgain, late);
    expect(finished).toEqual({ phase: "idle" });
    const retry = updateReview(finished, "start");
    const fresh = updateReview(retry, reply);
    expect(fresh).toEqual({ phase: "idle", result: reply });
    expect(updateReview(fresh, "invalidate")).toEqual({ phase: "idle" });
  }
});

test.each(["draining", "recovering", "degraded"] as const)(
  "announces unavailable previews while %s and keeps the editor enabled",
  (state) => {
    function unexpected(): never {
      throw new Error("Rendering should not invoke IPC");
    }
    const client: DesktopBridge = {
      openDeveloperFile: unexpected,
      queryLocalPaper: async () => ({ ok: false, error: "denied" }),
      platform: "darwin",
      getStatus: unexpected,
      getAvailability: unexpected,
      getLaunch: unexpected,
      getProviderStatus: unexpected,
      getNodeReview: unexpected,
      onReadInvalidated: unexpected,
      previewPlan: unexpected,
    };
    const html = renderToStaticMarkup(
      <PlanReview client={client} connection={{ state: "online", status: { ...ready, state } }} />,
    );
    expect(html).toMatch(/<button id="review-plan"[^>]*disabled/);
    expect(html).toContain('aria-describedby="plan-hint plan-error"');
    expect(html).toContain('id="plan-error" role="alert"');
    expect(html).toContain("needs a ready local node");
    expect(html).not.toMatch(/<textarea[^>]*disabled/);
  },
);
