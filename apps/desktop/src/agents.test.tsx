import { create, toBinary } from "@bufbuild/protobuf";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { AgentReport, Agents, observeAgents, securityAlerts } from "./agents";
import { decodeReview } from "./control/review";
import { NodeReviewSchema } from "./generated/bunker/control/v1/control_pb";

const profile = "lab",
  generation = 9007199254740993n;
const grant = { binding: "email-send", state: "current", expires: 2_000_000_000n };
const release = {
  network: "test",
  agent: new Uint8Array(32).fill(1),
  digest: new Uint8Array(32).fill(2),
  generation: 2n,
  kind: "revoked",
};
function wire(changes = {}) {
  return Buffer.from(
    toBinary(
      NodeReviewSchema,
      create(NodeReviewSchema, {
        profile,
        generation,
        pending: 1,
        queued: 1,
        agents: 1,
        grants: [grant],
        releases: [release],
        ...changes,
      }),
    ),
  );
}
function decode(raw: Buffer) {
  return decodeReview(raw, profile, generation);
}
test("review rejects noncanonical, impossible, stale or oversized metadata", () => {
  expect(decode(wire())).toMatchObject({
    agents: 1,
    generation: String(generation),
    pending: 1,
    queued: 1,
  });
  for (const change of [
    { profile: "another" },
    { generation: 1n },
    { rejected: 1n },
    { connections: 1 },
    { strikes: 1 },
    { paperEnabled: true, quarantined: 256, strikes: 1 },
    { pending: 256 },
    { grants: [] },
    { grants: [grant, grant] },
    { grants: [{ ...grant, state: "future" }] },
    { grants: [{ ...grant, binding: "model-complete" }] },
    { grants: [{ ...grant, expires: 0n }] },
    { agents: 0 },
    { releases: Array(17).fill(release) },
    { releases: [{ ...release, kind: "unknown" }] },
    { releases: [{ ...release, agent: new Uint8Array(32) }] },
    { releases: [{ ...release, network: "bad/path" }] },
  ])
    expect(() => decode(wire(change))).toThrow();
  for (const bytes of [
    Buffer.concat([wire(), Buffer.from([16, 1])]),
    Buffer.concat([wire(), Buffer.from([136, 1, 1])]),
    Buffer.alloc(4097),
  ])
    expect(() => decode(bytes)).toThrow();
});
test("worker quarantine, declined peers and uncertain deliveries surface actionable alerts", () => {
  const view = decode(
    wire({
      networkEnabled: true,
      connections: 2,
      rejected: 1n,
      paperEnabled: true,
      strikes: 1,
      quarantined: 1,
      uncertain: 1,
    }),
  );
  const text = renderToStaticMarkup(<AgentReport view={view} />);
  for (const phrase of [
    "2 connected",
    "1 quarantined",
    "Recover the signed receipt",
    "Do not resend",
    "awaiting owner approval",
    "revoked",
    "Check its history",
  ])
    expect(text).toContain(phrase);
  const newer = {
    ...release,
    kind: "approved",
    generation: 3n,
    digest: new Uint8Array(32).fill(3),
  };
  expect(securityAlerts(decode(wire({ releases: [newer, release] }))).join()).not.toContain(
    "revoked",
  );
});
test("denied role and empty history never imply verification of a release", () => {
  const client = { getNodeReview: vi.fn(), onReadInvalidated: vi.fn() };
  expect(
    renderToStaticMarkup(<Agents client={client} connection={{ state: "denied" }} />),
  ).toContain("--desktop-review");
  expect(client.getNodeReview).not.toHaveBeenCalled();
  const empty = decode(wire({ grants: [], pending: 0, queued: 0, agents: 0, releases: [] }));
  const html = renderToStaticMarkup(<AgentReport view={empty} />);
  expect(html).toContain("No public release decisions");
  expect(html).toContain("No owner workflow");
  expect(html).not.toContain("Needs attention");
});
test("a live grant is discarded at signed expiry and hidden tabs perform no read", async () => {
  vi.useFakeTimers();
  vi.setSystemTime(1_999_999_998_000);
  const publish = vi.fn();
  const getNodeReview = vi.fn().mockResolvedValue(decode(wire()));
  let visible = true;
  const observer = observeAgents(
    { getNodeReview, onReadInvalidated: () => () => {} },
    { profile, generation: String(generation) },
    publish,
    new EventTarget(),
    () => visible,
  );
  try {
    await vi.advanceTimersByTimeAsync(10);
    expect(publish).toHaveBeenLastCalledWith(expect.objectContaining({ ok: true }));
    visible = false;
    await vi.advanceTimersByTimeAsync(2000);
    expect(publish).toHaveBeenLastCalledWith({ ok: false, error: "stale" });
    expect(getNodeReview).toHaveBeenCalledTimes(1);
  } finally {
    observer.close();
    vi.useRealTimers();
  }
});
