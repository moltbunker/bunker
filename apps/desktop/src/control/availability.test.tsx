import { create, toBinary } from "@bufbuild/protobuf";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { AvailabilityRecord } from "../availability";
import { AvailabilitySchema } from "../generated/bunker/control/v1/control_pb";
import { availabilityMethod, decodeAvailability } from "./availability";
import { Frames } from "./grpc";

const requestId = "a".repeat(32);
const generation = 9_007_199_254_740_993n;
const base = {
  requestId,
  generation,
  releaseSha256: Buffer.alloc(32, 1),
  activationSha256: Buffer.alloc(32, 2),
  observedMs: 2000n,
  estimateMs: 1998n,
  issuedMs: 100n,
  handoverMs: 1500n,
  expiresMs: 3000n,
  clockErrorMs: 10n,
  cutoffMs: 2990n,
  eligible: 14,
  window: 1,
};
const standby = { stage: 5, verifiedMs: 1985n };
const last = {
  completedMs: 1990n,
  lookups: 8,
  queries: 8,
  directory: 4,
  responder: 4,
  outcome: 1,
};
const reader = { seeds: 8, last };
type Input = Parameters<typeof create<typeof AvailabilitySchema>>[1];
function encode(change: Input) {
  return Buffer.from(
    toBinary(AvailabilitySchema, create(AvailabilitySchema, { ...base, ...change })),
  );
}
const decode = (raw: Buffer, role: "reader" | "standby" = "standby") =>
  decodeAvailability(raw, "lab", generation, requestId, role);

test("only the exact availability method admits the larger read frame", () => {
  const raw = encode({ reader });
  const header = Buffer.alloc(5);
  header.writeUInt32BE(raw.length, 1);
  const bytes = Buffer.concat([header, raw]);
  expect([...new Frames(availabilityMethod).read(bytes)]).toEqual([raw]);
  expect(() => [...new Frames(availabilityMethod + "Extra").read(bytes)]).toThrow("incompatible");
  header.writeUInt32BE(513, 1);
  expect(() => [...new Frames(availabilityMethod).read(header)]).toThrow("incompatible");
});

test("show verified history separately from the cutoff, clock loss and schedule", () => {
  const view = decode(encode({ standby }));
  expect(view).toMatchObject({
    role: "standby",
    stage: "published",
    verifiedMS: 1985,
    eligible: "BCD",
  });
  expect(renderToStaticMarkup(<AvailabilityRecord view={view} />)).toContain("Route published");
  const expired = decode(
    encode({
      reader,
      observedMs: 3010n,
      estimateMs: 3011n,
      window: 3,
      eligible: 0,
    }),
    "reader",
  );
  expect(expired).toMatchObject({
    eligible: "",
    eligibleSeeds: "",
    last: { responder: "D", outcome: "answered" },
  });
  const html = renderToStaticMarkup(<AvailabilityRecord view={expired} />);
  expect(html).toContain("Lease expired");
  expect(html).toContain("Answered");
  expect(html).not.toContain("reader-routes");
  expect(
    decode(
      encode({
        reader,
        observedMs: 0n,
        estimateMs: 0n,
        window: 4,
        eligible: 0,
      }),
      "reader",
    ).window,
  ).toBe("clock_lost");
  expect(
    decode(
      encode({
        reader,
        observedMs: 2990n,
        estimateMs: 2989n,
        window: 2,
        eligible: 0,
      }),
      "reader",
    ).window,
  ).toBe("cutoff");
  expect(
    decode(
      encode({
        reader: { seeds: 15 },
        observedMs: 1500n,
        estimateMs: 1502n,
        eligible: 6,
      }),
      "reader",
    ).eligible,
  ).toBe("BC");
});

test("show reader exclusions and fallback order separately from signed eligibility", () => {
  const view = decode(
    encode({ reader: { seeds: 14, quarantined: 9, deferred: 2, last } }),
    "reader",
  );
  expect(view).toMatchObject({
    eligible: "BCD",
    eligibleSeeds: "BCD",
    quarantined: "AD",
    deferred: "B",
    last: { responder: "D" },
  });
  const html = renderToStaticMarkup(<AvailabilityRecord view={view} />);
  expect(html).toContain("A · D");
  expect(html).toContain("conflicting signed lease receipts");
  expect(html).toContain("tries these providers last");
  const deferred = decode(encode({ reader: { seeds: 9, deferred: 1 } }), "reader");
  expect(deferred).toMatchObject({ eligibleSeeds: "D", deferred: "A" });
  const onlyDelay = renderToStaticMarkup(<AvailabilityRecord view={deferred} />);
  expect(onlyDelay).toContain("Deferred");
  expect(onlyDelay).not.toContain("Quarantined");
});

test("reject route changes outside the schedule, deferred strangers and conflicting masks", () => {
  const fixed = { handoverMs: 0n, clockErrorMs: 0n, cutoffMs: 3000n, estimateMs: 2000n, eligible: 7 };
  expect(decode(encode({ ...fixed, reader: { seeds: 2, quarantined: 5 } }), "reader"))
    .toMatchObject({ quarantined: "AC", deferred: "" });
  for (const change of [
    { ...fixed, reader: { seeds: 2, quarantined: 8 } },
    { reader: { seeds: 8, quarantined: 16 } },
    { reader: { seeds: 8, deferred: 4 } },
    { reader: { seeds: 8, deferred: 0x80000000 } },
    { reader: { seeds: 15, deferred: 3, quarantined: 6 } },
  ]) {
    expect(() => decode(encode(change), "reader")).toThrow("incompatible");
  }
});

test("reject noncanonical, unbound, cross-role or inconsistent evidence", () => {
  const raw = encode({ standby });
  for (const bad of [
    Buffer.concat([raw, Buffer.from([128, 1, 1])]),
    Buffer.alloc(513),
    raw.subarray(0, -1),
    ...[
      { reader },
      { standby, reader },
      { standby, generation: 1n },
      { standby, requestId: "c".repeat(32) },
      { standby, eligible: 7 },
      { standby, estimateMs: 2011n },
      { standby, activationSha256: base.releaseSha256 },
      { standby: { ...standby, verifiedMs: 1500n } },
      { standby: { ...standby, exhausted: true } },
      { standby: { stage: 2, sources: 6 } },
      { standby: { stage: 7 } },
      { standby, window: 3, eligible: 0 },
    ].map(encode),
  ])
    expect(() => decode(bad)).toThrow("incompatible");
  for (const change of [
    { queries: 2 },
    { directory: 1 },
    { outcome: 3 },
    { completedMs: 1501n },
    { responder: 0 },
  ]) {
    expect(() =>
      decode(encode({ reader: { seeds: 8, last: { ...last, ...change } } }), "reader"),
    ).toThrow("incompatible");
  }
});
