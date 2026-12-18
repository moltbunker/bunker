import { fromBinary, toBinary } from "@bufbuild/protobuf";
import type { AvailabilityRole, AvailabilityView } from "../bridge";
import {
  type Availability,
  AvailabilitySchema,
  Availability_Window as Window,
  Control,
  StandbyStatus_Stage as Stage,
} from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const availabilityMethod = `/${Control.typeName}/${Control.method.getAvailability.name}`;
export const maxAvailabilityReply = 512;
const lastMS = 253_402_300_799_999n;
const windows = [undefined, "eligible", "cutoff", "expired", "clock_lost", "before_start"] as const;
const stages = [
  undefined,
  "fetching",
  "waiting_sources",
  "waiting_capacity",
  "retained",
  "published",
  "unavailable",
] as const;
const outcomes = [
  undefined,
  "answered",
  "missing",
  "unavailable",
  "canceled",
  "deadline",
  "denied",
] as const;
const members = ["A", "B", "C", "D"];

function check(valid: unknown): asserts valid {
  if (!valid) throw new ControlError("incompatible");
}

function mask(bits: number) {
  return members.filter((_, i) => (bits & (1 << i)) !== 0).join("");
}

function pin(bytes: Uint8Array) {
  check(bytes.length === 32 && bytes.some(Boolean));
  return Buffer.from(bytes).toString("hex");
}

// Mirror the daemon's signed member order and uncertainty checks. This
// observation describes the two daemon clock readings, never a routing grant.
function windowAt(a: Availability) {
  const { issuedMs: start, expiresMs: end, handoverMs: h, clockErrorMs: e } = a;
  check(
    start > 0n &&
      end <= lastMS &&
      e >= 0n &&
      e <= 86_400_000n &&
      end - start > 2n * e &&
      a.cutoffMs === end - e &&
      (e === 0n) === (h === 0n) &&
      (!h || (h > start && h < end)),
  );
  const [lo, hi] =
    a.observedMs < a.estimateMs ? [a.observedMs, a.estimateMs] : [a.estimateMs, a.observedMs];
  if (a.window === Window.CLOCK_LOST) {
    check(!lo && !hi && !a.eligible);
    return;
  }
  check(lo > 0n && hi <= lastMS && hi - lo <= e && hi - lo <= 500n);
  const expected =
    lo - e >= end
      ? Window.EXPIRED
      : hi + e >= end
        ? Window.CUTOFF
        : lo - e < start
          ? Window.BEFORE_START
          : Window.ELIGIBLE;
  const eligible =
    expected === Window.ELIGIBLE ? 6 | (!h || hi + e < h ? 1 : 0) | (h && lo - e >= h ? 8 : 0) : 0;
  check(a.window === expected && a.eligible === eligible);
}

function readerView(a: Availability) {
  check(a.reader && !a.standby);
  const { seeds, last, quarantined, deferred } = a.reader;
  const schedule = a.handoverMs ? 15 : 7;
  // A verified conflict can outlive an invitation. A temporary delay applies
  // only to a currently invited provider that remains a possible fallback.
  check(
    seeds > 0 &&
      seeds <= schedule &&
      quarantined <= schedule &&
      !(deferred & ~seeds) &&
      !(deferred & quarantined),
  );
  const reader = {
    role: "reader",
    seeds: mask(seeds),
    eligibleSeeds: mask(seeds & a.eligible),
    quarantined: mask(quarantined),
    deferred: mask(deferred),
  } as const;
  if (!last) return reader;
  const { completedMs: at, lookups, queries, directory, responder } = last;
  const outcome = outcomes[last.outcome];
  const lo = at - a.clockErrorMs;
  const hi = at + a.clockErrorMs;
  check(
    outcome &&
      at >= 0n &&
      at <= lastMS &&
      (!a.observedMs || (at && at <= a.observedMs)) &&
      !((lookups | queries) & ~seeds) &&
      (!at || !((lookups | queries) & 8) || lo >= a.handoverMs) &&
      directory <= 4 &&
      responder <= 4 &&
      (directory ? lookups & (1 << (directory - 1)) : !queries) &&
      (!responder || queries & (1 << (responder - 1))),
  );
  if (outcome === "answered" || outcome === "missing") {
    check(
      responder &&
        lo >= a.issuedMs &&
        hi < a.expiresMs &&
        (responder !== 1 || !a.handoverMs || hi < a.handoverMs) &&
        (responder !== 4 || lo >= a.handoverMs),
    );
  } else check(!responder);
  return {
    ...reader,
    last: {
      completedMS: Number(at),
      outcome,
      lookups: mask(lookups),
      queries: mask(queries),
      directory: members[directory - 1] ?? "",
      responder: members[responder - 1] ?? "",
    },
  };
}

function standbyView(a: Availability) {
  check(a.standby && !a.reader);
  const { sources, exhausted, verifiedMs: at, stage: code } = a.standby;
  const stage = stages[code];
  check(
    stage &&
      a.handoverMs &&
      a.expiresMs - a.handoverMs > 2n * a.clockErrorMs &&
      !(sources & ~6) &&
      at >= 0n &&
      (!a.observedMs || at <= a.observedMs) &&
      (!at || (at - a.clockErrorMs >= a.issuedMs && at < a.cutoffMs)) &&
      (!exhausted || (sources && !at)) &&
      (code === Stage.UNAVAILABLE || a.window === Window.ELIGIBLE),
  );
  if (code === Stage.FETCHING) check(!at && !exhausted);
  if (code === Stage.WAITING_SOURCES) check(exhausted);
  if (code === Stage.WAITING_CAPACITY) check(!exhausted);
  if (code === Stage.RETAINED) check(at);
  if (code === Stage.PUBLISHED) check(at - a.clockErrorMs >= a.handoverMs && a.eligible & 8);
  return {
    role: "standby" as const,
    stage,
    sources: mask(sources),
    exhausted,
    verifiedMS: Number(at),
  };
}

export function decodeAvailability(
  bytes: Buffer,
  profile: string,
  generation: bigint,
  requestId: string,
  role: AvailabilityRole,
): Extract<AvailabilityView, { ok: true }> {
  try {
    check(bytes.length && bytes.length <= maxAvailabilityReply);
    const a = fromBinary(AvailabilitySchema, bytes, {
      readUnknownFields: false,
    });
    check(
      bytes.equals(toBinary(AvailabilitySchema, a)) &&
        generation &&
        a.generation === generation &&
        /^[0-9a-f]{32}$/.test(requestId) &&
        a.requestId === requestId,
    );
    const release = pin(a.releaseSha256);
    const activation = pin(a.activationSha256);
    const window = windows[a.window];
    check(release !== activation && window);
    windowAt(a);
    return {
      ok: true,
      profile,
      generation: String(generation),
      release,
      activation,
      window,
      observedMS: Number(a.observedMs),
      handoverMS: Number(a.handoverMs),
      cutoffMS: Number(a.cutoffMs),
      expiresMS: Number(a.expiresMs),
      eligible: mask(a.eligible),
      ...(role === "standby" ? standbyView(a) : readerView(a)),
    };
  } catch {
    throw new ControlError("incompatible");
  }
}
