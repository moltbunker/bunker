import { createHmac, randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import { type ClientHttp2Session, connect } from "node:http2";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { NodeStatus } from "@bunker/schemas";
import { beforeEach, expect, test, vi } from "vitest";
import {
  ChallengeRequestSchema,
  ChallengeResponseSchema,
  type Deployment,
  DeploymentSchema,
  LaunchSnapshotRequestSchema,
  LaunchSnapshotSchema,
} from "../generated/bunker/control/v1/control_pb";
import { getLaunch } from "./client";
import { ControlError, readCredential } from "./endpoint";
import { unary } from "./grpc";
import { decodeLaunch, launchMethod } from "./launch";

const requestId = "a".repeat(32);
const generation = 9007199254740993n;
const now = 1_800_000_000_000;
const pending = {
  deploymentId: `dep-${"b".repeat(32)}`,
  planSha256: Buffer.alloc(32, 1),
  phase: "pending",
  revision: generation,
};
const prepared = {
  releaseSha256: Buffer.alloc(32, 2),
  selectionSha256: Buffer.alloc(32, 3),
  activationSha256: Buffer.alloc(32, 4),
};
const committed = { ...prepared, approvalSha256: Buffer.alloc(32, 5) };
const claims = { ready: 2, retainedRemote: 2, validUntilMs: BigInt(now + 15_000) };
const handover = {
  handoverMs: claims.validUntilMs + 40n,
  scheduleExpiresMs: claims.validUntilMs + 121n,
  clockErrorMs: 40n,
};
const view = {
  ok: true,
  profile: "lab",
  generation: String(generation),
  deployment: pending.deploymentId,
  plan: "01".repeat(32),
  ready: 0,
  retained: 0,
};
const pins = { release: "02".repeat(32), selection: "03".repeat(32), activation: "04".repeat(32) };

function frame(fields: Partial<Omit<Deployment, "$typeName" | "$unknown">>, id = requestId) {
  const deployment = create(DeploymentSchema, { ...pending, ...fields });
  const reply = create(LaunchSnapshotSchema, { requestId: id, generation, deployment });
  return Buffer.from(toBinary(LaunchSnapshotSchema, reply));
}
const decode = (raw: Buffer, time = now) => decodeLaunch(raw, "lab", generation, requestId, time);

test("projects only the pending intent, prepared schedule or committed decision", () => {
  expect(decode(frame({}))).toStrictEqual({ ...view, state: "pending" });
  expect(decode(frame(prepared))).toStrictEqual({ ...view, ...pins, state: "prepared" });
  const decision = { ...view, ...pins, state: "committed", approval: "05".repeat(32) };
  expect(decode(frame(committed))).toStrictEqual(decision);
  for (const ready of [2, 3]) {
    const raw = frame({ ...committed, ...claims, ready });
    expect(decode(raw)).toStrictEqual({
      ...decision,
      ready,
      retained: 2,
      validUntilMS: now + 15_000,
    });
    expect(decode(raw, now + 15_000)).toStrictEqual(decision);
    expect(decode(raw, now + 15_001)).toStrictEqual(decision);
  }
  expect(decode(frame({ ...prepared, ...claims }))).toStrictEqual({
    ...view,
    ...pins,
    state: "prepared",
    ready: 2,
    retained: 2,
    validUntilMS: now + 15_000,
  });
});

test("projects exact v2 schedule times across preparation, commit and evidence expiry", () => {
  const schedule = {
    handoverMS: String(now + 15_040),
    scheduleExpiresMS: String(now + 15_121),
    clockErrorMS: "40",
  };
  for (const [fields, decision] of [
    [prepared, { state: "prepared" }],
    [committed, { state: "committed", approval: "05".repeat(32) }],
  ] as const) {
    const stored = { ...view, ...pins, ...decision, schedule };
    const raw = frame({ ...fields, ...handover, ...claims });
    expect(decode(raw)).toStrictEqual({
      ...stored,
      ready: 2,
      retained: 2,
      validUntilMS: now + 15_000,
    });
    expect(decode(raw, now + 15_000)).toStrictEqual(stored);
    expect(decode(frame({ ...fields, ...handover }))).toStrictEqual(stored);
  }
  const max = {
    handoverMs: 1n,
    scheduleExpiresMs: 253_402_300_799_999n,
    clockErrorMs: 86_400_000n,
  };
  expect(decode(frame({ ...prepared, ...max })).schedule).toStrictEqual({
    handoverMS: "1",
    scheduleExpiresMS: "253402300799999",
    clockErrorMS: "86400000",
  });
});

test("rejects incomplete or impossible schedules, even after the claims expire", () => {
  expect(() => decode(frame(handover))).toThrow("incompatible");
  for (const change of [
    { handoverMs: 0n },
    { handoverMs: -1n },
    { scheduleExpiresMs: 0n },
    { scheduleExpiresMs: -1n },
    { scheduleExpiresMs: 253_402_300_800_000n },
    { scheduleExpiresMs: 9223372036854775807n },
    { scheduleExpiresMs: handover.handoverMs - 1n },
    { scheduleExpiresMs: handover.handoverMs },
    { scheduleExpiresMs: handover.handoverMs + 80n },
    { clockErrorMs: -1n },
    { clockErrorMs: 0n },
    { clockErrorMs: 86_400_001n, scheduleExpiresMs: 253_402_300_799_999n },
  ]) {
    for (const state of [prepared, committed])
      expect(() => decode(frame({ ...state, ...handover, ...change }))).toThrow("incompatible");
  }
  const late = frame({
    ...committed,
    ...claims,
    ...handover,
    handoverMs: handover.handoverMs - 1n,
  });
  expect(() => decode(late)).toThrow("incompatible");
  expect(() => decode(late, now + 15_000)).toThrow("incompatible");
});

test("rejects foreign, truncated, oversized, duplicate and unknown fields including nested ones", () => {
  const raw = frame({});
  const head = toBinary(
    LaunchSnapshotSchema,
    create(LaunchSnapshotSchema, { requestId, generation }),
  );
  const extra = Buffer.from([0x78, 1]);
  // Pending deployment length occupies one byte. Extend it to include the extra field.
  const nested = Buffer.concat([raw, extra]);
  nested[head.length + 1] = raw.length - head.length - 2 + extra.length;
  for (const bytes of [
    Buffer.alloc(0),
    Buffer.alloc(513),
    Buffer.from(head),
    raw.subarray(0, -1),
    frame({}, "c".repeat(32)),
    Buffer.concat([head, raw]),
    Buffer.concat([raw, extra]),
    nested,
    Buffer.concat([raw.subarray(0, 1), Buffer.from([0xa0, 0]), raw.subarray(2)]),
  ])
    expect(() => decode(bytes)).toThrow("incompatible");
  expect(() => decodeLaunch(raw, "lab", generation + 1n, requestId)).toThrow("incompatible");
});

test("requires a pending deployment and distinct nonzero commitments in complete groups", () => {
  for (const fields of [
    { deploymentId: "dep-invalid" },
    { deploymentId: pending.deploymentId.toUpperCase() },
    { revision: 0n },
    { phase: "cancelled" },
    { phase: "ready" },
    { selectionSha256: prepared.selectionSha256 },
    { approvalSha256: committed.approvalSha256 },
    { ...prepared, releaseSha256: undefined },
    { ...prepared, selectionSha256: undefined },
    { ...prepared, activationSha256: undefined },
    { ...prepared, selectionSha256: pending.planSha256 },
    { ...prepared, activationSha256: prepared.releaseSha256 },
    { ...committed, approvalSha256: prepared.selectionSha256 },
  ])
    expect(() => decode(frame(fields))).toThrow("incompatible");
  for (const field of ["planSha256", ...Object.keys(committed)]) {
    for (const value of [
      Buffer.alloc(0),
      Buffer.alloc(31, 1),
      Buffer.alloc(32),
      Buffer.alloc(33, 1),
    ])
      expect(() => decode(frame({ ...committed, [field]: value }))).toThrow("incompatible");
  }
});

test("rejects partial, impossible or overlong claims even if expired", () => {
  for (const fields of [
    claims,
    { ...prepared, validUntilMs: claims.validUntilMs },
    { ...prepared, ...claims, validUntilMs: claims.validUntilMs + 1n },
    { ...committed, ...claims, validUntilMs: 9223372036854775807n },
    { ...prepared, ...claims, validUntilMs: -1n },
    { ...prepared, ...claims, validUntilMs: 0n },
    { ...prepared, ...claims, ready: 1, validUntilMs: 1n },
    { ...prepared, ...claims, ready: 4 },
    { ...prepared, ...claims, retainedRemote: 1 },
    { ...committed, ...claims, retainedRemote: 3 },
  ])
    expect(() => decode(frame(fields))).toThrow("incompatible");
});

// Keep the socket and credential synthetic while exercising signed requests.
vi.mock("node:http2", () => ({ connect: vi.fn() }));
vi.mock("./endpoint", async (original) => ({
  ...(await original<typeof import("./endpoint")>()),
  endpoint: () => ({ profile: "lab", dir: "test", socket: "" }),
  readCredential: vi.fn(),
}));
vi.mock("./grpc", () => ({ unary: vi.fn() }));

const status: NodeStatus = {
  profile: "lab",
  generation: String(generation),
  cursor: "1",
  state: "ready",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(connect).mockReturnValue(
    Object.assign(new EventEmitter(), { destroy() {} }) as unknown as ClientHttp2Session,
  );
});

function challenge(boot = generation) {
  const key = randomBytes(32);
  const copy = Buffer.from(key);
  vi.mocked(readCredential).mockReturnValue(copy);
  const nonce = randomBytes(32);
  function sign(domain: string, ...parts: Uint8Array[]) {
    const h = createHmac("sha256", key).update(domain);
    for (const part of parts) {
      const size = Buffer.alloc(4);
      size.writeUInt32BE(part.length);
      h.update(size).update(part);
    }
    return h.digest();
  }
  let proof: Uint8Array;
  vi.mocked(unary).mockImplementationOnce(async (_session, path, input) => {
    expect(path).toBe("/bunker.control.v1.Control/Challenge");
    expect(fromBinary(ChallengeRequestSchema, input).clientId).toBe("desktop");
    const reply = create(ChallengeResponseSchema, {
      generation: boot,
      nonce,
      expiresAtUnix: BigInt(Math.floor(Date.now() / 1000) + 10),
    });
    proof = sign("bunker/control/challenge/v1", input, toBinary(ChallengeResponseSchema, reply));
    reply.serverProof = proof;
    return Buffer.from(toBinary(ChallengeResponseSchema, reply));
  });
  return {
    copy,
    nonce,
    requestProof: (raw: Uint8Array) =>
      sign("bunker/control/request/v1", Buffer.from(launchMethod), proof, raw),
  };
}

test("uses a single desktop proof binding this method, boot and fresh request", async () => {
  const { copy, nonce, requestProof } = challenge();
  vi.mocked(unary).mockImplementationOnce(async (_session, path, input) => {
    expect(path).toBe(launchMethod);
    const req = fromBinary(LaunchSnapshotRequestSchema, input);
    if (!req.header) throw new Error("Missing header");
    expect(req.generation).toBe(generation);
    expect(req.header.profile).toBe(status.profile);
    expect(Buffer.from(req.header.nonce)).toEqual(nonce);
    const proof = req.header.proof;
    req.header.proof = new Uint8Array();
    expect(Buffer.from(proof)).toEqual(requestProof(toBinary(LaunchSnapshotRequestSchema, req)));
    return frame(prepared, req.header.requestId);
  });
  expect(await getLaunch("test", status, AbortSignal.timeout(1000))).toEqual({
    ...view,
    ...pins,
    state: "prepared",
  });
  expect(readCredential).toHaveBeenCalledExactlyOnceWith("test", "desktop");
  expect(copy).toEqual(Buffer.alloc(32));
  expect(unary).toHaveBeenCalledTimes(2);
});

test("fails closed on cancellation, wrong role, profile or boot and disabled disclosure", async () => {
  const read = (change: Partial<NodeStatus> = {}, signal = AbortSignal.timeout(1000)) =>
    getLaunch("test", { ...status, ...change }, signal);
  const stale = { ok: false, error: "stale" };
  const denied = { ok: false, error: "denied" };
  expect(await read({}, AbortSignal.abort())).toEqual(stale);
  expect(await read({ capabilities: 511 })).toEqual(denied);
  expect(await read({ profile: "other" })).toEqual(stale);
  expect(unary).not.toHaveBeenCalled();
  challenge(generation + 1n);
  expect(await read()).toEqual(stale);
  expect(unary).toHaveBeenCalledOnce();
  challenge();
  vi.mocked(unary).mockRejectedValueOnce(new ControlError("denied"));
  expect(await read()).toEqual(denied);
  expect(unary).toHaveBeenCalledTimes(3);
  expect(readCredential).toHaveBeenLastCalledWith("test", "desktop");
});
