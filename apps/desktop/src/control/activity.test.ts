import { createHmac, randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import { type ClientHttp2Session, connect } from "node:http2";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { expect, test, vi } from "vitest";
import {
  ActivitySchema,
  ChallengeResponseSchema,
  StatusSchema,
  WatchRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { getStatus, monitor, watchStatus } from "./client";
import { readCredential } from "./endpoint";

// In-memory HTTP/2 frames exercise negotiation and the actual challenge
// proofs. The separate control integration uses the real private socket.
vi.mock("node:http2", () => ({ connect: vi.fn() }));
vi.mock("./endpoint", async (original) => ({
  ...(await original<typeof import("./endpoint")>()),
  endpoint: () => ({ profile: "lab", dir: "test", socket: "" }),
  readCredential: vi.fn(),
}));

const state = create(StatusSchema, {
  major: 1, profile: "lab", generation: 3n, cursor: 9n, state: 2, activeJobs: 3, capabilities: 15,
});
const legacy = toBinary(StatusSchema, state);
const activity = toBinary(ActivitySchema, create(ActivitySchema, { status: state, reservedSlots: 2 }));
const previous: NodeStatus = {
  profile: "lab", generation: "3", cursor: "8", activeJobs: 1, connectedPeers: 0,
  capabilities: 15, state: "ready",
};

type Reply = { code: string; payload?: Uint8Array; extra?: Uint8Array[]; headersOnly?: boolean };

function fixture(
  answer: (method: string) => Reply,
  resume = previous,
  generation = () => state.generation,
) {
  const methods: string[] = [];
  const key = randomBytes(32);
  vi.mocked(readCredential).mockImplementation(() => Buffer.from(key));

  function sign(domain: string, ...parts: Uint8Array[]) {
    const mac = createHmac("sha256", key).update(domain);
    for (const part of parts) {
      const length = Buffer.alloc(4);
      length.writeUInt32BE(part.length);
      mac.update(length).update(part);
    }
    return mac.digest();
  }
  let proof: Uint8Array | undefined;
  function response(path: string, request: Buffer): Reply {
    const name = path.slice(path.lastIndexOf("/") + 1);
    methods.push(name);
    if (name === "Challenge") {
      const challenge = create(ChallengeResponseSchema, {
        nonce: randomBytes(32),
        generation: generation(),
        expiresAtUnix: BigInt(Math.floor(Date.now() / 1000) + 10),
      });
      proof = sign("bunker/control/challenge/v1", request, toBinary(ChallengeResponseSchema, challenge));
      challenge.serverProof = proof;
      return { code: "0", payload: toBinary(ChallengeResponseSchema, challenge) };
    }
    // Both requests share Header at field 1. Unary requests have no cursor.
    const parsed = fromBinary(WatchRequestSchema, request);
    if (!proof || !parsed.header) throw new Error("Missing challenge");
    const supplied = parsed.header.proof;
    parsed.header.proof = new Uint8Array();
    const expected = sign("bunker/control/request/v1", Buffer.from(path), proof, toBinary(WatchRequestSchema, parsed));
    proof = undefined;
    expect(Buffer.from(supplied)).toEqual(expected);
    if (name.startsWith("Watch")) {
      expect(parsed.generation).toBe(BigInt(resume.generation));
      expect(parsed.afterCursor).toBe(BigInt(resume.cursor));
    }
    return answer(name);
  }
  const session = Object.assign(new EventEmitter(), {
    destroy() {},
    request(headers: { ":path": string }) {
      const events = new EventEmitter();
      let reply: Reply;
      return Object.assign(events, {
        destroy() {},
        end(data: Buffer) {
          reply = response(headers[":path"], data.subarray(5));
        },
        async *[Symbol.asyncIterator]() {
          const status = { "grpc-status": reply.code };
          events.emit("response", {
            ":status": 200, "content-type": "application/grpc",
            ...(reply.headersOnly ? status : {}),
          });
          for (const payload of [reply.payload, ...(reply.extra ?? [])]) {
            if (!payload) continue;
            const frame = Buffer.alloc(5 + payload.length);
            frame.writeUInt32BE(payload.length, 1);
            frame.set(payload, 5);
            yield frame;
          }
          if (!reply.headersOnly) events.emit("trailers", status);
        },
      });
    },
  });
  vi.mocked(connect).mockReturnValue(session as unknown as ClientHttp2Session);
  return methods;
}

test("prefers activity and subtracts reserved slots only once", async () => {
  const methods = fixture(() => ({ code: "0", payload: activity }));
  const status = await getStatus("test", AbortSignal.timeout(1000));
  expect(status).toEqual({ ...previous, cursor: "9", activeJobs: 1, reservedSlots: 2 });
  expect(methods).toEqual(["Challenge", "GetActivity"]);
});

test("legacy status and watch each authenticate a new operation after UNIMPLEMENTED", async () => {
  const methods = fixture((method) => {
    if (method.endsWith("Activity")) return { code: "12", headersOnly: method === "GetActivity" };
    return { code: "0", payload: legacy };
  });
  const status = await getStatus("test", AbortSignal.timeout(1000));
  expect(status).toEqual({ ...previous, cursor: "9", activeJobs: 3 });
  expect(Object.hasOwn(status, "reservedSlots")).toBe(false);
  const updates: NodeStatus[] = [];
  const controller = new AbortController();
  await expect(watchStatus("test", previous, (value) => {
    updates.push(value);
    controller.abort();
  }, controller.signal)).rejects.toMatchObject({ state: "cancelled" });
  expect(updates).toEqual([status]);
  expect(methods).toEqual([
    "Challenge", "GetActivity", "Challenge", "GetStatus",
    "Challenge", "WatchActivity", "Challenge", "Watch",
  ]);
});

test("never tries the legacy unary RPC after data, denied access or transport errors", async () => {
  for (const reply of [
    { code: "12", payload: activity },
    { code: "12", payload: activity, headersOnly: true },
    { code: "0", payload: legacy },
    { code: "0" }, { code: "7" }, { code: "14" }, { code: "16" }, { code: "012" },
  ]) {
    const methods = fixture(() => reply);
    await expect(getStatus("test", AbortSignal.timeout(1000))).rejects.toThrow();
    expect(methods).toEqual(["Challenge", "GetActivity"]);
  }
});

test("UNIMPLEMENTED after the first activity event never restarts a watch", async () => {
  const methods = fixture(() => ({ code: "12", payload: activity }));
  const updates: NodeStatus[] = [];
  await expect(watchStatus("test", previous, (s) => updates.push(s), AbortSignal.timeout(1000)))
    .rejects.toMatchObject({ state: "incompatible" });
  expect(methods).toEqual(["Challenge", "WatchActivity"]);
  expect(updates).toEqual([{ ...previous, cursor: "9", reservedSlots: 2 }]);
});

function frame(cursor: bigint, generation = state.generation, reservedSlots = 2) {
  const status = create(StatusSchema, { ...state, cursor, generation });
  return toBinary(ActivitySchema, create(ActivitySchema, { status, reservedSlots }));
}

test("the first watch event must advance the authenticated resume position", async () => {
  const high = 9007199254740993n;
  for (const cursor of [high - 1n, high]) {
    const resume = { ...previous, cursor: String(high), reservedSlots: 2 };
    const methods = fixture(() => ({ code: "0", payload: frame(cursor) }), resume);
    const receive = vi.fn();
    await expect(watchStatus("test", resume, receive, AbortSignal.timeout(1000)))
      .rejects.toMatchObject({ state: "incompatible" });
    expect(receive).not.toHaveBeenCalled();
    expect(methods).toEqual(["Challenge", "WatchActivity"]);
  }
});

test("legacy fallback cannot reset the cursor or a stream's latest observation", async () => {
  const methods = fixture((method) => method === "WatchActivity"
    ? { code: "12" }
    : { code: "0", payload: toBinary(StatusSchema, create(StatusSchema, { ...state, cursor: 7n })) });
  const receive = vi.fn();
  await expect(watchStatus("test", previous, receive, AbortSignal.timeout(1000)))
    .rejects.toMatchObject({ state: "incompatible" });
  expect(methods).toEqual(["Challenge", "WatchActivity", "Challenge", "Watch"]);
  expect(receive).not.toHaveBeenCalled();

  fixture(() => ({ code: "0", payload: frame(11n), extra: [frame(10n)] }));
  await expect(watchStatus("test", previous, receive, AbortSignal.timeout(1000)))
    .rejects.toMatchObject({ state: "incompatible" });
  expect(receive).toHaveBeenCalledTimes(1);
  expect(receive.mock.calls[0]?.[0].cursor).toBe("11");
});

test("rejects an older watch challenge and accepts a cursor reset after a newer boot", async () => {
  const methods = fixture(() => ({ code: "0" }), previous, () => 2n);
  const receive = vi.fn();
  await expect(watchStatus("test", previous, receive, AbortSignal.timeout(1000)))
    .rejects.toMatchObject({ state: "incompatible" });
  expect(methods).toEqual(["Challenge"]);
  expect(receive).not.toHaveBeenCalled();

  fixture(() => ({ code: "0", payload: frame(0n, 4n) }), previous, () => 4n);
  const controller = new AbortController();
  await expect(watchStatus("test", previous, (next) => {
    receive(next);
    controller.abort();
  }, controller.signal)).rejects.toMatchObject({ state: "cancelled" });
  expect(receive).toHaveBeenCalledExactlyOnceWith({
    ...previous, generation: "4", cursor: "0", reservedSlots: 2,
  });
});

test("reconnect checks the last watch event, including its reservation split", async () => {
  for (const [stale, boot] of [
    [frame(8n), 3n],
    [frame(9n, 3n, 1), 3n],
    [frame(20n, 2n), 2n],
    [legacy, 3n],
  ] as const) {
    let reconnect = false;
    fixture((method) => {
      if (method === "WatchActivity") {
        reconnect = true;
        return { code: "14", payload: activity };
      }
      if (stale === legacy && reconnect && method === "GetActivity") return { code: "12" };
      return { code: "0", payload: reconnect ? stale : frame(8n) };
    }, previous, () => reconnect ? boot : state.generation);
    const updates: Connection[] = [];
    await monitor("test", (value) => updates.push(value), AbortSignal.timeout(2000));
    expect(updates).toEqual([
      { state: "online", status: { ...previous, reservedSlots: 2 } },
      { state: "online", status: { ...previous, cursor: "9", reservedSlots: 2 } },
      { state: "unavailable" },
      { state: "incompatible" },
    ]);
  }
});

test("watch renewal cannot replace a draining snapshot with ready at the same cursor", async () => {
  const draining = create(StatusSchema, { ...state, state: 3 });
  const event = toBinary(ActivitySchema, create(ActivitySchema, { status: draining, reservedSlots: 2 }));
  let renew = false;
  fixture((method) => {
    if (method === "WatchActivity") return { code: "0", payload: event };
    return { code: "0", payload: renew ? activity : frame(8n) };
  });
  const updates: Connection[] = [];
  const controller = new AbortController();
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    await monitor("test", (value) => {
      updates.push(value);
      if (updates.length === 2) {
        renew = true;
        vi.advanceTimersByTime(10_000);
      }
      if (updates.length === 3) controller.abort();
    }, controller.signal);
  } finally {
    vi.useRealTimers();
  }
  expect(updates).toEqual([
    { state: "online", status: { ...previous, reservedSlots: 2 } },
    { state: "online", status: { ...previous, cursor: "9", state: "draining", reservedSlots: 2 } },
    { state: "incompatible" },
  ]);
});

test("an identical refresh restores online status after disconnect", async () => {
  fixture((method) => method === "WatchActivity"
    ? { code: "14" }
    : { code: "0", payload: frame(8n) });
  const updates: Connection[] = [];
  const controller = new AbortController();
  await monitor("test", (value) => {
    updates.push(value);
    if (updates.length === 3) controller.abort();
  }, AbortSignal.any([controller.signal, AbortSignal.timeout(2000)]));
  const initial = { state: "online", status: { ...previous, reservedSlots: 2 } };
  expect(updates).toEqual([initial, { state: "unavailable" }, initial]);
});
