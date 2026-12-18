import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { expect, test, vi } from "vitest";
import {
  AgentReplySchema, Agent_State, Clone_State, HeaderSchema, OpenOwnerRequestSchema,
  OpenOwnerRequest_Action, OwnerAgentRequestSchema, OwnerReplySchema,
} from "../generated/bunker/control/v1/control_pb";
import { agentMethods, decodeAgentReply } from "./agents";
import { sign, withSession } from "./client";
import { Frames, unary } from "./grpc";
import { approveAgent, decodeOwner, openOwner } from "./owner-client";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", async (original) => ({ ...(await original<typeof import("./grpc")>()), unary: vi.fn() }));

const owner = Buffer.alloc(32, 1);
const requestId = "b".repeat(32);
const encode = (change = {}) =>
  Buffer.from(toBinary(OwnerReplySchema, create(OwnerReplySchema, { owner, requestId, ...change })));

test("accepts only a single canonical public owner bound to this request", () => {
  const valid = encode();
  expect(decodeOwner(valid, requestId)).toBe(owner.toString("hex"));
  for (const raw of [
    Buffer.alloc(0), valid.subarray(1), Buffer.concat([valid, valid]), Buffer.concat([valid, Buffer.from([96, 1])]),
    encode({ requestId: "other" }), encode({ owner: Buffer.alloc(32) }),
    encode({ owner: Buffer.alloc(31, 1) }), encode({ owner: Buffer.alloc(33, 1) }),
  ]) expect(() => decodeOwner(raw, requestId)).toThrow("incompatible");
  const wire = Buffer.alloc(5);
  wire.writeUInt32BE(257, 1);
  expect(() => [...new Frames(agentMethods.openOwner).read(wire)]).toThrow("incompatible");
});

test("uses a separate lifecycle request for each approval and checks the exact activation", async () => {
  const profile = "a".repeat(64);
  const target = { profile, dir: "/temporary", socket: "socket" };
  const signal = new AbortController().signal;
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({} as Parameters<typeof sign>[0], target),
  );
  vi.mocked(sign).mockImplementation(async (_session, _target, _role, path, encode) => ({
    path, generation: 1n, requestId, request: encode(create(HeaderSchema, { profile, requestId })),
  }));
  const selection = "/temporary/test/owner.vault";
  for (const fresh of [true, false]) {
    vi.mocked(unary).mockResolvedValueOnce(encode());
    await openOwner(target.dir, signal, selection, fresh);
    const [, path, raw] = vi.mocked(unary).mock.lastCall ?? [];
    expect(path).toBe(agentMethods.openOwner);
    expect(fromBinary(OpenOwnerRequestSchema, raw ?? new Uint8Array())).toMatchObject({
      header: { profile, requestId }, action: fresh ? OpenOwnerRequest_Action.CREATE : OpenOwnerRequest_Action.OPEN,
      selection,
    });
  }
  const agent = {
    name: "test", state: Agent_State.STOPPED, owner, id: Buffer.alloc(32, 2), release: Buffer.alloc(32, 3),
    component: Buffer.alloc(32, 4), routes: ["shift"], createdUnix: 1n, expiresUnix: 600n,
    clones: [1, 2, 3].map((slot) => ({ slot, provider: Buffer.alloc(32, 4 + slot), state: Clone_State.STOPPED })),
  };
  const activation = Buffer.alloc(32, 9);
  const response = (active: boolean) => Buffer.from(toBinary(AgentReplySchema, create(AgentReplySchema, {
    requestId, agent: active ? { ...agent, activation } : agent,
  })));
  const fleet = decodeAgentReply(response(false), requestId);
  for (const activate of [false, true]) {
    vi.mocked(unary).mockResolvedValueOnce(response(activate));
    await approveAgent(target.dir, signal, fleet, activate ? activation.toString("hex") : undefined);
    const [, path, raw] = vi.mocked(unary).mock.lastCall ?? [];
    expect(path).toBe(activate ? agentMethods.approveActivation : agentMethods.approveRelease);
    const message = fromBinary(OwnerAgentRequestSchema, raw ?? new Uint8Array());
    expect(Buffer.from(message.agent)).toEqual(agent.id);
    expect(Buffer.from(message.release)).toEqual(agent.release);
    expect(Buffer.from(message.owner)).toEqual(owner);
    expect(Buffer.from(message.decision)).toEqual(activate ? activation : agent.component);
  }
  vi.mocked(unary).mockResolvedValueOnce(response(true));
  await expect(approveAgent(target.dir, signal, fleet, "1".repeat(64))).rejects.toThrow("incompatible");
  expect(unary).toHaveBeenCalledTimes(5);
  expect(vi.mocked(sign).mock.calls.every((args) => args[2] === "lifecycle")).toBe(true);
});
