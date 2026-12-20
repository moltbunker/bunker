import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { beforeEach, expect, test, vi } from "vitest";
import { maxAskBytes } from "../ask-bridge";
import { AgentAnswerSchema, HeaderSchema, QueryAgentRequestSchema } from "../generated/bunker/control/v1/control_pb";
import type { WasmFleet } from "../wasm-bridge";
import { agentMethods, agentReplyLimits } from "./agents";
import { queryAgent } from "./ask";
import { sign, withSession } from "./client";
import { unary } from "./grpc";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", () => ({ unary: vi.fn() }));

const target = { dir: "/private/tmp/ask-test", socket: "test", profile: "test" };
const expected = { profile: target.profile, generation: 1n };
const agent = "a".repeat(64), release = "b".repeat(64), provider = "c".repeat(64), spare = "d".repeat(64);
const request = { agent, release, route: "shift", input: "xyz" };
const fleet = {
  agent, release, routes: ["shift"], running: true, active: true, expires: 253402300799,
  slots: [{ slot: 1, provider, spare }, { slot: 2, provider: "e".repeat(64), spare: "" }],
} as WasmFleet;

const id = "testrequest";
const ask = (current = () => true) =>
  queryAgent(target.dir, expected, fleet, request, new AbortController().signal, current);
function answer(fields = {}) {
  const value = create(AgentAnswerSchema, {
    agent: Buffer.from(agent, "hex"), release: Buffer.from(release, "hex"), requestId: id, activation: Buffer.alloc(32, 7),
    provider: Buffer.from(provider, "hex"), slot: 1, reply: Buffer.from("abc"), ...fields,
  });
  return Buffer.from(toBinary(AgentAnswerSchema, value));
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(withSession).mockImplementation((_dir, _signal, _deadline, call) =>
    call({} as Parameters<typeof sign>[0], target));
  vi.mocked(sign).mockImplementation(async (_session, _target, role, path, encode, check) => {
    expect(role).toBe("lifecycle");
    expect(path).toBe("/bunker.control.v1.Control/QueryAgent");
    check?.(1n);
    return { generation: 1n, path, requestId: id, request: encode(create(HeaderSchema, { requestId: id })) };
  });
});

test("one lifecycle call binds the reviewed agent, release, route and input and clears the request", async () => {
  vi.mocked(unary).mockImplementationOnce(async (_session, _method, input) => {
    const message = fromBinary(QueryAgentRequestSchema, input);
    expect(message.route).toBe("shift");
    expect(Buffer.from(message.agent).toString("hex")).toBe(agent);
    expect(Buffer.from(message.release).toString("hex")).toBe(release);
    expect(Buffer.from(message.input).toString()).toBe(request.input);
    expect(message.header?.requestId).toBe(id);
    return answer();
  });
  expect(await ask()).toEqual({ ok: true, agent, release, route: "shift", slot: 1, provider, reply: "abc", bytes: 3 });
  expect(unary).toHaveBeenCalledOnce();
  expect(vi.mocked(unary).mock.calls[0]?.[2].every(n => n === 0)).toBe(true);
});

test("the signed spare may answer, empty is valid, and unprintable bytes stay out of the renderer", async () => {
  vi.mocked(unary).mockResolvedValueOnce(answer({ provider: Buffer.from(spare, "hex"), reply: Buffer.alloc(0) }));
  expect(await ask()).toMatchObject({ provider: spare, reply: "", bytes: 0 });
  for (const reply of [Buffer.from([255]), Buffer.from("\x1b[31m"), Buffer.from("\u202emessage")]) {
    vi.mocked(unary).mockResolvedValueOnce(answer({ reply }));
    const result = await ask();
    expect(result.bytes).toBe(reply.length);
    expect(result).not.toHaveProperty("reply");
  }
  const max = answer({ reply: Buffer.alloc(maxAskBytes, 65) });
  expect(agentReplyLimits.get(agentMethods.ask)).toBeGreaterThanOrEqual(max.length);
  vi.mocked(unary).mockResolvedValueOnce(max);
  expect((await ask()).reply).toHaveLength(maxAskBytes);
});

test("refuse missing, oversized, malformed or misattributed answers", async () => {
  for (const raw of [
    answer({ reply: undefined }), answer({ reply: Buffer.alloc(maxAskBytes + 1) }), answer({ requestId: "another" }),
    answer({ agent: Buffer.alloc(32, 4) }), answer({ release: Buffer.alloc(32, 2) }), answer({ slot: 2 }),
    answer({ slot: 0 }), answer({ provider: Buffer.alloc(32, 5) }), answer({ activation: Buffer.alloc(32) }),
    answer({ activation: Buffer.alloc(31, 1) }), Buffer.concat([answer(), Buffer.from([64, 1])]), Buffer.from([255]),
  ]) {
    vi.mocked(unary).mockResolvedValueOnce(raw);
    await expect(ask()).rejects.toMatchObject({ state: "incompatible" });
  }
});

test("a stale node or withdrawn approval prevents sending and a late answer is dropped", async () => {
  await expect(ask(() => false)).rejects.toMatchObject({ code: "state" });
  vi.mocked(sign).mockImplementationOnce(async (_session, _target, _role, _path, _encode, check) => {
    check?.(2n);
    throw new Error("wrong generation accepted");
  });
  await expect(ask()).rejects.toMatchObject({ code: "state" });
  expect(unary).not.toHaveBeenCalled();
  let active = true;
  vi.mocked(unary).mockImplementationOnce(async () => { active = false; return answer(); });
  await expect(ask(() => active)).rejects.toMatchObject({ code: "state" });
  expect(unary).toHaveBeenCalledOnce();
});
