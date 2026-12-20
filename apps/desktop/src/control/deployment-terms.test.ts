import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { beforeEach, expect, test, vi } from "vitest";
import {
  Agent_State, Clone_State, DeploymentTermsRequestSchema, DeploymentTermsReplySchema,
  HeaderSchema, PrepareAgentRequestSchema, PreparedAgentSchema,
} from "../generated/bunker/control/v1/control_pb";
import { existingTerms, prepareAgent } from "./agent-client";
import { agentMethods, decodePrepared, decodeTerms } from "./agents";
import { sign, withSession } from "./client";
import { Frames, unary } from "./grpc";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", async (original) => ({ ...(await original<typeof import("./grpc")>()), unary: vi.fn() }));

const requestId = "a".repeat(32);
const target = { dir: "/private/tmp/profile", profile: "b".repeat(64), socket: "unused" };
const signal = new AbortController().signal;
const memoryBytes = 512n << 20n;
const agent = {
  id: Buffer.alloc(32, 1), name: "shift", owner: Buffer.alloc(32, 2), release: Buffer.alloc(32, 3),
  component: Buffer.alloc(32, 4), state: Agent_State.PREPARED, routes: ["shift"], createdUnix: 1n, expiresUnix: 901n,
  clones: [1, 2, 3].map((slot) => ({ slot, provider: Buffer.alloc(32, 4 + slot), state: Clone_State.STOPPED })),
};
const build = {
  name: agent.name, buildDir: "/private/tmp/build", owner: agent.owner.toString("hex"),
  component: agent.component.toString("hex"), receipt: "d".repeat(64), input: "xyz",
};
const draft = (expiresUnix = 901n) => Buffer.from(toBinary(PreparedAgentSchema, create(PreparedAgentSchema, {
  requestId, agent: { ...agent, expiresUnix }, releasePayload: Buffer.from("unsigned"),
})));
const proposal = (change = {}) => Buffer.from(toBinary(DeploymentTermsReplySchema, create(DeploymentTermsReplySchema, {
  requestId, profile: target.profile, generation: 1n, tier: "minimal", scope: "trial", memoryBytes, seconds: 900, ...change,
})));

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({} as Parameters<typeof sign>[0], target),
  );
  vi.mocked(sign).mockImplementation(async (_session, _target, _role, path, encode) => ({
    path, generation: 1n, requestId, request: encode(create(HeaderSchema, { profile: target.profile, requestId })),
  }));
});

test("the desktop requests a fixed trial then submits both returned limits", async () => {
  vi.mocked(unary).mockResolvedValueOnce(proposal()).mockResolvedValueOnce(draft());
  const { fleet } = await prepareAgent(target.dir, signal, build);
  expect(fleet.expires - fleet.created).toBe(900);
  const calls = vi.mocked(unary).mock.calls;
  expect(calls.map((args) => args[1])).toEqual([agentMethods.terms, agentMethods.prepare]);
  expect(vi.mocked(sign).mock.calls.map((args) => args[2])).toEqual(["lifecycle", "lifecycle"]);
  expect(fromBinary(DeploymentTermsRequestSchema, calls[0]?.[2] ?? new Uint8Array())).toMatchObject({
    scope: "trial", days: 0, minutes: 0, tier: "",
  });
  expect(fromBinary(PrepareAgentRequestSchema, calls[1]?.[2] ?? new Uint8Array())).toMatchObject({ seconds: 900, memoryBytes });
});

test("the native client binds the website to both identities", async () => {
  const siteUrl = "https://soft-bird-2ga2n7rqhbyc5xstnziekicvlg4jslwyh5ynoqqydurvgizuceta.moltbunker.dev/";
  const record = (change = {}) => Buffer.from(toBinary(PreparedAgentSchema, create(PreparedAgentSchema, {
    requestId, releasePayload: Buffer.from("unsigned"),
    agent: { ...agent, routes: ["site"], siteUrl, ...change },
  })));
  vi.mocked(unary).mockResolvedValueOnce(proposal()).mockResolvedValueOnce(record());
  const { fleet } = await prepareAgent(target.dir, signal, { ...build, input: "manifest" });
  expect(fleet.siteUrl).toBe(siteUrl);
  for (const change of [
    { routes: ["not-a-site"] }, { id: agent.component }, { owner: agent.component },
    { siteUrl: "https://example.test/" }, { siteUrl: siteUrl.replace("soft", "pink") }, { siteUrl: siteUrl.replace("uceta", "ucetq") },
  ]) expect(() => decodePrepared(record(change), requestId)).toThrow("incompatible");
});

test("no fallback after unsupported, changed, stale or oversized proposals", async () => {
  const decode = (raw: Buffer) => decodeTerms(raw, requestId, 1n, target.profile);
  for (const change of [
    { generation: 2n }, { requestId: "other" }, { profile: "other" }, { seconds: 901 },
    { memoryBytes: 1n << 30n }, { scope: "legacy" }, { tier: "standard" }, { release: agent.release },
    { localEvm: true }, { sponsored: true }, { pricePerSlotWei: "1" }, { releasePayload: agent.release },
    { localEvm: true, pricePerSlotWei: "01" }, { localEvm: true, pricePerSlotWei: String(1n << 256n) },
  ]) expect(() => decode(proposal(change))).toThrow("incompatible");
  expect(decode(proposal({ localEvm: true, sponsored: true, pricePerSlotWei: "1" })).sponsored).toBe(true);
  expect(() => decode(Buffer.concat([proposal(), Buffer.from([0x50, 1])]))).toThrow("incompatible");
  const wire = Buffer.alloc(5);
  wire.writeUInt32BE(513, 1);
  expect(() => [...new Frames(agentMethods.terms).read(wire)]).toThrow("incompatible");
  vi.mocked(unary).mockRejectedValueOnce(new Error("unsupported")).mockResolvedValueOnce(proposal({ seconds: 3600 }));
  await expect(prepareAgent(target.dir, signal, build)).rejects.toThrow("unsupported");
  await expect(prepareAgent(target.dir, signal, build)).rejects.toThrow("incompatible");
  expect(vi.mocked(unary).mock.calls.map((args) => args[1])).toEqual([agentMethods.terms, agentMethods.terms]);
});

test("a draft must keep the original duration and daemon generation", async () => {
  vi.mocked(unary).mockResolvedValueOnce(proposal()).mockResolvedValueOnce(draft(902n));
  await expect(prepareAgent(target.dir, signal, build)).rejects.toThrow("incompatible");
  vi.mocked(unary).mockResolvedValueOnce(proposal());
  vi.mocked(sign).mockImplementationOnce(async () => ({ path: agentMethods.terms, requestId, request: Buffer.alloc(1), generation: 1n }))
    .mockImplementationOnce(async () => ({ path: agentMethods.prepare, requestId, request: Buffer.alloc(1), generation: 2n }));
  await expect(prepareAgent(target.dir, signal, build)).rejects.toThrow("incompatible");
  expect(unary).toHaveBeenCalledTimes(3);
});

test("resuming reads the exact release with no new tier or runtime request", async () => {
  const { fleet } = decodePrepared(draft(), requestId);
  const original = { tier: "", scope: "existing", agent: agent.id, release: agent.release, memoryBytes: 1n << 30n };
  vi.mocked(unary).mockResolvedValueOnce(proposal(original));
  const terms = await existingTerms(target.dir, signal, fleet);
  expect(terms.memoryBytes).toBe(1n << 30n);
  const q = fromBinary(DeploymentTermsRequestSchema, vi.mocked(unary).mock.calls[0]?.[2] ?? new Uint8Array());
  expect(q).toMatchObject({ scope: "existing", tier: "", minutes: 0, days: 0 });
  expect(Buffer.from(q.agent)).toEqual(agent.id);
  expect(Buffer.from(q.release)).toEqual(agent.release);
  for (const change of [{ seconds: 901 }, { memoryBytes: 4n }, { tier: "minimal" }, { agent: agent.release }, { release: agent.id }]) {
    expect(() => decodeTerms(proposal({ ...original, ...change }), requestId, 1n, target.profile, fleet)).toThrow("incompatible");
  }
});
