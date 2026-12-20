import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { beforeEach, expect, test, vi } from "vitest";
import {
  HeaderSchema, LocalPaymentReplySchema, LocalPaymentRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import type { WasmFleet } from "../wasm-bridge";
import { changeAgent, listAgents } from "./agent-client";
import { sign, withSession } from "./client";
import { unary } from "./grpc";
import { type PurchaseContext, checkedDecision, purchase } from "./purchase";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", () => ({ unary: vi.fn() }));
vi.mock("./agent-client", () => ({ listAgents: vi.fn(), changeAgent: vi.fn() }));
vi.mock("./owner-client", () => ({ approveAgent: vi.fn() }));

const addr = (digit: string) => `0x${digit.repeat(40)}`;
const hash = (digit: string) => `0x${digit.repeat(64)}`;
const payer = addr("1"), token = addr("2"), escrow = addr("3"), sponsor = addr("4");
const pins = ["31337", payer, hash("d"), token, escrow, sponsor];
const account = {
  requestId: "purchase1", profile: "test", generation: 1n, chainId: 31337n, action: "balance", state: "missing",
  payer, token, escrow, sponsor, paired: true, balanceWei: "100000000000000000000000",
  allowanceWei: "0", costWei: "0", depositedWei: "0", spentWei: "0", refundedWei: "0",
};
const fleet = {
  name: "test", agent: "a".repeat(64), release: "b".repeat(64), owner: "c".repeat(64),
  component: "e".repeat(64), routes: ["compute"], state: "serving", running: true,
} as WasmFleet;
const order = {
  action: "status", agent: fleet.agent, release: fleet.release, state: "active", hours: 2,
  depositedWei: "600", spentWei: "300",
};
function prepare(purpose: "extend" | "refund") {
  const charge = purpose === "extend";
  const now = Math.floor(Date.now() / 1000);
  return {
    ...order, action: "prepare", hours: charge ? 4 : 2, costWei: charge ? "600" : "0",
    decision: ["Bunker-local-pay-v1", ...pins, purpose, hash("a"), hash("b"), addr("5"), addr("6"),
      addr("7"), "100", charge ? "2" : "0", "7", charge ? "3" : "0", now + 600, now + 150].join(":"),
    digest: hash("e"), typedData: Buffer.from('{"primaryType":"Sponsored"}'),
    ...(charge ? { permitDigest: hash("f"), permitTypedData: Buffer.from('{"primaryType":"Permit"}') } : {}),
  };
}

// The native wallet layer validates the complete EIP-712 documents. These
// tests check the control boundary before a wallet can be opened.
function reply(overrides = {}) {
  return create(LocalPaymentReplySchema, { ...account, ...overrides });
}

test("bind a decision to the exact operation, delta, cost, payer and reservation", () => {
  const q = prepare("extend");
  expect(checkedDecision(reply(q), "extend", 2)).toMatchObject({
    payer, decision: q.decision, typedData: { primaryType: "Sponsored" }, permitTypedData: { primaryType: "Permit" },
  });
  for (const change of [
    { costWei: "599" }, { sponsor: addr("8") }, { payer: addr("9") }, { agent: fleet.release },
    { release: fleet.agent }, { paired: false }, { digest: "" }, { permitDigest: "" },
    { typedData: undefined }, { permitTypedData: undefined }, { typedData: Buffer.from("[]") },
    { permitTypedData: Buffer.from([255]) }, { typedData: Buffer.alloc(2049) },
  ]) expect(() => checkedDecision(reply({ ...q, ...change }), "extend", 2)).toThrow();
  expect(() => checkedDecision(reply(q), "extend", 4)).toThrow();
  expect(() => checkedDecision(reply(q), "fund", 2)).toThrow();
  const close = prepare("refund");
  expect(checkedDecision(reply(close), "refund")).not.toHaveProperty("permitTypedData");
  expect(() => checkedDecision(reply({ ...close, permitTypedData: q.permitTypedData }), "refund")).toThrow();
});

const target = { dir: "/private/tmp/test", profile: "test", socket: "unused" };
function fixture() {
  const controller = new AbortController();
  const op: PurchaseContext = {
    profile: target.dir, expected: { profile: target.profile, generation: 1n },
    current: vi.fn(() => true), signal: controller.signal, confirm: vi.fn(async () => true),
    selectOwner: vi.fn(), selectBuild: vi.fn(), signWallet: vi.fn(),
  };
  return { op, controller };
}

const calls: string[] = [];
function queue(...responses: object[]) {
  for (const fields of responses) {
    const bytes = Buffer.from(toBinary(LocalPaymentReplySchema, reply(fields)));
    vi.mocked(unary).mockImplementationOnce(async (_session, _method, input) => {
      const q = fromBinary(LocalPaymentRequestSchema, input);
      calls.push(q.action);
      return bytes;
    });
  }
}
beforeEach(() => {
  vi.resetAllMocks();
  calls.length = 0;
  vi.mocked(listAgents).mockResolvedValue({ generation: 1n, fleets: [fleet], events: [] });
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({} as Parameters<typeof sign>[0], target));
  vi.mocked(sign).mockImplementation(async (_session, _target, role, path, encode) => {
    expect(role).toBe("lifecycle");
    expect(path.endsWith("/LocalPayment")).toBe(true);
    return { path, generation: 1n, requestId: account.requestId, request: encode(create(HeaderSchema, { profile: target.profile })) };
  });
});

test("reject direct payers, stale sessions and changed networks before opening a wallet", async () => {
  const { op } = fixture();
  for (const fields of [{ sponsor: "" }, { generation: 2n }, { chainId: 8453n }, { profile: "another" }]) {
    queue(fields);
    await expect(purchase(op, ["pair"])).rejects.toThrow();
  }
  expect(op.confirm).not.toHaveBeenCalled();
  expect(op.signWallet).not.toHaveBeenCalled();
  expect(calls).toEqual(Array(4).fill("balance"));
});

test("cancellation during the browser prompt discards the proof and cannot pair", async () => {
  const { op, controller } = fixture();
  queue({ paired: false }, {
    action: "challenge", paired: false, digest: hash("9"),
    decision: ["Bunker-local-pair-v1", ...pins, hash("a"), hash("b"), Math.floor(Date.now() / 1000) + 150].join(":"),
  });
  const proof = new Uint8Array(65).fill(1);
  vi.mocked(op.signWallet).mockImplementation(async () => { controller.abort(); return proof; });
  await expect(purchase(op, ["pair"])).rejects.toMatchObject({ code: "cancelled" });
  expect(calls).toEqual(["balance", "challenge"]);
  expect(proof.every(byte => byte === 0)).toBe(true);
});

test("the built-in wallet pairs only after a separate review and a confirmed receipt", async () => {
  const { op } = fixture();
  op.signer = "kit";
  queue({ paired: false }, {
    action: "challenge", paired: false, digest: hash("9"),
    decision: ["Bunker-local-pair-v1", ...pins, hash("a"), hash("b"), Math.floor(Date.now() / 1000) + 150].join(":"),
  }, { action: "pair", paired: true });
  const proof = new Uint8Array(65).fill(1);
  vi.mocked(op.signWallet).mockResolvedValue(proof);
  await purchase(op, ["pair"]);
  expect(op.confirm).toHaveBeenCalledWith("Pair your built-in test wallet?", expect.stringContaining(payer), "Pair");
  expect(op.confirm).toHaveBeenCalledBefore(vi.mocked(op.signWallet));
  expect(calls).toEqual(["balance", "challenge", "pair"]);
  expect(proof.every(byte => byte === 0)).toBe(true);
});

test("a built-in extension requires both signatures and checks the updated deposit", async () => {
  for (const valid of [false, true]) {
    const { op } = fixture();
    op.signer = "kit";
    const proof = new Uint8Array(valid ? 130 : 65).fill(1);
    vi.mocked(op.signWallet).mockResolvedValue(proof);
    queue({}, order, { ...order, action: "quote", hours: 4, costWei: "600" }, prepare("extend"));
    if (valid) {
      queue({ action: "authorize" }, { ...order, action: "extend", hours: 4, costWei: "600", depositedWei: "1200" });
      await purchase(op, ["extend", fleet.name, 4]);
      expect(calls.slice(-2)).toEqual(["authorize", "extend"]);
    } else {
      await expect(purchase(op, ["extend", fleet.name, 4])).rejects.toMatchObject({ code: "wallet" });
      expect(calls).not.toContain("authorize");
    }
    expect(proof.every(byte => byte === 0)).toBe(true);
    expect(op.confirm).toHaveBeenCalledWith(expect.stringContaining("Reserve"), expect.stringContaining(sponsor), "Review in signer");
  }
});

test("a changed extension quote or rejected approval never reaches authorization", async () => {
  const quote = { ...order, action: "quote", hours: 4, costWei: "600" };
  for (const change of [{ costWei: "601" }, { hours: 5 }, { sponsor: addr("9") }, { release: fleet.agent }]) {
    const { op } = fixture();
    queue({}, order, quote, { ...prepare("extend"), ...change });
    await expect(purchase(op, ["extend", fleet.name, 4])).rejects.toThrow();
    expect(op.signWallet).not.toHaveBeenCalled();
  }
  const { op } = fixture();
  vi.mocked(op.confirm).mockResolvedValue(false);
  queue({}, order, quote);
  await expect(purchase(op, ["extend", fleet.name, 4])).rejects.toMatchObject({ code: "cancelled" });
  expect(calls).not.toContain("authorize");
  expect(calls).not.toContain("extend");
});

test("a partial refund stops first and rejects a receipt with missing units", async () => {
  const { op } = fixture();
  const proof = new Uint8Array(65).fill(1);
  vi.mocked(changeAgent).mockResolvedValue({ ...fleet, running: false, state: "stopped" });
  vi.mocked(op.signWallet).mockResolvedValue(proof);
  queue({}, order, prepare("refund"), { action: "authorize" },
    { ...order, action: "refund", state: "refunded", refundedWei: "299" });
  await expect(purchase(op, ["refund", fleet.name])).rejects.toMatchObject({ code: "payment" });
  expect(changeAgent).toHaveBeenCalledBefore(vi.mocked(op.signWallet));
  expect(calls).toEqual(["balance", "status", "prepare", "authorize", "refund"]);
  expect(proof.every(byte => byte === 0)).toBe(true);
});

test("a confirmed refund is idempotent on a repeated click", async () => {
  const { op } = fixture();
  queue({}, { ...order, state: "refunded", refundedWei: "300" });
  await purchase(op, ["refund", fleet.name]);
  expect(calls).toEqual(["balance", "status"]);
  expect(op.signWallet).not.toHaveBeenCalled();
  expect(changeAgent).not.toHaveBeenCalled();
});

test("a daemon restart or profile switch blocks agent and owner requests before dispatch", async () => {
  const { op } = fixture();
  const { changeAgent, listAgents, proveAgent } = await vi.importActual<typeof import("./agent-client")>("./agent-client");
  const { approveAgent, openOwner } = await vi.importActual<typeof import("./owner-client")>("./owner-client");
  vi.mocked(sign).mockImplementation(async (_session, _target, _role, path, encode) => ({
    path, generation: 1n, requestId: account.requestId, request: encode(create(HeaderSchema, { profile: target.profile })),
  }));
  for (const expected of [{ ...op.expected, profile: "other" }, { ...op.expected, generation: 2n }]) {
    const calls = [
      listAgents(op.profile, op.signal, expected),
      openOwner(op.profile, op.signal, "/temporary/owner.vault", false, expected),
      approveAgent(op.profile, op.signal, fleet, undefined, expected),
      proveAgent(op.profile, op.signal, fleet, expected),
      approveAgent(op.profile, op.signal, fleet, "1".repeat(64), expected),
      changeAgent(op.profile, op.signal, fleet, "stop", 0, expected),
      changeAgent(op.profile, op.signal, fleet, "start", 0, expected),
    ];
    await Promise.all(calls.map(call => expect(call).rejects.toThrow("incompatible")));
  }
  expect(unary).not.toHaveBeenCalled();
});

test("a cancelled roster lookup never reaches the agent or signer", async () => {
  const { op, controller } = fixture();
  queue({});
  vi.mocked(listAgents).mockImplementationOnce(async () => {
    controller.abort();
    return { generation: op.expected.generation, fleets: [fleet], events: [] };
  });
  await expect(purchase(op, ["refund", fleet.name])).rejects.toMatchObject({ code: "cancelled" });
  expect(listAgents).toHaveBeenCalledWith(op.profile, op.signal, op.expected);
  expect(changeAgent).not.toHaveBeenCalled();
  expect(op.signWallet).not.toHaveBeenCalled();
  expect(calls).toEqual(["balance"]);
});
