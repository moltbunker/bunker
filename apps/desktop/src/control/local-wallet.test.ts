import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { expect, test, vi } from "vitest";
import { HeaderSchema, LocalPaymentReplySchema, LocalPaymentRequestSchema } from "../generated/bunker/control/v1/control_pb";
import { validWallet } from "../wallet-bridge";
import type { WasmFleet } from "../wasm-bridge";
import { localWallet, paymentView } from "./local-wallet";
import { listAgents } from "./agent-client";
import { sign, withSession } from "./client";
import { unary } from "./grpc";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", () => ({ unary: vi.fn() }));
vi.mock("./agent-client", () => ({ listAgents: vi.fn() }));

const accountAddress = (digit: string) => `0x${digit.repeat(40)}`;
const fields = {
  requestId: "read1", profile: "test", generation: 1n, chainId: 31337n, action: "balance", state: "missing",
  payer: accountAddress("1"), token: accountAddress("2"), escrow: accountAddress("3"),
  balanceWei: "999999999999999999999999", allowanceWei: "0", costWei: "0", depositedWei: "0", spentWei: "0", refundedWei: "0",
};

const reply = (change = {}) => Buffer.from(toBinary(LocalPaymentReplySchema, create(LocalPaymentReplySchema, { ...fields, ...change })));
const fleet = { name: "test", agent: "a".repeat(64), release: "b".repeat(64) } as WasmFleet;
const sponsor = accountAddress("4");

test("wallet requests are read-only and refuse mixed snapshots", async () => {
  const target = { dir: "/private/tmp/test", profile: "test", socket: "unused" };
  const expected = { profile: "test", generation: "1" };
  const read = () => localWallet(target.dir, expected, new AbortController().signal);
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({} as Parameters<typeof sign>[0], target));
  vi.mocked(sign).mockImplementation(async (_session, _target, role, path, encode) => {
    expect(role).toBe("desktop");
    expect(path.endsWith("/LocalPayment")).toBe(true);
    return { path, requestId: "read1", generation: 1n, request: encode(create(HeaderSchema, { profile: "test" })) };
  });
  vi.mocked(listAgents).mockResolvedValue({ generation: 1n, fleets: [fleet], events: [] });
  const order = { action: "status", agent: fleet.agent, release: fleet.release, state: "active", hours: 2, depositedWei: "600" };
  vi.mocked(unary).mockResolvedValueOnce(reply()).mockResolvedValueOnce(reply(order));
  const wallet = await read();
  expect(wallet.orders[0]?.deposited).toBe("600");
  expect(wallet).not.toHaveProperty("sponsor");
  expect(wallet).not.toHaveProperty("paired");
  const requests = vi.mocked(unary).mock.calls.map(call => fromBinary(LocalPaymentRequestSchema, call[2]));
  expect(requests.map(r => r.action)).toEqual(["balance", "status"]);
  expect(requests.every(r => !r.purpose && !r.signature.length && !r.permitSignature.length)).toBe(true);
  expect(Buffer.from(requests[1]?.release ?? []).toString("hex")).toBe(fleet.release);
  vi.mocked(unary).mockResolvedValueOnce(reply()).mockResolvedValueOnce(reply({ ...order, balanceWei: "1" }));
  await expect(read()).rejects.toThrow();
  for (const paired of [true, false]) {
    const state = { sponsor, paired };
    vi.mocked(unary).mockResolvedValueOnce(reply(state)).mockResolvedValueOnce(reply({ ...order, ...state }));
    const sponsored = await read();
    expect(sponsored).toEqual({ ...wallet, ...state });
    expect(validWallet(sponsored)).toBe(true);
  }
  for (const change of [{ paired: false }, { sponsor: accountAddress("5") }, { allowanceWei: "1" }]) {
    const state = { sponsor, paired: true };
    vi.mocked(unary).mockResolvedValueOnce(reply(state)).mockResolvedValueOnce(reply({ ...order, ...state, ...change }));
    await expect(read()).rejects.toThrow();
  }
  expected.profile = "other";
  vi.mocked(unary).mockClear();
  await expect(read()).rejects.toThrow();
  expect(unary).not.toHaveBeenCalled();
});

test("read-only balance and status reject signer material and invalid pairing", () => {
  const status = { action: "status", agent: fleet.agent, release: fleet.release };
  const digest = `0x${"a".repeat(64)}`;
  for (const change of [
    { sponsor, paired: true, decision: "approval" }, { sponsor, digest }, { sponsor, permitDigest: digest },
    { paired: true }, { sponsor: accountAddress("0") }, { sponsor: "not-an-address" },
    { sponsor: fields.payer }, { sponsor: fields.escrow }, { sponsor: fields.token },
  ]) {
    expect(() => paymentView(reply(change), "read1", 1n, "test")).toThrow();
    expect(() => paymentView(reply({ ...status, ...change }), "read1", 1n, "test", fleet)).toThrow();
  }
});

test("the selected desktop reads one test account and its exact release", () => {
  const account = paymentView(reply(), "read1", 1n, "test");
  const status = { action: "status", agent: fleet.agent, release: fleet.release, state: "refunded", hours: 2,
    depositedWei: "600000000000000000000", spentWei: "300000000000000000000", refundedWei: "300000000000000000000" };
  const closed = paymentView(reply(status), "read1", 1n, "test", fleet);
  const wallet = { payer: account.payer, balance: account.balance, generation: "1", orders: [closed.order] };
  expect(validWallet(wallet)).toBe(true);
  expect(validWallet({ ...wallet, balance: "1.5" })).toBe(false);
  expect(closed.order?.refunded).toBe(status.refundedWei);
  for (const change of [{ release: fleet.agent }, { spentWei: "0" }, { hours: 0 }, { action: "refund" }])
    expect(() => paymentView(reply({ ...status, ...change }), "read1", 1n, "test", fleet)).toThrow();
});

test("reject another network, account format, generation, signed operation or trailing field", () => {
  for (const change of [{ requestId: "other" }, { profile: "other" }, { generation: 2n }, { chainId: 8453n },
    { escrow: fields.token }, { balanceWei: "01" }, { action: "fund" }, { payer: "0x0" }, { txHash: fleet.agent }])
    expect(() => paymentView(reply(change), "read1", 1n, "test")).toThrow();
  expect(() => paymentView(Buffer.concat([reply(), Buffer.from([8, 1])]), "read1", 1n, "test")).toThrow();
});
