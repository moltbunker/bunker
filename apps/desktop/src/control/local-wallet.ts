import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { LocalPaymentReplySchema, LocalPaymentRequestSchema } from "../generated/bunker/control/v1/control_pb";
import { address, type LocalOrder, type LocalWallet, units, validOrder } from "../wallet-bridge";
import type { WasmFleet } from "../wasm-bridge";
import { listAgents } from "./agent-client";
import { agentMethods } from "./agents";
import { sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";

export function paymentView(raw: Buffer, requestId: string, generation: bigint, profile: string, fleet?: WasmFleet) {
  const r = fromBinary(LocalPaymentReplySchema, raw, { readUnknownFields: false });
  const accounts = [r.payer, r.token, r.escrow];
  if (r.sponsor) accounts.push(r.sponsor);
  if (!raw.equals(toBinary(LocalPaymentReplySchema, r)) ||
      r.requestId !== requestId || r.generation !== generation || r.profile !== profile ||
      r.decision || r.digest || r.permitDigest || r.typedData || r.permitTypedData || (r.paired && !r.sponsor) ||
      r.chainId !== 31337n || r.txHash || r.costWei !== "0" || !units(r.balanceWei) || !units(r.allowanceWei) ||
      !accounts.every(address) || new Set(accounts).size !== accounts.length ||
      r.action !== (fleet ? "status" : "balance") || r.agent !== (fleet?.agent ?? "") || r.release !== (fleet?.release ?? ""))
    throw new ControlError("incompatible");
  let order: LocalOrder | undefined;
  if (r.state === "missing") {
    if (r.hours || r.depositedWei !== "0" || r.spentWei !== "0" || r.refundedWei !== "0")
      throw new ControlError("incompatible");
  } else {
    const row = { name: fleet?.name, state: r.state, hours: r.hours, deposited: r.depositedWei, spent: r.spentWei, refunded: r.refundedWei };
    if (!validOrder(row)) throw new ControlError("incompatible");
    order = row;
  }
  return {
    payer: r.payer, token: r.token, escrow: r.escrow, balance: r.balanceWei, allowance: r.allowanceWei,
    sponsor: r.sponsor, paired: r.paired, order,
  };
}

// The renderer never chooses a profile, action, account or reservation.
// All requests use the paired read-only credential and one daemon generation.
export async function localWallet(profile: string, expected: { profile: string; generation: string }, signal: AbortSignal): Promise<LocalWallet> {
  const { generation } = expected;
  const method = agentMethods.payment;
  return withSession(profile, signal, 8000, async (session, target) => {
    if (target.profile !== expected.profile) throw new ControlError("incompatible");
    const read = async (fleet?: WasmFleet) => {
      const signed = await sign(session, target, "desktop", method, header =>
        toBinary(LocalPaymentRequestSchema, create(LocalPaymentRequestSchema, fleet ? {
          header, action: "status", agent: Buffer.from(fleet.agent, "hex"), release: Buffer.from(fleet.release, "hex"),
        } : { header, action: "balance" })));
      if (String(signed.generation) !== generation) throw new ControlError("incompatible");
      return paymentView(await unary(session, signed.path, signed.request, 4000), signed.requestId, signed.generation, target.profile, fleet);
    };
    const account = await read();
    const list = await listAgents(profile, signal);
    if (String(list.generation) !== generation) throw new ControlError("incompatible");
    const orders: LocalOrder[] = [];
    for (const fleet of list.fleets) {
      const row = await read(fleet);
      if (row.payer !== account.payer || row.token !== account.token || row.escrow !== account.escrow ||
          row.balance !== account.balance || row.allowance !== account.allowance ||
          row.sponsor !== account.sponsor || row.paired !== account.paired)
        throw new ControlError("incompatible");
      if (row.order) orders.push(row.order);
      else if (account.sponsor && fleet.state === "prepared")
        orders.push({ name: fleet.name, state: "missing", hours: 0, deposited: "0", spent: "0", refunded: "0" });
    }
    const wallet = { payer: account.payer, balance: account.balance, generation, orders };
    return account.sponsor ? { ...wallet, sponsor: account.sponsor, paired: account.paired } : wallet;
  });
}
