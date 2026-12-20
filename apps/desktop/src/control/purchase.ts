import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { BrowserDecision } from "../browser-wallet";
import type { PurchaseArgs, PurchaseError } from "../purchase-bridge";
import { address, units } from "../wallet-bridge";
import type { WasmFleet } from "../wasm-bridge";
import { type AgentSession, changeAgent, listAgents, prepareAgent, proveAgent } from "./agent-client";
import { agentMethods, siteReview } from "./agents";
import { sign, withSession } from "./client";
import { unary } from "./grpc";
import { approveAgent } from "./owner-client";
import {
  type LocalPaymentReply, LocalPaymentReplySchema, LocalPaymentRequestSchema,
} from "../generated/bunker/control/v1/control_pb";

export type PurchaseContext = {
  signer?: "browser" | "kit";
  profile: string;
  expected: AgentSession;
  current: () => boolean;
  signal: AbortSignal;
  confirm: (title: string, detail: string, button: string) => Promise<boolean>;
  selectBuild: (input: string) => Promise<{ buildDir: string; receipt: string; component: string; route: string }>;
  selectOwner: (buildDir?: string) => Promise<{ key: string; generation: bigint }>;
  signWallet: (request: BrowserDecision) => Promise<Uint8Array>;
};

export class PurchaseFailure extends Error {
  constructor(readonly code: PurchaseError) { super(code); }
}

function ensure(condition: unknown, code: PurchaseError = "stale"): asserts condition {
  if (!condition) throw new PurchaseFailure(code);
}
function current(op: PurchaseContext) {
  ensure(!op.signal.aborted, "cancelled");
  ensure(op.current());
}
function amount(value: string) {
  const digits = value.padStart(19, "0");
  const fraction = digits.slice(-18).replace(/0+$/, "");
  return `${digits.slice(0, -18) + (fraction ? `.${fraction}` : "")} BUNKER`;
}

type Action = "balance" | "pair" | "challenge" | "disconnect" | "status" | "quote" | "prepare" | "authorize" | "fund" | "extend" | "refund";
type Purpose = "fund" | "extend" | "activate" | "refund";
type Options = { fleet?: WasmFleet; hours?: number; maxWei?: string; purpose?: Purpose; proof?: Uint8Array };

function parseDocument(bytes: Uint8Array) {
  ensure(bytes.length > 0 && bytes.length <= 2048);
  const doc: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  ensure(doc && typeof doc === "object" && !Array.isArray(doc));
  return doc;
}

export function checkedDecision(reply: LocalPaymentReply, purpose?: Purpose, extraHours = 0): BrowserDecision {
  const { decision, payer, typedData, permitTypedData } = reply;
  const terms = decision.split(":");
  ensure(terms[1] === "31337" && terms[2] === payer && terms[4] === reply.token &&
    terms[5] === reply.escrow && terms[6] === reply.sponsor && /^0x[0-9a-f]{64}$/.test(reply.digest));
  if (!purpose) {
    ensure(reply.action === "challenge" && !reply.paired && terms.length === 10 && terms[0] === "Bunker-local-pair-v1" &&
      !typedData && !permitTypedData && !reply.permitDigest);
    return { payer, decision };
  }
  ensure(reply.action === "prepare" && reply.paired && typedData && terms.length === 19 && terms[0] === "Bunker-local-pay-v1" &&
    terms[7] === (purpose === "fund" ? "reserve" : purpose) && terms[8] === `0x${reply.agent}` &&
    terms[9] === `0x${reply.release}` && terms[14] === String(extraHours) && units(terms[13]) &&
    BigInt(terms[13]) * 3n * BigInt(extraHours) === BigInt(reply.costWei));
  const result = { payer, decision, typedData: parseDocument(typedData) };
  if (purpose === "fund" || purpose === "extend") {
    ensure(extraHours > 0 && permitTypedData && /^0x[0-9a-f]{64}$/.test(reply.permitDigest));
    return { ...result, permitTypedData: parseDocument(permitTypedData) };
  }
  ensure(!extraHours && !permitTypedData && !reply.permitDigest);
  return result;
}

// Never accept payment coordinates or authorizations from renderer IPC.
// The lifecycle credential is issued only on an explicitly enabled node.
async function payment(op: PurchaseContext, action: Action, opts: Options = {}, account?: LocalPaymentReply) {
  current(op);
  const { fleet, hours = 0, purpose = "", maxWei = "", proof } = opts;
  return withSession(op.profile, op.signal, 36_000, async (session, target) => {
    ensure(op.expected.profile === target.profile);
    const signed = await sign(session, target, "lifecycle", agentMethods.payment, header =>
      toBinary(LocalPaymentRequestSchema, create(LocalPaymentRequestSchema, {
        header, action, purpose, hours, maxWei,
        ...(fleet ? { agent: Buffer.from(fleet.agent, "hex"), release: Buffer.from(fleet.release, "hex") } : {}),
        ...(proof ? { signature: proof.subarray(0, 65), permitSignature: proof.subarray(65) } : {}),
      })));
    try {
      ensure(signed.generation === op.expected.generation);
      current(op);
      const raw = await unary(session, signed.path, signed.request, 34_000);
      const r = fromBinary(LocalPaymentReplySchema, raw, { readUnknownFields: false });
      const addresses = [r.payer, r.token, r.sponsor, r.escrow];
      ensure(raw.equals(toBinary(LocalPaymentReplySchema, r)) && r.generation === signed.generation &&
        r.requestId === signed.requestId && r.profile === target.profile && r.action === action &&
        r.chainId === 31337n && addresses.every(address) && new Set(addresses).size === 4 &&
        r.agent === (fleet?.agent ?? "") && r.release === (fleet?.release ?? "") &&
        (!hours || r.hours === hours) && (!maxWei || r.costWei === maxWei) &&
        r.allowanceWei === "0" && [r.balanceWei, r.depositedWei, r.spentWei, r.refundedWei, r.costWei].every(units) &&
        BigInt(r.spentWei) + BigInt(r.refundedWei) <= BigInt(r.depositedWei) &&
        ["missing", "funded", "active", "refunded"].includes(r.state) &&
        (action === "prepare" || action === "challenge" || (!r.decision && !r.digest && !r.permitDigest && !r.typedData && !r.permitTypedData)));
      if (account) ensure(account.payer === r.payer && account.sponsor === r.sponsor && account.token === r.token && account.escrow === r.escrow);
      current(op);
      return r;
    } finally {
      signed.request.fill(0);
    }
  });
}

async function consent(op: PurchaseContext, title: string, detail: string, button: string) {
  current(op);
  ensure(await op.confirm(title, detail, button), "cancelled");
  current(op);
}

async function approve(op: PurchaseContext, account: LocalPaymentReply, decision: BrowserDecision) {
  current(op);
  const proof = await op.signWallet(decision);
  try {
    ensure(proof.length === (decision.permitTypedData ? 130 : 65), "wallet");
    const action = decision.typedData ? "authorize" : "pair";
    ensure((await payment(op, action, { proof }, account)).paired, "wallet");
  } finally {
    proof.fill(0);
  }
}

async function roster(op: PurchaseContext) {
  current(op);
  const list = await listAgents(op.profile, op.signal, op.expected);
  current(op);
  ensure(list.generation === op.expected.generation);
  return list.fleets;
}

async function ready(op: PurchaseContext, fleet: WasmFleet, active: boolean) {
  const until = Date.now() + 85_000;
  do {
    const next = (await roster(op)).find(a => a.agent === fleet.agent);
    ensure(next && next.release === fleet.release && next.owner === fleet.owner && next.component === fleet.component);
    if (next.state === (active ? "serving" : "ready") && next.slots.every(s => !s.replacement)) return next;
    ensure(next.running, "proof");
    await delay(500, undefined, { signal: op.signal });
  } while (Date.now() < until);
  throw new PurchaseFailure("proof");
}

function identity(fleet: WasmFleet) {
  return [`${fleet.name} · ${fleet.routes.join(", ")}`, ...siteReview(fleet), `Agent\n${fleet.agent}`,
    `Release SHA-256\n${fleet.release}`, `Owner\n${fleet.owner}`].join("\n\n");
}

export async function purchase(op: PurchaseContext, args: PurchaseArgs): Promise<void> {
  const [action, target, total] = args;
  const account = await payment(op, "balance");
  const send = (method: Action, options?: Options) => payment(op, method, options, account);
  const builtIn = op.signer === "kit";
  const accountInfo = `${builtIn ? "Built-in test wallet" : "Browser wallet"} · local chain 31337\nPayer\n${account.payer}\n\nGas sponsor\n${account.sponsor}`;
  if (action === "disconnect") {
    await consent(op, "Disconnect the test wallet?", `Discard the pairing and pending approvals.\n\n${accountInfo}`, "Disconnect");
    ensure(!(await send("disconnect")).paired);
    return;
  }
  if (action === "pair") {
    await consent(op, builtIn ? "Pair your built-in test wallet?" : "Open your browser wallet?",
      `Pair for 15 minutes. Use a disposable account only.\n\n${accountInfo}`, "Pair");
    await approve(op, account, checkedDecision(await send("challenge")));
    return;
  }
  ensure(account.paired, "wallet");
  ensure(target && action !== "cancel");
  const name = typeof target === "string" ? target : target.name;
  const matches = (await roster(op)).filter(a => a.name === name);
  let fleet: WasmFleet;
  if (action === "deploy") {
    ensure(!matches.length);
    const build = await op.selectBuild(target.input);
    const owner = await op.selectOwner(build.buildDir);
    ensure(owner.generation === op.expected.generation, "owner");
    // Reserve room for signing and later extension. Hours billed are always
    // the separate, explicitly quoted term selected by the user.
    const lifetime = Math.min(8784, target.hours + 24);
    await consent(op, `Prepare ${name} on three providers?`,
      [`Public route “${build.route}”. The probe and replies are public. Each clone may use 512 MiB.`,
        `Signed runtime limit ${lifetime} hours. Initial purchase ${target.hours} hours. No charge until you approve the quote.`,
        `Component SHA-256\n${build.component}`, `Receipt SHA-256\n${build.receipt}`, `Owner\n${owner.key}`].join("\n\n"), "Prepare");
    const draft = await prepareAgent(op.profile, op.signal, { ...build, name, input: target.input, owner: owner.key },
      { ...op.expected, seconds: lifetime * 3600 });
    fleet = draft.fleet;
    ensure(createHash("sha256").update(draft.payload).digest("hex") === fleet.release &&
      fleet.routes.length === 1 && fleet.routes[0] === build.route, "build");
  } else {
    const found = matches[0];
    ensure(matches.length === 1 && found);
    fleet = found;
  }
  const status = () => send("status", { fleet });
  let state = await status();
  if (action === "refund") {
    if (state.state === "refunded") return;
    ensure(state.state === "funded" || state.state === "active");
    const refund = BigInt(state.depositedWei) - BigInt(state.spentWei);
    await consent(op, `Stop ${name} and close its reservation?`,
      [`Up to ${amount(String(refund))} will return to the payer. Confirmed payouts reduce the refund.`,
        "Stopping comes first. If you cancel signing, the agent stays stopped and you can retry the refund.",
        accountInfo, identity(fleet)].join("\n\n"), "Stop and refund");
    if (fleet.running) fleet = await changeAgent(op.profile, op.signal, fleet, "stop", 0, op.expected);
    ensure(!fleet.running);
    await approve(op, account, checkedDecision(await send("prepare", { fleet, purpose: "refund" }), "refund"));
    const receipt = await send("refund", { fleet });
    ensure(receipt.state === "refunded" && receipt.depositedWei === state.depositedWei &&
      BigInt(receipt.spentWei) + BigInt(receipt.refundedWei) === BigInt(receipt.depositedWei), "payment");
    return;
  }
  const hours = typeof target === "string" ? total : target.hours;
  ensure(hours && Number.isInteger(hours));
  if (action === "extend" || state.state === "missing") {
    const purpose = action === "extend" ? "extend" : "fund";
    ensure(purpose === "extend" ? state.state === "active" && hours > state.hours :
      state.state === "missing" && fleet.state === "prepared");
    const additional = hours - state.hours;
    const quote = await send("quote", { fleet, hours });
    const maxWei = quote.costWei;
    ensure(quote.state === state.state && BigInt(maxWei) > 0n && BigInt(maxWei) <= BigInt(quote.balanceWei), "payment");
    await consent(op, `Reserve ${amount(maxWei)} for ${name}?`,
      [`${additional} additional hours across three providers. ${hours} hours total. The sponsor pays gas.`,
        "Local test BUNKER only. Activation requires a separate approval.", accountInfo, identity(fleet)].join("\n\n"),
      builtIn ? "Review in signer" : "Review in wallet");
    const decision = await send("prepare", { fleet, hours, maxWei, purpose });
    ensure(decision.state === state.state && decision.depositedWei === state.depositedWei);
    await approve(op, account, checkedDecision(decision, purpose, additional));
    const receipt = await send(purpose, { fleet, hours, maxWei });
    ensure(receipt.state === (purpose === "extend" ? "active" : "funded") &&
      BigInt(receipt.depositedWei) === BigInt(state.depositedWei) + BigInt(maxWei), "payment");
    if (purpose === "extend") return;
    state = receipt;
  }
  ensure(state.state === "funded" && state.hours === hours);
  if (action === "resume") {
    const owner = await op.selectOwner();
    ensure(owner.key === fleet.owner && owner.generation === op.expected.generation, "owner");
  }
  if (fleet.state === "prepared") {
    await consent(op, "Sign the paid agent release?", `${identity(fleet)}\n\nThree providers will start. Requests remain blocked until activation.`, "Review signature");
    fleet = await approveAgent(op.profile, op.signal, fleet, undefined, op.expected);
  } else if (fleet.state === "stopped") {
    await consent(op, "Restart the funded agent?", identity(fleet), "Start");
    fleet = await changeAgent(op.profile, op.signal, fleet, "start", 0, op.expected);
  }
  fleet = await ready(op, fleet, false);
  const proof = await proveAgent(op.profile, op.signal, fleet, op.expected);
  await consent(op, `Activate ${name}?`, [identity(fleet), "All three providers are ready. Start the prepaid service clock and allow public requests.",
    `Activation SHA-256\n${proof.activation}`].join("\n\n"), "Review activation");
  await approve(op, account, checkedDecision(await send("prepare", { fleet, purpose: "activate" }), "activate"));
  current(op);
  fleet = await approveAgent(op.profile, op.signal, fleet, proof.activation, op.expected);
  await ready(op, fleet, true);
  const activated = await status();
  ensure(activated.state === "active" && activated.hours === hours && activated.depositedWei === state.depositedWei, "payment");
}
