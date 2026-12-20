import { isDeepStrictEqual } from "node:util";
import { ControlError } from "./control/endpoint";
import { address } from "./wallet-bridge";

export type BrowserDecision = {
  decision: string;
  payer: string;
  typedData?: object;
  permitTypedData?: object;
};

const cap = 100_000_000_000n * 10n ** 18n;
const word = (value: string | undefined) =>
  value !== undefined && /^0x[0-9a-f]{64}$/.test(value) && !/^0x0+$/.test(value);

function check(ok: unknown): asserts ok {
  if (!ok) throw new ControlError("incompatible");
}

function decimal(text: string | undefined, max = (1n << 64n) - 1n) {
  check(text && /^(0|[1-9][0-9]{0,29})$/.test(text) && BigInt(text) <= max);
  return BigInt(text);
}

function amount(value: bigint) {
  const units = value.toString().padStart(19, "0");
  const fraction = units.slice(-18).replace(/0+$/, "");
  return `${units.slice(0, -18) + (fraction ? `.${fraction}` : "")} BUNKER`;
}

function typed(
  name: string, version: string, verifyingContract: string, primaryType: string,
  values: [string, string, string][],
) {
  return {
    domain: { name, version, chainId: 31337, verifyingContract },
    primaryType,
    types: {
      EIP712Domain: [
        { name: "name", type: "string" }, { name: "version", type: "string" },
        { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" },
      ],
      [primaryType]: values.map(([name, type]) => ({ name, type })),
    },
    message: Object.fromEntries(values.map(([key, , value]) => [key, value])),
  };
}

// The daemon builds callHash from the pinned contract ABI. Check both document
// envelopes against its authenticated review before opening the browser. Do
// not pass extra wallet fields, methods or renderer-selected data through.
export function browserReview(request: BrowserDecision) {
  const { decision, payer, typedData, permitTypedData } = request;
  check(typeof decision === "string" && decision.length <= 960 && /^[a-zA-Z0-9:-]+$/.test(decision));
  const fields = decision.split(":");
  const [kind, chain, account, genesis, token, escrow, sponsor] = fields;
  check(chain === "31337" && account === payer && address(payer) && genesis && word(genesis) &&
    address(token) && address(escrow) && address(sponsor));
  const accounts = [payer, token, escrow, sponsor];
  check(new Set(accounts).size === accounts.length);
  const expires = Number(decimal(fields.at(-1), 253402300799n)) * 1000;
  const now = Date.now();
  if (expires <= now) throw new ControlError("timeout");
  check(expires <= now + 180_000);
  const details = [
    ["Payer", payer], ["Gas sponsor", sponsor], ["Escrow", escrow], ["BUNKER token", token], ["Genesis", genesis],
  ];
  if (kind === "Bunker-local-pair-v1") {
    const [, , , , , , , profile, challenge] = fields;
    check(fields.length === 10 && profile && word(profile) && challenge && word(challenge) &&
      typedData === undefined && permitTypedData === undefined);
    details.push(["Profile", profile], ["Challenge", challenge]);
    return {
      payer, expires, details, title: "Pair test wallet", button: "Pair wallet",
      note: "Prove you control this address for 15 minutes. This signature cannot spend tokens.",
      personal: `0x${Buffer.from(decision, "utf8").toString("hex")}`,
    };
  }
  check(kind === "Bunker-local-pay-v1" && fields.length === 19);
  const [action, agent, release, first, second, third, rateText, hoursText, nonce, permitNonce, deadline] = fields.slice(7);
  check(action === "reserve" || action === "extend" || action === "activate" || action === "refund");
  check(agent && word(agent) && release && word(release) && address(first) && address(second) &&
    address(third) && new Set([...accounts, first, second, third]).size === 7);
  const rate = decimal(rateText, cap);
  const hours = decimal(hoursText, 8784n);
  const cost = rate * hours * 3n;
  const charge = action === "reserve" || action === "extend";
  check(rate > 0n && cost <= cap && (hours > 0n) === charge && nonce && permitNonce && deadline);
  decimal(nonce);
  check(decimal(permitNonce) === 0n || charge);
  const deadlineMs = Number(decimal(deadline, 253402300799n)) * 1000;
  if (deadlineMs <= now) throw new ControlError("timeout");
  const callHash = (typedData as { message?: { callHash?: unknown } } | undefined)?.message?.callHash;
  check(typeof callHash === "string" && word(callHash));
  const sponsored = typed("BunkerAgentEscrow", "2", escrow, "Sponsored", [
    ["payer", "address", payer], ["sponsor", "address", sponsor], ["nonce", "uint256", nonce],
    ["deadline", "uint256", deadline], ["callHash", "bytes32", callHash],
  ]);
  const permit = charge ? typed("Bunker Token", "1", token, "Permit", [
    ["owner", "address", payer], ["spender", "address", escrow], ["value", "uint256", String(cost)],
    ["nonce", "uint256", permitNonce], ["deadline", "uint256", deadline],
  ]) : undefined;
  check(isDeepStrictEqual(typedData, sponsored) && isDeepStrictEqual(permitTypedData, permit));
  const title = { reserve: "Reserve compute", extend: "Extend runtime", activate: "Activate agent", refund: "Refund unused BUNKER" }[action];
  const note = charge
    ? `${hours} ${action === "extend" ? "additional " : ""}${hours === 1n ? "hour" : "hours"} × 3 providers × ${amount(rate)} per provider-hour. Sign the operation and an exact token permit.`
    : action === "activate" ? "Start the prepaid service clock. No additional tokens will be reserved."
    : "Close this reservation and return the unsettled balance to the payer.";
  details.splice(1, 0, ["Agent", agent], ["Release", release]);
  details.push(["Provider 1", first], ["Provider 2", second], ["Provider 3", third],
    ["Call hash", callHash], ["Escrow nonce", nonce], ["Chain deadline", `${deadline} Unix seconds`]);
  if (permit) details.push(["Permit nonce", permitNonce], ["Permit amount", `${cost} wei`]);
  return {
    payer, details, title, note, amount: charge ? amount(cost) : "No new charge",
    expires: Math.min(expires, deadlineMs), button: "Approve in wallet",
    documents: permit ? [sponsored, permit] : [sponsored],
  };
}
