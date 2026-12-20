export const purchaseChannel = "bunker:local-purchase";
export type PurchaseArgs =
  | ["pair" | "disconnect" | "cancel"]
  | ["deploy", { name: string; input: string; hours: number }]
  | ["resume" | "extend", string, number]
  | ["refund", string];
const failures = ["busy", "unavailable", "denied", "cancelled", "stale", "wallet", "build", "owner", "payment", "proof"] as const;
export type PurchaseError = (typeof failures)[number];
export type PurchaseResult = { ok: true } | { ok: false; error: PurchaseError };
export type LocalPurchase = (...args: PurchaseArgs) => Promise<PurchaseResult>;

const hours = (n: unknown) => typeof n === "number" && Number.isInteger(n) && n > 0 && n <= 8783;

export function purchaseArgs(args: unknown[]): args is PurchaseArgs {
  const [action, target, total] = args;
  if (action === "pair" || action === "disconnect" || action === "cancel") return args.length === 1;
  if (action === "deploy") {
    if (args.length !== 2 || !target || typeof target !== "object" || Array.isArray(target)) return false;
    const draft = target as Record<string, unknown>;
    return Object.keys(draft).length === 3 && ["name", "input", "hours"].every(k => Object.hasOwn(target, k)) &&
      typeof draft.name === "string" && /^[a-z][a-z0-9-]{0,47}$/.test(draft.name) &&
      typeof draft.input === "string" && draft.input.length <= 1024 && !/[\0\p{Cs}]/u.test(draft.input) &&
      new TextEncoder().encode(draft.input).length <= 1024 && hours(draft.hours);
  }
  if (typeof target !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(target)) return false;
  return action === "refund" ? args.length === 2 :
    (action === "extend" || action === "resume") && args.length === 3 && hours(total);
}

export function purchaseReply(value: unknown): PurchaseResult {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const { ok, error } = value as { ok?: unknown; error?: PurchaseError };
    if (ok === true && Object.keys(value).length === 1) return { ok };
    if (ok === false && error && failures.includes(error) && Object.keys(value).length === 2) return { ok, error };
  }
  return { ok: false, error: "denied" };
}
