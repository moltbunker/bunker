export const localWalletChannel = "bunker:local-wallet";

export type LocalOrder = {
  name: string;
  state: "missing" | "funded" | "active" | "refunded";
  hours: number;
  deposited: string;
  spent: string;
  refunded: string;
};

export type LocalWallet = {
  payer: string;
  balance: string;
  generation: string;
  orders: LocalOrder[];
} & ({ sponsor?: never; paired?: never } | { sponsor: string; paired: boolean });

export const units = (s: unknown): s is string =>
  typeof s === "string" && /^(0|[1-9][0-9]{0,77})$/.test(s) && BigInt(s) < 1n << 256n;

export const address = (s: unknown): s is string =>
  typeof s === "string" && /^0x[0-9a-f]{40}$/.test(s) && !/^0x0+$/.test(s);

export function validOrder(value: unknown): value is LocalOrder {
  if (!value || typeof value !== "object") return false;
  const r = value as Partial<LocalOrder>;
  if (r.state === "missing") return Object.keys(value).length === 6 && typeof r.name === "string" &&
    /^[a-z0-9][a-z0-9-]{0,62}$/.test(r.name) && r.hours === 0 && r.deposited === "0" && r.spent === "0" && r.refunded === "0";
  if (Object.keys(value).length !== 6 || typeof r.name !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(r.name) ||
      typeof r.hours !== "number" || !Number.isInteger(r.hours) || r.hours < 1 || r.hours > 8784 ||
      !units(r.deposited) || r.deposited === "0" || !units(r.spent) || !units(r.refunded)) return false;
  if (r.state === "refunded") return BigInt(r.deposited) === BigInt(r.spent) + BigInt(r.refunded);
  return (r.state === "active" || (r.state === "funded" && r.spent === "0")) &&
    r.refunded === "0" && BigInt(r.spent) <= BigInt(r.deposited);
}

export function validWallet(value: unknown): value is LocalWallet {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const w = value as Partial<LocalWallet>;
  const keys = ["payer", "balance", "generation", "orders"];
  if ("sponsor" in w || "paired" in w) {
    if (!address(w.sponsor) || w.sponsor === w.payer || typeof w.paired !== "boolean") return false;
    keys.push("sponsor", "paired");
  }
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)) &&
    address(w.payer) && units(w.balance) && units(w.generation) && w.generation !== "0" &&
    Array.isArray(w.orders) && w.orders.length <= 64 && w.orders.every(validOrder);
}
