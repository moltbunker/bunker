// Public metadata and read-only addresses only. The renderer cannot provide
// a URL, a filesystem path, transaction details or a signing command.
export const creationsChannel = "bunker:creations";
export const categories = ["Research", "Monitoring", "Development", "Creative", "Other"] as const;
export type Category = (typeof categories)[number];
export type TokenDetails = { name: string; symbol: string; category: Category; description: string };
export type TokenDraft = TokenDetails & { id: string; createdAt: number; agent?: string };
export type Market = {
  poolId: string; agentId: string; name: string; symbol: string; creator: string; token: string;
  earned: string; claimed: string; claimable: string;
};
const kinds = ["launch", "claim", "buy", "sell", "swap", "hosting"] as const;
export type MarketEvent = { kind: (typeof kinds)[number]; hash: string; block: number; time: number };
export type AccountAction = "list" | "earnings" | "activity";
export type CreationRequest = { version: 1 } & (
  | ({ action: "prepare"; agent?: string } & TokenDetails)
  | { action: "drafts" }
  | { action: "resume"; id: string }
  | { action: "discard"; id: string }
  | { action: "launch" | "launch_status"; id: string; account: string }
  | { action: AccountAction; account: string }
  | { action: "claim"; account: string; poolId: string }
);
export type CreationData = {
  version: 1; action: CreationRequest["action"]; drafts?: TokenDraft[]; markets?: Market[]; events?: MarketEvent[];
  chainId?: 84532; deployment?: string; account?: string; agentId?: string;
  status?: "not_found" | "recent" | "finalized"; token?: string; poolId?: string;
};
const errors = ["denied", "unavailable", "busy", "invalid", "failed", "offline", "unconfigured"] as const;
export type CreationResult = { ok: true; data: CreationData; manual?: true } | { ok: false; error: (typeof errors)[number] };
export type CreationCall = (request: CreationRequest) => Promise<CreationResult>;

const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const exact = (v: Record<string, unknown>, fields: string[]) =>
  Object.keys(v).length === fields.length && fields.every(key => Object.hasOwn(v, key));
const id = (v: unknown) => typeof v === "string" && /^[a-f0-9]{32}$/.test(v);
const hash = (v: unknown): v is string => typeof v === "string" && /^0x[a-fA-F0-9]{64}$/.test(v) && !/^0x0+$/.test(v);
export const publicAccount = (v: unknown): v is string =>
  typeof v === "string" && /^0x[a-fA-F0-9]{40}$/.test(v) && !/^0x0+$/.test(v);
const integer = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const time = (v: unknown) => integer(v) && v > 0 && v <= 253402300799;
const amount = (v: unknown) => typeof v === "string" && /^(?:0|[1-9]\d{0,77})(?:\.\d{1,18})?$/.test(v);
const text = (v: unknown, limit: number): v is string => typeof v === "string" && v.length <= limit &&
  !/[<>\uFFFD\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(v) && new TextEncoder().encode(v).length <= limit;
const token = (v: Record<string, unknown>) => !!v.name && text(v.name, 48) && v.name === v.name.trim() &&
  typeof v.symbol === "string" && /^[A-Z][A-Z0-9]{1,9}$/.test(v.symbol);
const tokenFields = ["name", "symbol", "category", "description"];
export function validDetails(v: unknown): v is TokenDetails {
  return object(v) && token(v) && categories.some(c => c === v.category) && text(v.description, 1000);
}
function details(v: Record<string, unknown>, keys: string[]) {
  if ("agent" in v) {
    if (typeof v.agent !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(v.agent)) return false;
    keys.push("agent");
  }
  return exact(v, keys.concat(tokenFields)) && validDetails(v);
}
export function validCreationRequest(v: unknown): v is CreationRequest {
  if (!object(v) || v.version !== 1) return false;
  const keys = ["version", "action"];
  switch (v.action) {
    case "prepare": return details(v, keys);
    case "drafts": return exact(v, keys);
    case "resume":
    case "discard": return exact(v, [...keys, "id"]) && id(v.id);
    case "launch":
    case "launch_status": return exact(v, [...keys, "id", "account"]) && id(v.id) && publicAccount(v.account);
    case "claim": return exact(v, [...keys, "account", "poolId"]) && publicAccount(v.account) && hash(v.poolId);
    case "list":
    case "earnings":
    case "activity": return exact(v, [...keys, "account"]) && publicAccount(v.account);
    default: return false;
  }
}

// Bind a native click to the visible action and its complete input, including
// the account and pool. Never reuse a click after a form edit or a second call.
export function creationIntent(q: CreationRequest) {
  switch (q.action) {
    case "prepare": return JSON.stringify([q.action, q.agent, q.name, q.symbol, q.category, q.description]);
    case "drafts": return q.action;
    case "resume":
    case "discard": return JSON.stringify([q.action, q.id]);
    case "launch":
    case "launch_status": return JSON.stringify([q.action, q.id, q.account]);
    case "claim": return JSON.stringify([q.action, q.account, q.poolId]);
    default: return JSON.stringify([q.action, q.account]);
  }
}

function draft(v: unknown): v is TokenDraft {
  return object(v) && details(v, ["id", "createdAt"]) && id(v.id) && time(v.createdAt);
}
function market(v: unknown, account: string): v is Market {
  return object(v) && exact(v, ["poolId", "agentId", "name", "symbol", "creator", "token", "earned", "claimed", "claimable"]) &&
    hash(v.poolId) && hash(v.agentId) && token(v) && publicAccount(v.creator) && publicAccount(v.token) &&
    v.creator.toLowerCase() === account.toLowerCase() && amount(v.earned) && amount(v.claimed) && amount(v.claimable);
}
function event(v: unknown): v is MarketEvent {
  return object(v) && exact(v, ["kind", "hash", "block", "time"]) && kinds.some(k => k === v.kind) &&
    hash(v.hash) && integer(v.block) && time(v.time);
}

// reviewUrl is consumed only in main. It is never a valid IPC reply.
export function validCreations(q: CreationRequest, v: unknown): v is CreationData {
  if (!object(v) || v.version !== 1 || v.action !== q.action) return false;
  if (q.action === "discard") return exact(v, ["version", "action"]);
  if (q.action === "launch" || q.action === "launch_status") {
    const keys = ["version", "action", "chainId", "deployment", "account", "agentId", "drafts"];
    if (v.chainId !== 84532 || !hash(v.deployment) || v.deployment !== v.deployment.toLowerCase() ||
        !hash(v.agentId) || !publicAccount(v.account) || v.account !== q.account.toLowerCase() ||
        !Array.isArray(v.drafts) || v.drafts.length !== 1 || !draft(v.drafts[0]) || v.drafts[0].id !== q.id) return false;
    if (q.action === "launch") return exact(v, keys);
    if (v.status === "not_found") return exact(v, [...keys, "status"]);
    return (v.status === "recent" || v.status === "finalized") && exact(v, [...keys, "status", "token", "poolId"]) &&
      publicAccount(v.token) && hash(v.poolId);
  }
  const field = q.action === "activity" ? "events" : "account" in q ? "markets" : "drafts";
  const values = v[field];
  if (!exact(v, values === undefined ? ["version", "action"] : ["version", "action", field])) return false;
  const rows = values === undefined ? [] : values;
  if (!Array.isArray(rows)) return false;
  switch (q.action) {
    case "drafts": return rows.length <= 100 && rows.every(draft);
    case "prepare":
    case "resume": {
      const first: unknown = rows[0];
      if (rows.length !== 1 || !draft(first)) return false;
      return q.action === "resume" ? first.id === q.id :
        first.agent === q.agent && first.name === q.name && first.symbol === q.symbol &&
        first.category === q.category && first.description === q.description;
    }
    case "activity": return rows.length <= 100 && rows.every(event);
    case "claim": return rows.length === 1 && market(rows[0], q.account) && rows[0].poolId === q.poolId &&
      /[1-9]/.test(rows[0].claimable);
    default: return rows.length <= 1000 && rows.every(row => market(row, q.account));
  }
}

export function creationsReply(q: CreationRequest, value: unknown): CreationResult {
  if (object(value)) {
    if (value.ok === false) {
      for (const error of errors) if (value.error === error) return { ok: false, error };
    }
    if (value.ok === true && validCreations(q, value.data)) {
      if (q.action === "resume" && value.manual === true) return { ok: true, data: value.data, manual: true };
      if (value.manual === undefined) return { ok: true, data: value.data };
    }
  }
  return { ok: false, error: "invalid" };
}
