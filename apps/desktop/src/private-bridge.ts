// User gestures carry public identifiers and bounded operation arguments.
// The main process owns all paths. The foreground signer owns all credentials.
export const privateChannel = "bunker:private-action";
export const kitPurchaseChannel = "bunker:kit-purchase";
const verbs = [
  "owner-create", "kit-make", "kit-check", "kit-restore", "wallet-address", "discover",
  "init", "list", "put", "get", "delete", "renew", "recover", "handoff", "export", "erase", "run",
  "allow", "seal", "secret-list", "secret-set", "secret-grant", "secret-use",
  "secret-run", "secret-revoke", "secret-remove",
] as const;
export type PrivateAction = (typeof verbs)[number];
export type PrivateRequest = {
  action: PrivateAction;
  owner?: string;
  agent?: string;
  name?: string;
  revision?: number;
  days?: number;
  seconds?: number;
  artifact?: boolean;
  peer?: string;
  binding?: string;
  digest?: string;
};
export type PrivateReport = {
  owner?: string; kit?: string; address?: string; agents?: string[]; device?: string;
  writer?: string; revision?: number; expires?: number; warning?: string; bytes?: number;
  items?: { name: string; bytes: number; artifact: boolean }[];
  secrets?: { name: string; node?: string; binding?: string; until?: number; active: boolean }[];
  epoch?: number; holders?: number; nodes?: number; confirmed?: number; pending?: number;
};
const failures = ["denied", "cancelled", "unavailable", "busy", "failed", "stale", "timeout"] as const;
export type PrivateResult = { ok: true; report: PrivateReport } | { ok: false; error: (typeof failures)[number] };
export type PrivateCall = (request: PrivateRequest) => Promise<PrivateResult>;
const id = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v) && !/^0+$/.test(v);
const label = (v: unknown) => typeof v === "string" && /^[a-zA-Z][a-zA-Z0-9._-]{0,63}$/.test(v);
const name = (v: unknown) => typeof v === "string" && /^[a-zA-Z0-9._-]{1,128}$/.test(v) && v !== "." && v !== "..";
const count = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const object = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
function only(q: object, fields: string[]) {
  return Object.keys(q).every(k => fields.includes(k));
}

export function validPrivateRequest(q: unknown): q is PrivateRequest {
  if (!object(q) || !verbs.some(v => v === q.action)) return false;
  const action = q.action as PrivateAction;
  if (action.startsWith("kit-") || action === "wallet-address" || action === "owner-create") return only(q, ["action"]);
  if (!id(q.owner)) return false;
  if (action === "discover") return only(q, ["action", "owner"]);
  if (!id(q.agent)) return false;
  const fields = ["action", "owner", "agent"];
  if (["put", "run", "get", "delete"].includes(action) || action.startsWith("secret-") && action !== "secret-list") {
    if (!(action.startsWith("secret-") ? label(q.name) : name(q.name))) return false;
    fields.push("name");
  }
  if (["put", "run", "delete", "renew", "recover", "handoff", "erase"].includes(action)) {
    if (!count(q.revision, 1)) return false;
    fields.push("revision");
  }
  if (action === "init" || action === "renew") {
    if (!count(q.days, 1, 366)) return false;
    fields.push("days");
  }
  if (action === "put" && typeof q.artifact === "boolean") fields.push("artifact");
  if (action === "run" || action === "secret-run") {
    if (!id(q.digest)) return false;
    fields.push("digest");
  }
  if (action === "handoff" || ["secret-grant", "secret-use", "secret-run"].includes(action)) {
    if (!id(q.peer)) return false;
    fields.push("peer");
    if (action !== "handoff") {
      if (!label(q.binding) || action === "secret-run" && !/^[a-z][a-z0-9-]{0,62}$/.test(String(q.binding))) return false;
      fields.push("binding");
    }
  }
  if (action === "secret-grant") {
    if (!count(q.seconds, 1, 30 * 86400)) return false;
    fields.push("seconds");
  }
  return only(q, fields);
}

export function validPrivateReport(action: PrivateAction, v: unknown): v is PrivateReport {
  if (!object(v)) return false;
  if (action === "owner-create") return only(v, ["owner"]) && id(v.owner);
  if (action.startsWith("kit-")) return only(v, ["owner", "kit"]) && id(v.owner) && v.kit === action.slice(4);
  if (action === "wallet-address") return only(v, ["address"]) && typeof v.address === "string" &&
    /^0x[0-9a-fA-F]{40}$/.test(v.address) && !/^0x0+$/.test(v.address);
  if (action === "discover") return only(v, ["device", "agents"]) && id(v.device) &&
    (!("agents" in v) || Array.isArray(v.agents) && v.agents.length <= 1024 && v.agents.every(id));
  if (action === "allow" || action === "seal") return only(v, ["epoch", "holders", "nodes", "confirmed", "pending"]) &&
    count(v.epoch, 1) && count(v.nodes, 1, 6) && count(v.holders, 0, 4) &&
    count(v.confirmed, 0, v.nodes) && count(v.pending, 0, v.nodes) && v.pending + v.confirmed === v.nodes;
  if (action.startsWith("secret-")) {
    if (action !== "secret-list" || !("secrets" in v)) return !Object.keys(v).length;
    return only(v, ["secrets"]) && Array.isArray(v.secrets) && v.secrets.length <= 128 &&
      v.secrets.every(s => object(s) && label(s.name) && typeof s.active === "boolean" &&
        (only(s, ["name", "active"]) ? !s.active : only(s, ["name", "active", "node", "binding", "until"]) &&
          id(s.node) && label(s.binding) && count(s.until, 1)));
  }
  return only(v, ["revision", "writer", "device", "expires", "bytes", "items", "warning"]) &&
    count(v.revision, 1) && count(v.expires, 1) && (!("bytes" in v) || count(v.bytes, 0, 20 * 1024 ** 3)) &&
    (action === "get" ? !("writer" in v || "device" in v || "items" in v) : id(v.writer) && id(v.device)) &&
    (!("warning" in v) || ["expired, retained for 30 days from expiry", "expires within one day",
      "expires within seven days"].some(s => s === v.warning)) &&
    (!("items" in v) || Array.isArray(v.items) && v.items.length <= 1024 &&
      v.items.every(i => object(i) && only(i, ["name", "bytes", "artifact"]) &&
        name(i.name) && typeof i.artifact === "boolean" && count(i.bytes, 0, (i.artifact ? 100 : 1) * 1024 ** 2)));
}

export function privateReply(action: PrivateAction, reply: unknown): PrivateResult {
  if (object(reply) && only(reply, ["ok", "report"]) && reply.ok === true && validPrivateReport(action, reply.report))
    return { ok: true, report: reply.report };
  if (object(reply) && reply.ok === false) {
    for (const error of failures) if (error === reply.error) return { ok: false, error };
  }
  return { ok: false, error: "failed" };
}
