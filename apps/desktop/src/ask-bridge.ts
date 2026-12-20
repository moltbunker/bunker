// Public messages only. The desktop never gets a path, authority, arbitrary
// RPC method, binary guest output or permission to read the private store.
export const askChannel = "bunker:ask-agent";
export const maxAskBytes = 256 * 1024;
export type AskRequest = { agent: string; release: string; route: string; input: string };
const errors = ["busy", "denied", "unavailable", "failed", "cancelled", "stale", "timeout", "invalid"] as const;
export type AskError = typeof errors[number];
export type AskAnswer = {
  ok: true; agent: string; release: string; route: string; slot: number;
  provider: string; bytes: number; reply?: string;
};
export type AskResult = AskAnswer | { ok: false; error: AskError };
export type AskCall = (request: AskRequest) => Promise<AskResult>;

const pin = (s: unknown) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s) && !/^0+$/.test(s);
const route = (s: unknown) => typeof s === "string" && /^[a-z][a-z0-9-]{0,62}$/.test(s);
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const exact = (v: Record<string, unknown>, fields: string[]) =>
  Object.keys(v).length === fields.length && fields.every(key => Object.hasOwn(v, key));

// Match the CLI's printable text policy. Don't render terminal controls,
// malformed Unicode or direction overrides as part of the interface.
export function publicText(value: unknown): value is string {
  return typeof value === "string" && value.length <= maxAskBytes &&
    !/[^\p{L}\p{M}\p{N}\p{P}\p{S} \n\t]/u.test(value) && new TextEncoder().encode(value).length <= maxAskBytes;
}

export function validAsk(q: unknown): q is AskRequest {
  return object(q) && exact(q, ["agent", "release", "route", "input"]) && pin(q.agent) && pin(q.release) &&
    route(q.route) && publicText(q.input);
}

export function askReply(value: unknown): AskResult {
  const invalid = { ok: false, error: "failed" } as const;
  if (!object(value)) return invalid;
  if (value.ok === false) {
    for (const error of errors) if (value.error === error) return { ok: false, error };
    return invalid;
  }
  const fields = ["ok", "agent", "release", "route", "provider", "slot", "bytes"];
  if (Object.hasOwn(value, "reply")) fields.push("reply");
  if (value.ok !== true || !exact(value, fields) || !pin(value.agent) || !pin(value.release) || !route(value.route) ||
      !pin(value.provider) || ![1, 2, 3].some(slot => value.slot === slot) ||
      typeof value.bytes !== "number" || !Number.isSafeInteger(value.bytes) || value.bytes < 0 || value.bytes > maxAskBytes ||
      ("reply" in value ? !publicText(value.reply) || new TextEncoder().encode(value.reply).length !== value.bytes : !value.bytes))
    return invalid;
  return value as AskAnswer;
}
