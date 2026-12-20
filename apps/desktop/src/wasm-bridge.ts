export const wasmFleetChannel = "bunker:wasm-fleet";
export const agentStates = [
  "prepared", "stopped", "starting", "ready", "serving", "degraded", "expired",
] as const;
export const cloneStates = [
  "stopped", "starting", "ready", "serving", "checking", "replacing", "failed",
] as const;
// Why the last start failed, in the order of the control protocol.
export const cloneProblems = ["", "capacity", "other"] as const;
// What the daemon saw happen, in the order of the control protocol's kinds.
export const agentEventKinds = [
  "clone-alive", "clone-dark", "deployed", "started", "stopped", "retired", "expired",
  "daemon-started", "daemon-stopped", "daemon-lost",
] as const;
// History only. Whether anything is alive now comes from the agents.
export type AgentEvent = {
  at: number;
  kind: (typeof agentEventKinds)[number];
  agent: string; // empty for the daemon's own events
  name: string;
  slot: number; // 1 to 3 for a clone, otherwise 0
  spare: boolean;
};
export type WasmFleetChange = "start" | "stop" | "restart" | "remove";
export type WasmFleetAction = "list" | WasmFleetChange;
export type WasmFleetArgs =
  | ["list"]
  | [Exclude<WasmFleetChange, "restart">, string]
  | ["restart", string, 1 | 2 | 3];
export type WasmFleetSlot = {
  slot: number;
  provider: string;
  spare: string;
  state: (typeof cloneStates)[number];
  replacement: boolean;
  restarts: number;
  problem: (typeof cloneProblems)[number];
};
export type WasmFleet = {
  name: string;
  state: (typeof agentStates)[number];
  owner: string;
  release: string;
  component: string;
  agent: string;
  routes: string[];
  // The assigned name follows the site. It says nothing about reachability.
  siteUrl?: string;
  created: number;
  expires: number;
  active: boolean;
  running: boolean;
  slots: WasmFleetSlot[];
  hosting?: { nodes: number; epoch: number; holders: number; confirmed: number };
  // One exact commit the source was fetched from, as
  // github.com/OWNER/REPO@COMMIT with an optional /FOLDER. Empty for a local
  // folder. The owner's signature does not cover it.
  source: string;
  // The branch or tag the daemon looks at for new commits, or HEAD. Empty
  // when the agent follows nothing.
  follow: string;
  // The newest other commit that was looked at, written like source. It is
  // not what runs. updateBuilt is false when it could not be built here.
  update: string;
  updateBuilt: boolean;
};

const fleetSource =
  /^github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}@[0-9a-f]{40}(?:\/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,8}$/;

// validFollow mirrors the daemon's rule: only an agent with a source follows,
// only a branch or a tag, and a newer version is another commit of the same
// repository and folder.
function validFollow(source: string, follow: unknown, update: unknown, built: unknown): boolean {
  if (typeof follow !== "string" || typeof update !== "string" || typeof built !== "boolean") return false;
  if (follow === "") return update === "" && !built;
  if (source === "" || !/^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/.test(follow) || follow.includes("..") || /^[0-9a-f]{40}$/.test(follow)) return false;
  if (update === "") return !built;
  const at = source.indexOf("@") + 1;
  return fleetSource.test(update) && !update.includes("..") && update !== source && update.length === source.length &&
    update.slice(0, at) === source.slice(0, at) && update.slice(at + 40) === source.slice(at + 40);
}

// sourceWords writes a source for a person: the repository, a short commit and the folder.
export function sourceWords(source: string): string {
  const at = source.indexOf("@");
  const folder = source.slice(at + 42);
  return `${source.slice(0, at)}, commit ${source.slice(at + 1, at + 13)}${folder ? `, folder ${folder}` : ""}`;
}
export type WasmFleetResult =
  | { ok: true; fleets: WasmFleet[]; events: AgentEvent[] }
  | { ok: true; fleet: WasmFleet }
  | { ok: false; error: (typeof fleetErrors)[number] };
const fleetErrors = [
  "cancelled", "denied", "busy", "unavailable", "invalid", "stale", "unsupported",
] as const;

export function validFleetArgs(
  args: unknown[],
): args is WasmFleetArgs {
  const [action, agent, slot] = args;
  if (action === "list") return args.length === 1;
  if (!pin(agent)) return false;
  if (action === "restart") return args.length === 3 && (slot === 1 || slot === 2 || slot === 3);
  return args.length === 2 && (action === "start" || action === "stop" || action === "remove");
}

function pin(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
}

function record(value: unknown, fields: number): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields;
}

// Keep diagnostics, local paths and future daemon fields out of the web view.
// The summary must also agree with the clones, whoever wrote it.
function consistent(fleet: WasmFleet) {
  const count = (state: WasmFleetSlot["state"]) => fleet.slots.filter((s) => s.state === state).length;
  const stopped = count("stopped") === 3;
  switch (fleet.state) {
    case "prepared": return stopped && !fleet.running && !fleet.active;
    case "stopped":
    case "expired": return stopped && !fleet.running;
    case "ready": return fleet.running && !fleet.active && count("ready") === 3;
    case "serving": return fleet.running && fleet.active && count("serving") === 3;
    default: return fleet.running && !stopped && count("serving") < 3;
  }
}

function validHosting(v: unknown) {
  if (!record(v, 4)) return false;
  const { nodes, epoch, holders, confirmed } = v;
  return typeof nodes === "number" && Number.isInteger(nodes) && nodes >= 0 && nodes <= 6 &&
    typeof epoch === "number" && Number.isSafeInteger(epoch) && epoch >= 0 &&
    typeof holders === "number" && Number.isInteger(holders) && holders >= 0 && holders <= Math.min(nodes, 4) &&
    typeof confirmed === "number" && Number.isInteger(confirmed) && confirmed >= 0 && confirmed <= nodes &&
    (epoch > 0 ? nodes > 0 : holders === 0 && confirmed === 0);
}

export function validFleet(value: unknown): value is WasmFleet {
  if (!value || typeof value !== "object") return false;
  const hosting = Object.hasOwn(value, "hosting");
  const site = Object.hasOwn(value, "siteUrl");
  if (
    !record(value, 16 + Number(hosting) + Number(site)) || (hosting && !validHosting(value.hosting)) ||
    typeof value.name !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(value.name) ||
    typeof value.source !== "string" ||
    (value.source !== "" && (!fleetSource.test(value.source) || value.source.includes(".."))) ||
    !validFollow(value.source, value.follow, value.update, value.updateBuilt) ||
    !agentStates.some((name) => name === value.state) ||
    !pin(value.owner) || !pin(value.release) || !pin(value.component) || !pin(value.agent) ||
    typeof value.active !== "boolean" || typeof value.running !== "boolean" ||
    typeof value.expires !== "number" || !Number.isSafeInteger(value.expires) ||
    value.expires <= 0 || value.expires > 253402300799 ||
    typeof value.created !== "number" || !Number.isSafeInteger(value.created) ||
    value.created <= 0 || value.created >= value.expires ||
    !Array.isArray(value.routes) || value.routes.length < 1 || value.routes.length > 8 ||
    value.routes.some((route) => typeof route !== "string" || !/^[a-z][a-z0-9-]{0,62}$/.test(route)) ||
    new Set(value.routes).size !== value.routes.length ||
    (site && (value.routes.length !== 1 || value.routes[0] !== "site" || typeof value.siteUrl !== "string" ||
      !/^https:\/\/[a-z]{4}-[a-z]{4}-[a-z2-7]{51}[aq]\.moltbunker\.dev\/$/.test(value.siteUrl))) ||
    !Array.isArray(value.slots) || value.slots.length !== 3
  ) return false;
  const keys = new Set([value.owner]);
  const slots = value.slots.every((slot, index) => {
    if (
      !record(slot, 7) || slot.slot !== index + 1 ||
      !cloneStates.some((name) => name === slot.state) ||
      !cloneProblems.some((name) => name === slot.problem) ||
      (slot.problem && slot.state !== "starting" && slot.state !== "replacing" && slot.state !== "failed") ||
      typeof slot.restarts !== "number" || !Number.isSafeInteger(slot.restarts) || slot.restarts < 0 ||
      typeof slot.replacement !== "boolean" || (!slot.spare && slot.replacement) ||
      !pin(slot.provider) || keys.has(slot.provider)
    ) return false;
    keys.add(slot.provider);
    if (slot.spare === "") return true;
    if (!pin(slot.spare) || keys.has(slot.spare)) return false;
    keys.add(slot.spare);
    return true;
  });
  return slots && consistent(value as WasmFleet);
}

function validList(value: unknown): value is WasmFleet[] {
  return Array.isArray(value) && value.length <= 64 && value.every(validFleet) &&
    new Set(value.map((fleet) => fleet.agent)).size === value.length;
}

export function validEvents(value: unknown): value is AgentEvent[] {
  let last = 0;
  return Array.isArray(value) && value.length <= 512 && value.every((event) => {
    if (
      !record(event, 6) || typeof event.at !== "number" || !Number.isSafeInteger(event.at) ||
      event.at <= 0 || event.at > 253402300799 || event.at < last ||
      typeof event.spare !== "boolean" || typeof event.name !== "string" ||
      typeof event.slot !== "number" || typeof event.agent !== "string"
    ) return false;
    last = event.at;
    const named = pin(event.agent) && /^[a-z0-9][a-z0-9-]{0,62}$/.test(event.name);
    const clone = event.slot === 1 || event.slot === 2 || event.slot === 3;
    switch (event.kind) {
      case "clone-alive": return named && clone;
      case "clone-dark": return named && clone && !event.spare;
      case "deployed": case "started": case "stopped": case "retired": case "expired":
        return named && event.slot === 0 && !event.spare;
      case "daemon-started": case "daemon-stopped": case "daemon-lost":
        return event.agent === "" && event.name === "" && event.slot === 0 && !event.spare;
    }
    return false;
  });
}

export function fleetReply(action: WasmFleetAction, value: unknown): WasmFleetResult {
  if (record(value, 3) && value.ok === true && action === "list" && validList(value.fleets) && validEvents(value.events))
    return { ok: true, fleets: value.fleets, events: value.events };
  if (record(value, 2)) {
    if (value.ok === true && action !== "list" && validFleet(value.fleet))
      return { ok: true, fleet: value.fleet };
    const error = value.ok === false && fleetErrors.find((name) => name === value.error);
    if (error) return { ok: false, error };
  }
  return { ok: false, error: "denied" };
}
