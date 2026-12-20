import { type WasmFleet, validFleet } from "./wasm-bridge";

export const wasmSetupChannel = "bunker:wasm-setup";
// What the trial screen offers. Refuse any different terms from the daemon.
export const trialSeconds = 15 * 60;
export const agentLanguages = {
  c: { label: "C11", extension: "c" },
  rust: { label: "Rust", extension: "rs" },
  typescript: { label: "TypeScript", extension: "ts" },
  javascript: { label: "JavaScript", extension: "js" },
  python: { label: "Python", extension: "py" },
  go: { label: "Go via TinyGo", extension: "go" },
} as const;
export type AgentLanguage = keyof typeof agentLanguages;

export function validLanguage(language: unknown): language is AgentLanguage {
  return typeof language === "string" && Object.hasOwn(agentLanguages, language);
}

export type AgentDraft = {
  language: AgentLanguage;
  name: string;
  source: string;
  route: string;
  input: string;
  expected: string;
};
export type SetupArgs =
  | ["site-pack"]
  | ["site-preview" | "site-reserve", string]
  | ["site-serve", string, string]
  | ["source", AgentLanguage]
  | ["cancel-build"]
  | ["compile", AgentDraft]
  | ["test", string]
  | ["inspect" | "new-owner" | "open-owner"]
  | ["activate" | "release" | "resume", string];
export type WasmBuild = {
  language?: AgentLanguage;
  website?: true;
  component: string;
  receipt: string;
  source: string;
  route: string;
  input: string;
  expected: string;
};

export const siteProbe = "manifest";
export const siteSnapshot = { width: 640, height: 360 } as const;
export type SiteInfo = {
  component: string; receipt: string; manifest: string;
  files: number; pages: number; bytes: number;
};
export type SiteSelection = SiteInfo & { name: string; pixels: Uint8Array };

export function validSiteInfo(value: unknown): value is SiteInfo {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 6) return false;
  const info = value as SiteInfo;
  return digest(info.component) && digest(info.receipt) && digest(info.manifest) &&
    Number.isSafeInteger(info.files) && Number.isSafeInteger(info.pages) && Number.isSafeInteger(info.bytes) &&
    info.files >= info.pages && info.pages > 0 && info.files <= 1024 && info.bytes > 0 && info.bytes <= 63 * 1024 * 1024;
}

function validSelection(value: unknown): value is SiteSelection {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const { pixels, name, ...info } = value as SiteSelection;
  return validSiteInfo(info) && typeof name === "string" && /^[a-z0-9][a-z0-9-]{0,62}$/.test(name) &&
    pixels instanceof Uint8Array && pixels.byteLength === siteSnapshot.width * siteSnapshot.height * 4;
}

const failures = [
  "cancelled", "denied", "busy", "unavailable", "invalid", "stale",
  "input", "owner", "node", "proof", "destination", "signing", "build",
  "source", "compile", "capacity", "mismatch", "validation", "timeout", "test", "output", "site", "viewer",
] as const;
export type SetupError = (typeof failures)[number];
export type WasmSetupResult =
  | { ok: true; site: SiteSelection }
  | { ok: true; opened: true }
  // name is what the agent will be called: main takes it from the build folder.
  | { ok: true; build: WasmBuild; name: string; reply?: string }
  | { ok: true; source: string }
  | { ok: true; cancelled: true }
  | { ok: true; reply: string }
  | { ok: true; owner: string }
  | { ok: true; fleet: WasmFleet }
  | { ok: false; error: SetupError };
export type WasmSetup = (...args: SetupArgs) => Promise<WasmSetupResult>;

function bounded(value: unknown, limit: number): value is string {
  return typeof value === "string" && value.length <= limit &&
    !/[\0\p{Cs}]/u.test(value) && new TextEncoder().encode(value).length <= limit;
}

export function validAgentDraft(value: unknown): value is AgentDraft {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 6) return false;
  const draft = value as Record<string, unknown>;
  return validLanguage(draft.language) && typeof draft.name === "string" && /^[A-Za-z][A-Za-z0-9-]{0,47}$/.test(draft.name) &&
    typeof draft.route === "string" && /^[a-z][a-z0-9-]{0,62}$/.test(draft.route) &&
    bounded(draft.source, 65536) && draft.source.trim() !== "" &&
    bounded(draft.input, 1024) && bounded(draft.expected, 65536);
}

export function setupArgs(args: unknown[]): args is SetupArgs {
  const [action, input] = args;
  if (action === "site-pack") return args.length === 1;
  if (action === "site-serve") return args.length === 3 && digest(input) && digest(args[2]);
  if (action === "site-preview" || action === "site-reserve") return args.length === 2 && digest(input);
  if (action === "compile") return args.length === 2 && validAgentDraft(input);
  if (action === "release" || action === "test") return args.length === 2 && bounded(input, 1024);
  if (action === "source") return args.length === 2 && validLanguage(input);
  if (action === "activate" || action === "resume") return args.length === 2 && digest(input);
  return args.length === 1 &&
    (action === "cancel-build" || action === "inspect" || action === "new-owner" || action === "open-owner");
}

export function digest(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
}

export function validBuild(value: unknown): value is WasmBuild {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const b = value as Record<string, unknown>;
  if (Object.keys(b).length !== ("language" in b || "website" in b ? 7 : 6) ||
      ("website" in b && (b.website !== true || b.route !== "site" || b.source !== b.expected)) ||
      ("language" in b && !validLanguage(b.language))) return false;
  return digest(b.component) && digest(b.receipt) && digest(b.source) && digest(b.input) &&
    digest(b.expected) && typeof b.route === "string" && /^[a-z][a-z0-9-]{0,62}$/.test(b.route);
}

// Keep approval packets, vault locations and diagnostic text inside main.
export function setupReply(action: SetupArgs[0], value: unknown): WasmSetupResult {
  const denied = { ok: false, error: "denied" } as const;
  if (!value || typeof value !== "object" || Array.isArray(value)) return denied;
  const count = Object.keys(value).length;
  const result = value as Record<string, unknown>;
  const named = typeof result.name === "string" && /^[a-z0-9][a-z0-9-]{0,62}$/.test(result.name) ? result.name : undefined;
  if (action === "compile" && result.ok === true && count === 4 && named &&
      validBuild(result.build) && bounded(result.reply, 65536))
    return { ok: true, build: result.build, name: named, reply: result.reply };
  if ((action === "inspect" || action === "site-reserve") && result.ok === true && count === 3 && named &&
      validBuild(result.build) && (action !== "site-reserve" || result.build.website))
    return { ok: true, build: result.build, name: named };
  if (count !== 2) return denied;
  if (result.ok === false) {
    const error = failures.find((name) => name === result.error);
    return error ? { ok: false, error } : denied;
  }
  if (result.ok !== true) return denied;
  if (action === "site-pack" && validSelection(result.site)) return { ok: true, site: result.site };
  if ((action === "site-preview" || action === "site-serve") && result.opened === true) return { ok: true, opened: true };
  if (action === "source" && bounded(result.source, 65536) && result.source.trim())
    return { ok: true, source: result.source };
  if (action === "test" && bounded(result.reply, 65536)) return { ok: true, reply: result.reply };
  if (action === "cancel-build" && result.cancelled === true) return { ok: true, cancelled: true };
  if ((action === "new-owner" || action === "open-owner") && digest(result.owner))
    return { ok: true, owner: result.owner };
  if ((action === "release" || action === "activate" || action === "resume") && validFleet(result.fleet))
    return { ok: true, fleet: result.fleet };
  return denied;
}
