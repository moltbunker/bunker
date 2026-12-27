import type { Connection, PlanDraft, Platform } from "@bunker/schemas";
import type { WasmFleetArgs, WasmFleetResult } from "./wasm-bridge";
export type { WasmFleet, WasmFleetArgs, WasmFleetSlot, WasmFleetAction, WasmFleetResult } from "./wasm-bridge";

export const statusChannel = "bunker:local-status";
export const startNodeChannel = "bunker:start-node";
export const developerFileChannel = "bunker:open-developer-file";
export type DeveloperKind = "source" | "output";
export const developerExtensions = {
  source: ["rs", "ts", "wit", "yaml"],
  output: ["log"],
} as const;
export const developerByteLimit = { source: 128 * 1024, output: 64 * 1024 } as const;
export type DeveloperFile =
  | {
      state: "opened";
      kind: DeveloperKind;
      extension: (typeof developerExtensions)[DeveloperKind][number];
      text: string;
    }
  | { state: "cancelled" | "denied" | "busy" };

export function isDeveloperKind(value: unknown): value is DeveloperKind {
  return value === "source" || value === "output";
}

// Reconstruct the reply so neither a pathname nor an error object can cross
// the isolated bridge. Terminal control sequences are handled before display.
export function developerReply(kind: DeveloperKind, value: unknown): DeveloperFile {
  if (!value || typeof value !== "object" || Array.isArray(value)) return { state: "denied" };
  const file = value as Record<string, unknown>;
  const fields = Object.keys(file).length;
  if (fields === 1 && (file.state === "cancelled" || file.state === "busy"))
    return { state: file.state };
  const extension = developerExtensions[kind].find((item) => item === file.extension);
  if (
    fields !== 4 ||
    file.state !== "opened" ||
    file.kind !== kind ||
    !extension ||
    typeof file.text !== "string" ||
    file.text.length > developerByteLimit[kind] ||
    /[\0\p{Cs}]/u.test(file.text) ||
    new TextEncoder().encode(file.text).length > developerByteLimit[kind]
  )
    return { state: "denied" };
  return { state: "opened", kind, extension, text: file.text };
}

// The menu bar asks the window for one of these screens. Nothing else
// travels on the channel.
export const showScreenChannel = "bunker:show-screen";
export const menuScreens = ["wallet", "provide", "tor", "agents"] as const;
export type MenuScreen = (typeof menuScreens)[number];

export const previewChannel = "bunker:preview-plan";
export const availabilityChannel = "bunker:availability";
export const launchChannel = "bunker:launch-snapshot";
export const invalidateReadsChannel = "bunker:invalidate-reads";
export const manifestLimit = 128 * 1024;
export type PlanPreviewError =
  | "invalid"
  | "busy"
  | "unavailable"
  | "timeout"
  | "denied"
  | "incompatible"
  | "native"
  | "stale";

export type PlanPreview =
  | {
      ok: true;
      plan_sha256: string;
      plan: PlanDraft;
      profile: string;
      generation: string;
    }
  | { ok: false; error: PlanPreviewError };

// All three fields travel together. The clock bound is local policy, while
// the two UTC timestamps describe the recorded slot-one schedule.
export interface LaunchSchedule {
  handoverMS: string;
  scheduleExpiresMS: string;
  clockErrorMS: string;
}

export function validLaunchSchedule(schedule: LaunchSchedule, deadline: bigint): boolean {
  if (!schedule || typeof schedule !== "object" || Object.keys(schedule).length !== 3) return false;
  const { handoverMS, scheduleExpiresMS, clockErrorMS } = schedule;
  if (
    ![handoverMS, scheduleExpiresMS, clockErrorMS].every(
      (value) => typeof value === "string" && /^[1-9][0-9]{0,14}$/.test(value),
    )
  )
    return false;
  const cut = BigInt(handoverMS);
  const end = BigInt(scheduleExpiresMS);
  const error = BigInt(clockErrorMS);
  return (
    end <= 253_402_300_799_999n &&
    error <= 86_400_000n &&
    end - cut > 2n * error &&
    (deadline === 0n || (deadline > 0n && deadline <= cut - error))
  );
}

export type LaunchView =
  | { ok: false; error: PlanPreviewError }
  | {
      ok: true;
      profile: string;
      generation: string;
      deployment: string;
      plan: string;
      state: "pending" | "prepared" | "committed";
      activation?: string;
      selection?: string;
      release?: string;
      approval?: string;
      schedule?: LaunchSchedule;
      ready: number;
      retained: number;
      validUntilMS?: number;
    };

export type AvailabilityRole = "reader" | "standby";
export type AvailabilityView =
  | { ok: false; error: PlanPreviewError }
  | ({
      ok: true;
      profile: string;
      generation: string;
      release: string;
      activation: string;
      observedMS: number;
      handoverMS: number;
      cutoffMS: number;
      expiresMS: number;
      eligible: string;
      window: "eligible" | "cutoff" | "expired" | "clock_lost" | "before_start";
    } & (
      | {
          role: "reader";
          seeds: string;
          eligibleSeeds: string;
          quarantined: string;
          deferred: string;
          last?: {
            completedMS: number;
            outcome: "answered" | "missing" | "unavailable" | "canceled" | "deadline" | "denied";
            lookups: string;
            queries: string;
            directory: string;
            responder: string;
          };
        }
      | {
          role: "standby";
          stage:
            | "fetching"
            | "waiting_sources"
            | "waiting_capacity"
            | "retained"
            | "published"
            | "unavailable";
          verifiedMS: number;
          sources: string;
          exhausted: boolean;
        }
    ));

export function isAvailabilityRole(value: unknown): value is AvailabilityRole {
  return value === "reader" || value === "standby";
}

// Bound IPC before encoding. The daemon alone parses and normalizes YAML.
// In particular, never resolve the argument as a path or URI.
export function isManifestText(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= manifestLimit &&
    value.includes(":") &&
    !/(?![\t\n\r])[\uFFFD\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) &&
    new TextEncoder().encode(value).length <= manifestLimit
  );
}

export type LocalPaperRoute = "search" | "document";
export type LocalPaperResult =
  | { ok: true; route: LocalPaperRoute; reply: string; profile: string; generation: string }
  | { ok: false; error: PlanPreviewError | "missing" };

export const localPaperChannel = "bunker:local-paper";
export function validLocalPaperInput(route: unknown, value: unknown): boolean {
  if (typeof value !== "string" || !value.length || value.length > 256) return false;
  if (route === "document") return /^p[0-9]{3}$/.test(value);
  return route === "search" && !/[\p{Cc}\p{Cs}]/u.test(value) &&
    new TextEncoder().encode(value).length <= 256;
}

export const reviewChannel = "bunker:node-review";
export type ReleaseRecord = {
  network: string;
  agent: string;
  generation: string;
  digest: string;
  kind: "approved" | "activated" | "revoked" | "imported";
};
export type GrantRecord = {
  binding: "model-complete" | "email-send" | "repository-read";
  state: "current" | "future" | "expired";
  expires: string;
};
export type ReviewView = {ok: false; error: PlanPreviewError} | {
  ok: true; profile: string; generation: string;
  networkEnabled: boolean; connections: number; rejected: string; failed: string;
  paperEnabled: boolean; strikes: number; quarantined: number;
  agents: number; releases: ReleaseRecord[]; grants: GrantRecord[];
  pending: number; queued: number; uncertain: number; completed: number;
};

export const providerChannel = "bunker:provider-status";
export const providerReasons = [
  "ready", "disabled", "telemetry", "sleep", "memory", "disk", "battery", "capacity", "draining",
] as const;

export type ProviderView =
  | { ok: false; error: PlanPreviewError }
  | {
      ok: true;
      profile: string;
      generation: string;
      reason: (typeof providerReasons)[number];
      maxJobs: number;
      memoryBytes: number;
      storageBytes: number;
      trafficBytesPerSecond: number;
      heldJobs: number;
      heldMemoryBytes: number;
      heldStorageBytes: number;
      heldTrafficBytesPerSecond: number;
    };

export interface DesktopBridge {
  creations?: import("./creations-bridge").CreationCall;
  readonly creationsLab?: boolean;
  privateAction?: import("./private-bridge").PrivateCall;
  askAgent?: import("./ask-bridge").AskCall;
  localKitPurchase?: import("./purchase-bridge").LocalPurchase;
  localWallet?(): Promise<import("./wallet-bridge").LocalWallet | undefined>;
  localPurchase?: import("./purchase-bridge").LocalPurchase;
  wasmSetup?: import("./wasm-setup").WasmSetup;
  wasmFleet?(...args: WasmFleetArgs): Promise<WasmFleetResult>;
  // Asks the Mac to show its own question about starting the node. True means
  // the question was shown, never that the node started.
  startNode?(): Promise<boolean>;
  nodeAction?(action: "storage" | "drain" | "stop"): Promise<boolean>;
  openDeveloperFile(kind: DeveloperKind): Promise<DeveloperFile>;
  getNodeReview(): Promise<ReviewView>;
  getProviderStatus(): Promise<ProviderView>;
  queryLocalPaper(route: LocalPaperRoute, value: string): Promise<LocalPaperResult>;
  readonly platform: Platform;
  // This Mac had no daemon profile when the app started.
  readonly firstRun?: boolean;
  // True in the first window after the app started.
  readonly appStart?: boolean;
  getStatus(): Promise<Connection>;
  getLaunch(): Promise<LaunchView>;
  getAvailability(role: AvailabilityRole): Promise<AvailabilityView>;
  onReadInvalidated(callback: () => void): () => void;
  // Hears which screen the menu bar asked for. One listener at a time.
  onShowScreen?(callback: (screen: MenuScreen) => void): () => void;
  previewPlan(manifestYaml: string): Promise<PlanPreview>;
}
