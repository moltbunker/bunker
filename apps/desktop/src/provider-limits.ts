import type { MessageBoxOptions } from "electron";
import type { ProviderControlReply } from "./generated/bunker/control/v1/control_pb";

const presets = ["paused", "local", "standard", "expanded"] as const;
type Preset = (typeof presets)[number];
type Selection = "unset" | Preset;
export type Change = { preset: Preset; revision: string };
type Result =
  | { state: "ready"; preset: Selection; revision: string }
  | {
      state: "profile_busy" | "operator_settings" | "limits_conflict" | "upgrade" | "unknown";
    };

// Only the packaged main process has this function. The native menu supplies
// a fixed choice and the revision returned by the immediately preceding read.
export type ProviderLimits = (signal: AbortSignal, change?: Change) => Promise<Result>;
type Prompt = (options: MessageBoxOptions) => Promise<{ response: number }>;

const labels = {
  unset: "No preset",
  paused: "Paused",
  local: "Local",
  standard: "Standard",
  expanded: "Expanded",
} as const;

const details = {
  paused: "0 jobs · no memory, storage or traffic",
  local: "1 job · 512 MiB memory · 128 MiB storage · no traffic",
  standard: "2 jobs · 1 GiB memory · 256 MiB storage · 1 MiB/s traffic",
  expanded: "4 jobs · 2 GiB memory · 512 MiB storage · 1 MiB/s traffic",
} as const;

const failures = {
  upgrade: "Update the Bunker app and restart the local node before reviewing provider limits.",
  profile_busy: "This profile is in use. Drain and stop the node before changing limits.",
  operator_settings: "This profile uses operator settings. Manage its node.toml separately.",
  limits_conflict:
    "The settings changed during review. Reopen Provider limits to review the latest values.",
  unknown:
    "Check the profile permissions and use the original Bunker app. Reopen Provider limits to verify what was saved before trying again.",
} as const;

const unknown: Result = { state: "unknown" };

function isPreset(value: unknown): value is Preset {
  return presets.some((preset) => value === preset);
}

function validRevision(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

export function validChange(change: Change) {
  return isPreset(change.preset) && validRevision(change.revision);
}

export function limitsResult(reply: ProviderControlReply, change?: Change): Result {
  const { action, state, preset, revision, storageBytes } = reply;
  if (action !== (change ? "save" : "read") || storageBytes !== 0n) return unknown;
  if (state === "ready") {
    if (
      (preset !== "unset" && !isPreset(preset)) ||
      !validRevision(revision) ||
      (change && (change.preset !== preset || change.revision === revision))
    )
      return unknown;
    return { state, preset, revision };
  }
  if (preset || revision) return unknown;
  switch (state) {
    case "profile_busy":
    case "operator_settings":
    case "limits_conflict":
      return { state };
    default:
      return unknown;
  }
}

// The daemon enforces the same rule again while holding the profile lock.
export function paperLimitDenial(result: Result): string | undefined {
  if (result.state !== "ready") return failures[result.state];
  if (result.preset === "paused")
    return "Paused limits block the paper index. Choose Local or higher in Node → Provider limits, or start without the paper index.";
}

export async function editProviderLimits(
  profile: string,
  limits: ProviderLimits,
  show: Prompt,
  signal: AbortSignal,
) {
  const options = { defaultId: 0, cancelId: 0, noLink: true, signal };
  const notify = async (result: Result) => {
    if (signal.aborted) return;
    const saved = result.state === "ready";
    await show({
      ...options,
      type: saved ? "info" : "warning",
      message: saved ? "Provider limits saved" : "Provider limits unconfirmed",
      detail: saved
        ? `${labels[result.preset]} limits apply at the next start. Use Node → Start local node to continue. Hosting requires separate approval.`
        : failures[result.state],
      buttons: ["Done"],
    });
  };
  if (signal.aborted) return;
  const current = await limits(signal);
  if (signal.aborted) return;
  if (current.state !== "ready") return notify(current);
  const choice = await show({
    ...options,
    type: "question",
    message: "Choose provider limits",
    detail:
      `Current limits  ${labels[current.preset]}\n\n` +
      presets.map((preset) => `${labels[preset]}  ${details[preset]}`).join("\n") +
      "\n\nThese are ceilings for the next start. Saving leaves hosting off. Paused blocks the paper index.",
    buttons: ["Cancel", ...presets.map((preset) => labels[preset])],
  });
  const next = presets[choice.response - 1];
  if (signal.aborted || !next || next === current.preset) return;
  const confirm = await show({
    ...options,
    type: "question",
    message: `Save ${labels[next]} limits?`,
    detail:
      `${labels[current.preset]} → ${labels[next]}\n${details[next]}\nShutdown timeout  5 seconds\n\n` +
      (next === "paused"
        ? "The local paper index will be blocked."
        : "If you run the paper index, that session uses the Local limits.") +
      "\n\nThis saves node.toml for the next start. It grants no permission to host jobs or join a network.\n\n" +
      profile,
    buttons: ["Cancel", "Save limits"],
  });
  if (signal.aborted || confirm.response !== 1) return;
  await notify(await limits(signal, { preset: next, revision: current.revision }));
}
