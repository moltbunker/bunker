import type { ProviderControlReply } from "./generated/bunker/control/v1/control_pb";

// Only the packaged main process consumes these results. Never present daemon
// output, paths or arbitrary error text to the operator.
export type ProviderCheck =
  | { state: "passed"; storageBytes: number }
  | {
      state: "capacity" | "telemetry" | "installation" | "timeout" | "upgrade" | "unknown";
    };

const MiB = 1 << 20;
const unknown: ProviderCheck = { state: "unknown" };

export function providerResult(reply: ProviderControlReply): ProviderCheck {
  const { action, state, preset, revision, storageBytes } = reply;
  if (action !== "check" || preset || revision) return unknown;
  if (state === "passed" && storageBytes >= 29083n && storageBytes <= 256n << 20n)
    return { state, storageBytes: Number(storageBytes) };
  if (storageBytes !== 0n) return unknown;
  switch (state) {
    case "capacity":
    case "telemetry":
    case "installation":
    case "timeout":
      return { state };
    default:
      return unknown;
  }
}

export function providerSummary(result: ProviderCheck) {
  switch (result.state) {
    case "passed": {
      const storage = Math.floor(result.storageBytes / MiB);
      return (
        "The validator accepted the paper index. The isolated worker returned p002 and p003.\n\n" +
        "Estimated capacity for one lease\n2 jobs  ·  1 GiB memory  ·  " +
        (storage === 0 ? "under 1 MiB" : `${storage} MiB`) +
        " storage  ·  1 MiB/s traffic limit\n\n" +
        "This estimate can change. The check did not reserve capacity or enable hosting."
      );
    }
    case "capacity":
      return "The Mac has too little available capacity or is on battery power. Plug it in, free memory and disk space, then try again.";
    case "telemetry":
      return "Bunker couldn’t get fresh resource and power readings. Keep the Mac awake, connect power and retry.";
    case "installation":
      return "Bunker couldn’t verify the paper index or run it in isolation. Retry with the original app and its matching worker and validator.";
    case "timeout":
      return "The check timed out. Close busy applications and try again.";
    case "upgrade":
      return "Update the Bunker app and restart the local node before checking provider capacity.";
    case "unknown":
      return "Bunker couldn’t confirm the result. Check the original app’s permissions and retry.";
  }
}
