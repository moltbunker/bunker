import { isAbsolute, resolve } from "node:path";
import { type Connection, connection } from "@bunker/schemas";
import { entryURL, origin } from "./assets";

interface Frame {
  readonly url: string;
  readonly origin: string;
  readonly detached: boolean;
}
interface Sender {
  readonly mainFrame: Frame;
  isDestroyed(): boolean;
}
type Invocation = { sender: Sender; senderFrame: Frame | null };

// Bind the operation to one live, top-level renderer in our own window.
// Recheck the committed frame on every invocation, even after navigation.
export function readStatus(
  event: Invocation,
  args: unknown[],
  expected: Sender | undefined,
  current: Connection,
) {
  const frame = event.senderFrame;
  if (
    args.length ||
    !expected ||
    expected !== event.sender ||
    expected.isDestroyed() ||
    !frame ||
    frame.detached ||
    frame !== expected.mainFrame ||
    frame.origin !== origin ||
    frame.url !== entryURL
  ) {
    throw new Error("Status request denied");
  }
  const result = connection.safeParse(current);
  if (
    !result.success ||
    (result.data.state === "online" && result.data.status.capabilities !== 15)
  ) {
    throw new Error("Status unavailable");
  }
  return result.data;
}

// Parse explicit launches separately. An invalid selection must never
// fall back to the packaged Mac app’s local profile.
export function selectedProfile(args: string[]) {
  let profile: string | undefined;
  for (const [index, arg] of args.entries()) {
    if (arg !== "--profile" && !arg.startsWith("--profile=")) continue;
    if (profile !== undefined) return;
    profile = arg === "--profile" ? args[index + 1] : arg.slice("--profile=".length);
    if (!profile || !isAbsolute(profile) || profile.includes("\0") || resolve(profile) !== profile)
      return;
  }
  return profile;
}
