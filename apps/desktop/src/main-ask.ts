import { createHash } from "node:crypto";
import type { Connection } from "@bunker/schemas";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog } from "electron";
import { readStatus } from "./access";
import { type AskRequest, type AskResult, validAsk } from "./ask-bridge";
import { listAgents } from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import { canAsk, queryAgent } from "./control/ask";
import { ControlError } from "./control/endpoint";

const denied = { ok: false, error: "denied" } as const;
const stale = { ok: false, error: "stale" } as const;
const cancelled = { ok: false, error: "cancelled" } as const;

function failure(error: unknown): AskResult {
  if (error instanceof AgentFailure) {
    if (error.code === "missing" || error.code === "state") return stale;
    if (error.code === "invalid" || error.code === "busy") return { ok: false, error: error.code };
    return { ok: false, error: "unavailable" };
  }
  if (error instanceof ControlError) {
    switch (error.state) {
      case "denied": return denied;
      case "cancelled": return cancelled;
      case "timeout": return { ok: false, error: "timeout" };
      case "native":
      case "unavailable": return { ok: false, error: "unavailable" };
    }
  }
  return { ok: false, error: "failed" };
}

// Escape line breaks so input cannot pose as another line in the native
// review. Long messages have a bounded preview and a digest over all bytes.
function review(q: AskRequest) {
  const size = Buffer.byteLength(q.input, "utf8");
  const message = size <= 512 ? JSON.stringify(q.input)
    : [`Preview of ${size} bytes`, `${JSON.stringify(Array.from(q.input.slice(0, 240)).slice(0, 120).join(""))}…`,
      "Full message SHA-256", createHash("sha256").update(q.input).digest("hex")].join("\n");
  return [
    "Hosts can read the message and the reply. Never include a password, key or other secret.",
    `Agent\n${q.agent}`, `Release SHA-256\n${q.release}`, `Public message\n${message}`,
  ].join("\n\n");
}

export function createAskHandler(
  active: () => BrowserWindow | undefined, session: Session, profile: string | undefined, snapshot: () => Connection,
) {
  let pending: AbortController | undefined;
  async function handle(event: IpcMainInvokeEvent, ...args: unknown[]): Promise<AskResult> {
    const frame = event.senderFrame;
    const window = active();
    if (!window || !frame || !window.isFocused() || !window.isVisible() || event.sender.session !== session ||
        event.sender.isLoadingMainFrame() || args.length !== 1 || !validAsk(args[0])) return denied;
    if (!profile) return { ok: false, error: "unavailable" };
    if (pending) return { ok: false, error: "busy" };
    const q = { ...args[0] };
    const controller = new AbortController();
    const { signal } = controller;
    pending = controller;
    const timeout = setTimeout(() => controller.abort("timeout"), 120_000);
    const aborted = (): AskResult => signal.reason === "timeout" ? { ok: false, error: "timeout" } : cancelled;
    try {
      let before: Connection;
      try { before = readStatus(event, [], window.webContents, snapshot()); }
      catch { return denied; }
      if (before.state !== "online") return { ok: false, error: "unavailable" };
      const expected = { profile: before.status.profile, generation: BigInt(before.status.generation) };
      const current = () => {
        try {
          if (signal.aborted || window !== active() || window.isDestroyed() || !window.isVisible() ||
              frame.detached || frame !== event.sender.mainFrame || event.sender.isLoadingMainFrame()) return false;
          const now = readStatus(event, [], window.webContents, snapshot());
          return now.state === "online" && now.status.profile === expected.profile &&
            BigInt(now.status.generation) === expected.generation;
        } catch { return false; }
      };
      const list = await listAgents(profile, signal, expected);
      const fleet = list.fleets.find(item => canAsk(item, q));
      if (signal.aborted) return aborted();
      if (!current() || !window.isFocused() || list.generation !== expected.generation || !fleet) return stale;
      const choice = await dialog.showMessageBox(window, {
        type: "warning", buttons: ["Cancel", "Send public message"], cancelId: 0, defaultId: 0, signal,
        message: `Send to ${fleet.name} on route ${q.route}?`, detail: review(q),
      });
      if (signal.aborted) return aborted();
      if (!current() || !canAsk(fleet, q)) return stale;
      if (choice.response !== 1) return cancelled;
      const result = await queryAgent(profile, expected, fleet, q, signal, current);
      if (signal.aborted) return aborted();
      return current() ? result : stale;
    } catch (error) {
      return signal.aborted ? aborted() : failure(error);
    } finally {
      clearTimeout(timeout);
      controller.abort();
      pending = undefined;
    }
  }
  return { handle, cancel: () => pending?.abort() };
}
