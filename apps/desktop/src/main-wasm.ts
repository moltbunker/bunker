import { WasmPreparation } from "./main-wasm-setup";
import { SetupFailure } from "./main-wasm-tools";
import { type WasmSetupResult, setupArgs } from "./wasm-setup";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog } from "electron";
import { entryURL, origin } from "./assets";
import { changeAgent, listAgents } from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import { ControlError } from "./control/endpoint";
import {
  type WasmFleet,
  type WasmFleetChange,
  type WasmFleetResult,
  validFleetArgs,
} from "./wasm-bridge";

const denied = { ok: false, error: "denied" } as const;
const stale = { ok: false, error: "stale" } as const;
const unavailable = { ok: false, error: "unavailable" } as const;

function confirm(
  window: BrowserWindow,
  signal: AbortSignal,
  fleet: WasmFleet,
  action: WasmFleetChange,
  slot?: number,
) {
  const verb = { start: "Start", stop: "Stop", restart: "Restart", remove: "Remove" }[action];
  const message = {
    start: `Start ${fleet.name} on this Mac?`,
    stop: `Stop ${fleet.name} and its three clones?`,
    restart: `Restart clone ${slot} of ${fleet.name}?`,
    remove: `Remove ${fleet.name} from this Mac?`,
  }[action];
  const detail = {
    start: "Three clones start and replace each other if one fails. They can read requests and replies. The agent keeps running after you quit Bunker." +
      (fleet.active ? "" : " Requests stay blocked until you sign activation."),
    stop: "It stops answering requests. The signed release and its data stay on this Mac.",
    restart: "This clone briefly stops answering requests.",
    remove: "This deletes its clones, their keys and its signed release. You can’t undo this. Your build folder and owner vault stay.",
  }[action];
  return dialog.showMessageBox(window, {
    type: "question", buttons: ["Cancel", verb], defaultId: 0, cancelId: 0, signal, message,
    detail: [detail, `Owner key\n${fleet.owner}`, `Release SHA-256\n${fleet.release}`].join("\n\n"),
  });
}

// Report the node's refusal, not its reason. Nothing here is retried.
function failure(error: unknown): WasmFleetResult {
  if (error instanceof AgentFailure) {
    switch (error.code) {
      case "missing":
      case "state": return stale;
      default: return { ok: false, error: error.code };
    }
  }
  if (error instanceof ControlError) {
    switch (error.state) {
      case "denied": return denied;
      case "incompatible": return { ok: false, error: "invalid" };
      case "cancelled": return { ok: false, error: "cancelled" };
      default: return unavailable;
    }
  }
  return denied;
}

export function createWasmHandler(
  active: () => BrowserWindow | undefined,
  session: Session,
  profile: string | undefined,
  managed: boolean | undefined,
) {
  const preparation = new WasmPreparation();
  let pending: AbortController | undefined;
  let compiling: AbortController | undefined;
  const starts: number[] = [];

  async function dispatch(
    event: IpcMainInvokeEvent, preparing: boolean, args: unknown[],
  ): Promise<WasmFleetResult | WasmSetupResult> {
    if (!(preparing ? setupArgs(args) : validFleetArgs(args))) return { ok: false, error: "invalid" };
    const background = !preparing && args[0] === "list";
    try {
      const window = active();
      const { sender, senderFrame: frame } = event;
      if (!window || !frame) return denied;
      const controller = new AbortController();
      const { signal } = controller;
      const current = () =>
        !signal.aborted && window === active() && !window.isDestroyed() &&
        (background || (window.isVisible() && (preparing || window.isFocused()))) &&
        sender === window.webContents && !sender.isDestroyed() && sender.session === session &&
        !sender.isLoadingMainFrame() && !frame.detached && frame === sender.mainFrame &&
        frame.origin === origin && frame.url === entryURL;
      if (!current() || (preparing && !window.isFocused())) return denied;
      if (!profile || (preparing && !managed)) return unavailable;
      if (preparing && args[0] === "cancel-build") {
        if (!compiling || compiling !== pending || compiling.signal.aborted) return stale;
        compiling.abort();
        return { ok: true, cancelled: true };
      }
      const now = performance.now();
      while (starts[0] !== undefined && now - starts[0] >= 60_000) starts.shift();
      if (pending || starts.length >= 48) return { ok: false, error: "busy" };
      starts.push(now);
      pending = controller;
      try {
        if (preparing) {
          if (!managed || !setupArgs(args)) return denied;
          if (args[0] === "compile") compiling = controller;
          try {
            return await preparation.perform({ window, profile, signal, current }, args);
          } catch (error) {
            if (signal.aborted) return { ok: false, error: "cancelled" };
            throw error;
          }
        }
        if (!validFleetArgs(args)) return denied;
        const [action, agent, slot] = args;
        const { fleets, events } = await listAgents(profile, signal);
        if (!current()) return stale;
        if (action === "list") return { ok: true, fleets, events };
        const fleet = fleets.find((record) => record.agent === agent);
        if (!fleet || (action === "stop" || action === "restart") !== fleet.running) return stale;
        const answer = await confirm(window, signal, fleet, action, slot);
        if (!current()) return stale;
        if (answer.response !== 1) return { ok: false, error: "cancelled" };
        // The daemon enforces the release that the owner just reviewed.
        const result = await changeAgent(profile, signal, fleet, action, slot);
        return current() ? { ok: true, fleet: result } : stale;
      } finally {
        compiling = undefined;
        pending = undefined;
      }
    } catch (error) {
      if (preparing) return { ok: false, error: error instanceof SetupFailure ? error.code : "denied" };
      return failure(error);
    }
  }
  return {
    handle: (event: IpcMainInvokeEvent, ...args: unknown[]) => dispatch(event, false, args),
    setup: (event: IpcMainInvokeEvent, ...args: unknown[]) => dispatch(event, true, args),
    cancel: () => { pending?.abort(); preparation.cancelViewer(); },
  };
}
