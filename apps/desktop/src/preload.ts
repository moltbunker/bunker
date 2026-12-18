import { contextBridge, ipcRenderer } from "electron";
import { setupArgs, setupReply, wasmSetupChannel, type WasmSetupResult } from "./wasm-setup";
import {
  type AvailabilityView,
  type ProviderView,
  providerChannel,
  reviewChannel,
  type ReviewView,
  type DesktopBridge,
  type DeveloperFile,
  type DeveloperKind,
  developerFileChannel,
  developerReply,
  isDeveloperKind,
  type LocalPaperResult,
  localPaperChannel,
  validLocalPaperInput,
  availabilityChannel,
  isAvailabilityRole,
  type LaunchView,
  type PlanPreview,
  invalidateReadsChannel,
  isManifestText,
  menuScreens,
  showScreenChannel,
  launchChannel,
  previewChannel,
  startNodeChannel,
  statusChannel,
} from "./bridge";
import {
  type WasmFleetResult,
  fleetReply,
  validFleetArgs,
  wasmFleetChannel,
} from "./wasm-bridge";

// This is the entire privileged surface available in the isolated renderer.
// Never forward event objects, arbitrary argument lists or channel names.
if (
  process.isMainFrame &&
  process.sandboxed &&
  process.contextIsolated &&
  (process.platform === "darwin" || process.platform === "linux")
) {
  let pending = false;
  let readingLaunch = false;
  let readingAvailability = false;
  let readingPaper = false;
  let readingProvider = false;
  let readingReview = false;
  let choosingFile = false;
  let runningFleetRequest = false;
  let building = false;
  let setupClick: { action: string; agent: string | null; until: number } | undefined;
  let fleetClick: { action: string; agent: string | null; slot: string | null; until: number } | undefined;
  let activation: { kind: DeveloperKind; until: number } | undefined;
  let nodeClick = 0;
  let showing: ((event: unknown, name: unknown) => void) | undefined;
  if (process.platform === "darwin" && typeof window !== "undefined") {
    // Capture native clicks, including keyboard activation, in the isolated
    // world. A programmatic click cannot grant a picker request.
    window.addEventListener("click", (event) => {
      activation = undefined;
      fleetClick = undefined;
      setupClick = undefined;
      nodeClick = 0;
      if (!event.isTrusted || event.button !== 0 || choosingFile) return;
      const button = event.composedPath().find((node) => node instanceof HTMLButtonElement);
      if (!button || button.disabled) return;
      if (button.getAttribute("data-bunker-node") === "start") {
        nodeClick = performance.now() + 500;
        return;
      }
      const kind = button.getAttribute("data-bunker-open");
      const action = button.getAttribute("data-bunker-fleet");
      const setup = button.getAttribute("data-bunker-setup");
      const until = performance.now() + 500;
      if (setup) {
        if (!action && !kind && (setup === "cancel-build" ? building : !runningFleetRequest))
          setupClick = { action: setup, agent: button.getAttribute("data-bunker-agent"), until };
        return;
      }
      if (!action && isDeveloperKind(kind)) activation = { kind, until };
      if (!kind && action && !runningFleetRequest)
        fleetClick = {
          action, agent: button.getAttribute("data-bunker-agent"),
          slot: button.getAttribute("data-bunker-slot"), until,
        };
    }, true);
  }
  // The plan editor stays mounted to preserve its draft while Launch is open.
  const subscribers = new Set<() => void>();
  const bridge: DesktopBridge = {
    platform: process.platform,
    firstRun: process.argv.includes("--bunker-first-run"),
    appStart: process.argv.includes("--bunker-app-start"),
    async wasmSetup(...args: unknown[]): Promise<WasmSetupResult> {
      const click = setupClick;
      setupClick = undefined;
      if (!setupArgs(args)) return { ok: false, error: "invalid" };
      const cancel = args[0] === "cancel-build";
      if (cancel ? !building : runningFleetRequest) return { ok: false, error: "busy" };
      if (!click || click.action !== args[0] || performance.now() > click.until ||
          ((args[0] === "activate" || args[0] === "resume") && click.agent !== args[1]))
        return { ok: false, error: "denied" };
      runningFleetRequest = true;
      building = args[0] === "compile";
      try {
        return setupReply(args[0], await ipcRenderer.invoke(wasmSetupChannel, ...args));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        if (!cancel) {
          runningFleetRequest = false;
          building = false;
        }
      }
    },
    async wasmFleet(...args: unknown[]): Promise<WasmFleetResult> {
      const click = fleetClick;
      fleetClick = undefined;
      if (!validFleetArgs(args)) return { ok: false, error: "invalid" };
      if (runningFleetRequest) return { ok: false, error: "busy" };
      const [action, agent, slot] = args;
      if (
        action !== "list" &&
        (!click || click.action !== action || click.agent !== agent ||
          click.slot !== (slot ? String(slot) : null) ||
          performance.now() > click.until)
      ) return { ok: false, error: "denied" };
      runningFleetRequest = true;
      try {
        return fleetReply(action, await ipcRenderer.invoke(wasmFleetChannel, ...args));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        runningFleetRequest = false;
      }
    },
    async openDeveloperFile(...args: unknown[]): Promise<DeveloperFile> {
      const click = activation;
      activation = undefined;
      if (args.length !== 1 || !isDeveloperKind(args[0])) return { state: "denied" };
      if (choosingFile) return { state: "busy" };
      if (!click || click.kind !== args[0] || performance.now() > click.until)
        return { state: "denied" };
      choosingFile = true;
      try {
        return developerReply(args[0], await ipcRenderer.invoke(developerFileChannel, args[0]));
      } catch {
        return { state: "denied" };
      } finally {
        choosingFile = false;
      }
    },
    onReadInvalidated(callback, ...args: unknown[]) {
      if (args.length || typeof callback !== "function" || subscribers.size >= 3) {
        throw new Error("Invalid or excess read invalidation listener");
      }
      // Discard the privileged Electron event and never return the IPC emitter.
      const notify = () => {
        if (subscribers.has(notify)) callback();
      };
      ipcRenderer.on(invalidateReadsChannel, notify);
      subscribers.add(notify);
      return () => {
        if (!subscribers.delete(notify)) return;
        ipcRenderer.removeListener(invalidateReadsChannel, notify);
      };
    },
    onShowScreen(callback, ...args: unknown[]) {
      if (args.length || typeof callback !== "function" || showing) {
        throw new Error("Invalid or excess screen listener");
      }
      // Pass on only a known screen name, never the Electron event.
      const notify = (_event: unknown, name: unknown) => {
        const screen = menuScreens.find((item) => item === name);
        if (showing === notify && screen) callback(screen);
      };
      showing = notify;
      ipcRenderer.on(showScreenChannel, notify);
      return () => {
        if (showing !== notify) return;
        showing = undefined;
        ipcRenderer.removeListener(showScreenChannel, notify);
      };
    },
    async startNode(...args: unknown[]): Promise<boolean> {
      const until = nodeClick;
      nodeClick = 0;
      if (args.length || !until || performance.now() > until) return false;
      try {
        return (await ipcRenderer.invoke(startNodeChannel)) === true;
      } catch {
        return false;
      }
    },
    async getStatus(...args: unknown[]) {
      if (args.length) throw new Error("Status takes no arguments");
      return ipcRenderer.invoke(statusChannel);
    },
    async getAvailability(...args: unknown[]): Promise<AvailabilityView> {
      if (args.length !== 1 || !isAvailabilityRole(args[0])) return { ok: false, error: "invalid" };
      if (readingAvailability) return { ok: false, error: "busy" };
      readingAvailability = true;
      try {
        return await ipcRenderer.invoke(availabilityChannel, args[0]);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        readingAvailability = false;
      }
    },
    async queryLocalPaper(...args: unknown[]): Promise<LocalPaperResult> {
      if (args.length !== 2 || !validLocalPaperInput(args[0], args[1]))
        return { ok: false, error: "invalid" };
      if (readingPaper) return { ok: false, error: "busy" };
      readingPaper = true;
      try {
        return await ipcRenderer.invoke(localPaperChannel, args[0], args[1]);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        readingPaper = false;
      }
    },
    async getNodeReview(...args: unknown[]): Promise<ReviewView> {
      if (args.length) return { ok: false, error: "invalid" };
      if (readingReview) return { ok: false, error: "busy" };
      readingReview = true;
      try {
        return await ipcRenderer.invoke(reviewChannel);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        readingReview = false;
      }
    },
    async getProviderStatus(...args: unknown[]): Promise<ProviderView> {
      if (args.length) return { ok: false, error: "invalid" };
      if (readingProvider) return { ok: false, error: "busy" };
      readingProvider = true;
      try {
        return await ipcRenderer.invoke(providerChannel);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        readingProvider = false;
      }
    },
    async getLaunch(...args: unknown[]): Promise<LaunchView> {
      if (args.length) return { ok: false, error: "invalid" };
      if (readingLaunch) return { ok: false, error: "busy" };
      readingLaunch = true;
      try {
        return await ipcRenderer.invoke(launchChannel);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        readingLaunch = false;
      }
    },
    async previewPlan(...args: unknown[]): Promise<PlanPreview> {
      if (pending) return { ok: false, error: "busy" };
      if (args.length !== 1 || !isManifestText(args[0])) return { ok: false, error: "invalid" };
      pending = true;
      try {
        return await ipcRenderer.invoke(previewChannel, args[0]);
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        pending = false;
      }
    },
  };
  contextBridge.exposeInMainWorld("bunker", Object.freeze(bridge));
}
