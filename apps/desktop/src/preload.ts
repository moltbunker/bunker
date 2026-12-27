import { contextBridge, ipcRenderer } from "electron";
import { askChannel, askReply, type AskResult, validAsk } from "./ask-bridge";
import { creationIntent, creationsChannel, creationsReply, type CreationResult, validCreationRequest } from "./creations-bridge";
import { kitPurchaseChannel, privateChannel, privateReply, validPrivateRequest, type PrivateResult } from "./private-bridge";
import { localWalletChannel, validWallet } from "./wallet-bridge";
import { purchaseArgs, purchaseChannel, purchaseReply, type PurchaseResult } from "./purchase-bridge";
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
  let listingFleet = false;
  let purchasing = false;
  let reviewing = false;
  type Click = { action: string; agent: string | null; until: number };
  let purchaseClick: (Click & { kit: boolean }) | undefined;
  let privateClick: Click | undefined;
  let askClick: { agent: string | null; release: string | null; route: string | null; until: number } | undefined;
  let asking = false;
  let creationClick: { intent: string; until: number } | undefined;
  let creating = false;
  let building = false;
  let setupClick: (Click & { release: string | null }) | undefined;
  let fleetClick: { action: string; agent: string | null; slot: string | null; until: number } | undefined;
  let activation: { kind: DeveloperKind; until: number } | undefined;
  let nodeClick = 0;
  let nodeAction: string | null = null;
  let showing: ((event: unknown, name: unknown) => void) | undefined;
  if (process.platform === "darwin" && typeof window !== "undefined") {
    // Capture native clicks, including keyboard activation, in the isolated
    // world. A programmatic click cannot grant a picker request.
    window.addEventListener("click", (event) => {
      activation = undefined;
      fleetClick = undefined;
      setupClick = undefined;
      purchaseClick = undefined;
      privateClick = undefined;
      askClick = undefined;
      creationClick = undefined;
      nodeClick = 0;
      if (!event.isTrusted || event.button !== 0 || choosingFile) return;
      const button = event.composedPath().find((node) => node instanceof HTMLButtonElement);
      if (!button || button.disabled) return;
      nodeAction = button.getAttribute("data-bunker-node");
      if (nodeAction) {
        nodeClick = performance.now() + 500;
        return;
      }
      const kind = button.getAttribute("data-bunker-open");
      const action = button.getAttribute("data-bunker-fleet");
      const setup = button.getAttribute("data-bunker-setup");
      const until = performance.now() + 500;
      const browser = button.getAttribute("data-bunker-purchase");
      const kit = button.getAttribute("data-bunker-kit-purchase");
      const personal = button.getAttribute("data-bunker-private");
      const creation = button.getAttribute("data-bunker-creation");
      if (creation) {
        if (!setup && !action && !kind && !browser && !kit && !personal && !button.getAttribute("data-bunker-ask") &&
            !creating && !runningFleetRequest) creationClick = { intent: creation, until };
        return;
      }
      if (button.getAttribute("data-bunker-ask") === "send") {
        if (!setup && !action && !kind && !browser && !kit && !personal && !asking && !runningFleetRequest)
          askClick = { agent: button.getAttribute("data-bunker-agent"), release: button.getAttribute("data-bunker-release"),
            route: button.getAttribute("data-bunker-route"), until };
        return;
      }
      if (personal) {
        if (!setup && !action && !kind && !browser && !kit && !runningFleetRequest)
          privateClick = { action: personal, agent: button.getAttribute("data-bunker-agent"), until };
        return;
      }
      if (browser && kit) return;
      const purchase = browser || kit;
      if (purchase) {
        if (!setup && !action && !kind && (purchase === "cancel" ? purchasing : !runningFleetRequest))
          purchaseClick = { action: purchase, agent: button.getAttribute("data-bunker-agent"), until, kit: !!kit };
        return;
      }
      if (setup) {
        if (!action && !kind && (setup === "cancel-build" ? building : !runningFleetRequest))
          setupClick = { action: setup, agent: button.getAttribute("data-bunker-agent"),
            release: button.getAttribute("data-bunker-release"), until };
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
  async function pay(kit: boolean, args: unknown[]): Promise<PurchaseResult> {
      const click = purchaseClick;
      purchaseClick = undefined;
      if (!purchaseArgs(args) || !click || click.kit !== kit || click.action !== args[0] || performance.now() > click.until ||
          click.agent !== (typeof args[1] === "string" ? args[1] : null)) return { ok: false, error: "denied" };
      const cancel = args[0] === "cancel";
      if (cancel ? !purchasing : runningFleetRequest) return { ok: false, error: "busy" };
      purchasing = runningFleetRequest = true;
      try {
        return purchaseReply(await ipcRenderer.invoke(kit ? kitPurchaseChannel : purchaseChannel, ...args));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        if (!cancel) purchasing = runningFleetRequest = false;
      }
  }
  const bridge: DesktopBridge = {
    async creations(...args: unknown[]): Promise<CreationResult> {
      const mark = creationClick;
      creationClick = undefined;
      const q = args[0];
      if (args.length !== 1 || !mark || !validCreationRequest(q) || creationIntent(q) !== mark.intent ||
          performance.now() > mark.until) return { ok: false, error: "denied" };
      if (creating || runningFleetRequest) return { ok: false, error: "busy" };
      creating = true;
      try {
        return creationsReply(q, await ipcRenderer.invoke(creationsChannel, q));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        creating = false;
      }
    },
    localPurchase: (...args) => pay(false, args),
    localKitPurchase: (...args) => pay(true, args),
    async askAgent(...args: unknown[]): Promise<AskResult> {
      const mark = askClick;
      askClick = undefined;
      const request = args[0];
      if (args.length !== 1 || !validAsk(request) || !mark || mark.agent !== request.agent ||
          mark.release !== request.release || mark.route !== request.route || performance.now() > mark.until)
        return { ok: false, error: "denied" };
      if (asking || runningFleetRequest) return { ok: false, error: "busy" };
      asking = true;
      try {
        return askReply(await ipcRenderer.invoke(askChannel, request));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        asking = false;
      }
    },
    async privateAction(...args: unknown[]): Promise<PrivateResult> {
      const click = privateClick;
      privateClick = undefined;
      const request = args[0];
      if (args.length !== 1 || !validPrivateRequest(request) || !click || click.action !== request.action ||
          click.agent !== (request.agent ?? null) || performance.now() > click.until) return { ok: false, error: "denied" };
      if (runningFleetRequest || building) return { ok: false, error: "busy" };
      reviewing = runningFleetRequest = true;
      try {
        return privateReply(request.action, await ipcRenderer.invoke(privateChannel, request));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        reviewing = runningFleetRequest = false;
      }
    },
    async localWallet(...args: unknown[]) {
      if (args.length) return undefined;
      try {
        const wallet: unknown = await ipcRenderer.invoke(localWalletChannel);
        return validWallet(wallet) ? wallet : undefined;
      } catch {
        return undefined;
      }
    },
    platform: process.platform,
    creationsLab: process.argv.includes("--bunker-creations-lab"),
    firstRun: process.argv.includes("--bunker-first-run"),
    appStart: process.argv.includes("--bunker-app-start"),
    async wasmSetup(...args: unknown[]): Promise<WasmSetupResult> {
      const click = setupClick;
      setupClick = undefined;
      if (!setupArgs(args)) return { ok: false, error: "invalid" };
      const cancel = args[0] === "cancel-build";
      if (cancel ? !building : runningFleetRequest || listingFleet) return { ok: false, error: "busy" };
      if (!click || click.action !== args[0] || performance.now() > click.until ||
          (args[0] === "site-serve" && (click.agent !== args[1] || click.release !== args[2])) ||
          ((args[0] === "activate" || args[0] === "resume" ||
            args[0] === "site-preview" || args[0] === "site-reserve") && click.agent !== args[1]))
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
      const [action, agent, slot] = args;
      // A foreground signer can take minutes. Keep the read-only roster
      // fresh without allowing another mutation to start.
      if (listingFleet || (runningFleetRequest && !(reviewing && action === "list")))
        return { ok: false, error: "busy" };
      if (
        action !== "list" &&
        (!click || click.action !== action || click.agent !== agent ||
          click.slot !== (slot ? String(slot) : null) ||
          performance.now() > click.until)
      ) return { ok: false, error: "denied" };
      // The background roster poll runs on every screen. Let a trusted
      // wallet click start while that read finishes, without releasing
      // the purchase lock when the read returns.
      if (action === "list") listingFleet = true;
      else runningFleetRequest = true;
      try {
        return fleetReply(action, await ipcRenderer.invoke(wasmFleetChannel, ...args));
      } catch {
        return { ok: false, error: "unavailable" };
      } finally {
        if (action === "list") listingFleet = false;
        else runningFleetRequest = false;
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
    async nodeAction(...args: unknown[]): Promise<boolean> {
      const until = nodeClick;
      nodeClick = 0;
      const action = args[0];
      if (args.length !== 1 || !until || performance.now() > until || action !== nodeAction ||
          (action !== "drain" && action !== "stop" && action !== "storage") || runningFleetRequest) return false;
      try {
        return (await ipcRenderer.invoke(startNodeChannel, action)) === true;
      } catch {
        return false;
      }
    },
    async startNode(...args: unknown[]): Promise<boolean> {
      const until = nodeClick;
      nodeClick = 0;
      if (args.length || nodeAction !== "start" || !until || performance.now() > until) return false;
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
