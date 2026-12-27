import { randomBytes } from "node:crypto";
import { lstatSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { BrowserWindow, type Session, app, dialog, ipcMain, net, protocol, session } from "electron";
import { readStatus, selectedProfile } from "./access";
import { localWallet } from "./control/local-wallet";
import { localWalletChannel } from "./wallet-bridge";
import { createPurchaseHandler } from "./main-purchase";
import { purchaseChannel } from "./purchase-bridge";
import { kitPurchaseChannel, privateChannel } from "./private-bridge";
import { createPrivateHandler } from "./main-private";
import { createAskHandler } from "./main-ask";
import { askChannel } from "./ask-bridge";
import { createCreationsHandler, creationsLab } from "./main-creations";
import { creationsChannel } from "./creations-bridge";
import { assetPath, entryURL, origin } from "./assets";
import {
  availabilityChannel,
  developerFileChannel,
  invalidateReadsChannel,
  type MenuScreen,
  showScreenChannel,
  launchChannel,
  localPaperChannel,
  providerChannel,
  reviewChannel,
  previewChannel,
  startNodeChannel,
  statusChannel,
} from "./bridge";
import { createDeveloperHandler } from "./main-developer";
import { createLaunchHandler } from "./main-launch";
import { createLocalPaperHandler } from "./main-paper";
import { createPreviewHandler } from "./main-preview";
import { createWasmHandler } from "./main-wasm";
import { isSiteViewer } from "./site-viewer";
import { wasmSetupChannel } from "./wasm-setup";
import { wasmFleetChannel } from "./wasm-bridge";
import { checkLocalProvider, managedProfile, providerLimits, startLocalNode } from "./local-node";
import { isMenuWindow } from "./popover";
import { installTray } from "./tray";

// Only the Mac packaging hook supplies the exact local daemon fingerprint.
declare const __BUNKER_DAEMON_SHA256__: string;
declare const __BUNKER_WORKER_SHA256__: string;
declare const __BUNKER_VALIDATOR_SHA256__: string;

function nodeSelection(args: string[]) {
  if (typeof __BUNKER_DAEMON_SHA256__ !== "string" || !__BUNKER_DAEMON_SHA256__)
    return { profile: selectedProfile(args) };
  const digest = __BUNKER_DAEMON_SHA256__;
  const archive = app.getAppPath();
  if (
    args.some((a) => a === "--profile" || a.startsWith("--profile=")) ||
    process.platform !== "darwin" || process.arch !== "arm64" ||
    !/^[0-9a-f]{64}$/.test(digest) || !/^[0-9a-f]{64}$/.test(__BUNKER_WORKER_SHA256__) ||
    !/^[0-9a-f]{64}$/.test(__BUNKER_VALIDATOR_SHA256__) || basename(archive) !== "app.asar"
  ) {
    return { profile: selectedProfile(args) };
  }
  try {
    const profile = managedProfile(app.getPath("userData"));
    return {
      profile,
      managed: true,
      limits: providerLimits(dirname(archive), profile, digest),
      start: (signal: AbortSignal, paper: boolean, storage?: string) =>
        startLocalNode(dirname(archive), profile, digest, signal, paper ? __BUNKER_WORKER_SHA256__ : undefined, storage),
      check: (signal: AbortSignal) =>
        checkLocalProvider(dirname(archive), profile, digest, signal),
    };
  } catch {
    dialog.showErrorBox(
      "Local profile unavailable",
      "Check ownership and permissions on Bunker’s application data folder. Linked directories cannot be used.",
    );
    return { profile: undefined };
  }
}

app.enableSandbox();
protocol.registerSchemesAsPrivileged([
  { scheme: "bunker-app", privileges: { standard: true, secure: true } },
]);

let active: BrowserWindow | undefined;

// Target only the loaded main document of this app's isolated window.
// Invalidation carries no data. The renderer must read fresh status itself.
function invalidateWindow(local: Session) {
  try {
    if (!active || active.isDestroyed()) return;
    const sender = active.webContents;
    if (sender.isDestroyed() || sender.session !== local || sender.isLoadingMainFrame()) return;
    const frame = sender.mainFrame;
    if (!frame.detached && frame.url === entryURL && frame.origin === origin) {
      frame.send(invalidateReadsChannel);
    }
  } catch {
    // A renderer may disappear while its last request is being canceled.
  }
}

// True when this Mac had no daemon profile as the app started.
let firstRun = false;
// The first window of this start plays the whole opening. Later ones don't.
let opened = false;

// Opens the window at a screen the menu bar named.
function showScreen(local: Session, screen: MenuScreen) {
  showWindow(local);
  const sender = active?.webContents;
  if (!sender || sender.isDestroyed() || sender.session !== local) return;
  const send = () => {
    const frame = sender.isDestroyed() ? undefined : sender.mainFrame;
    if (frame && !frame.detached && frame.url === entryURL && frame.origin === origin) frame.send(showScreenChannel, screen);
  };
  if (sender.isLoadingMainFrame()) sender.once("did-finish-load", send);
  else send();
}

function showWindow(local: Session) {
  if (active && !active.isDestroyed()) {
    active.show();
    return;
  }
  const window = new BrowserWindow({
    title: "Bunker",
    width: 1280,
    height: 800,
    minWidth: 520,
    minHeight: 520,
    backgroundColor: "#050608",
    ...(process.platform === "darwin" && {
      frame: false,
      titleBarStyle: "hidden" as const,
      trafficLightPosition: { x: 16, y: 19 },
      movable: true,
      resizable: true,
    }),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: join(__dirname, "preload.cjs"),
      session: local,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
      webviewTag: false,
      devTools: false,
      additionalArguments: [...(firstRun ? ["--bunker-first-run"] : []), ...(opened ? [] : ["--bunker-app-start"]),
        ...(creationsLab ? ["--bunker-creations-lab"] : [])],
    },
  });
  if (process.platform === "darwin") window.setWindowButtonVisibility(true);
  active = window;
  opened = true;
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-navigate", (event) => event.preventDefault());
  window.webContents.on("will-frame-navigate", (event) => event.preventDefault());
  window.webContents.on("will-redirect", (event) => event.preventDefault());
  window.webContents.on("will-attach-webview", (event) => event.preventDefault());
  window.webContents.once("render-process-gone", () => {
    if (!window.isDestroyed()) window.destroy();
  });
  window.once("ready-to-show", () => window.show());
  window.once("closed", () => {
    if (active === window) active = undefined;
  });
  void window.loadURL(entryURL).catch(() => {
    if (!window.isDestroyed()) app.exit(1);
  });
}

void app.whenReady().then(() => {
  const local = session.fromPartition("bunker-desktop");
  local.setPermissionCheckHandler(() => false);
  local.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  local.on("will-download", (event) => event.preventDefault());
  local.webRequest.onBeforeRequest((request, callback) => {
    callback({ cancel: !assetPath(request.url) || request.method !== "GET" });
  });
  local.protocol.handle("bunker-app", async (request) => {
    const asset = assetPath(request.url);
    if (!asset || request.method !== "GET") return new Response(null, { status: 404 });
    const url = pathToFileURL(join(app.getAppPath(), ".vite", "renderer", asset));
    const response = await net.fetch(url.href);
    if (asset !== "index.html" || !response.ok) return response;
    // The local editor and terminal generate styles for the active viewport.
    // Grant only their style elements a fresh nonce for this document.
    const nonce = randomBytes(24).toString("base64");
    const html = (await response.text()).replaceAll("BUNKER_STYLE_NONCE", nonce);
    return new Response(html, {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
  });
  const { profile, start, check, limits, managed } = nodeSelection(process.argv.slice(1));
  firstRun = !!managed && !!profile && !lstatSync(profile, { throwIfNoEntry: false });
  const snapshot = () => readTray();
  const preview = createPreviewHandler(profile, () => active?.webContents, snapshot);
  const developer = createDeveloperHandler(() => active, local);
  const fleet = createWasmHandler(() => active, local, profile, managed);
  const purchases = createPurchaseHandler(() => active, local, managed ? undefined : profile, snapshot);
  const personal = createPrivateHandler(() => active, local, profile, snapshot);
  const questions = createAskHandler(() => active, local, profile, snapshot);
  const creations = createCreationsHandler(() => active, local, snapshot);
  const availability = createLaunchHandler(
    profile,
    () => active?.webContents,
    snapshot,
    "availability",
  );
  const launch = createLaunchHandler(profile, () => active?.webContents, snapshot);
  const review = createLaunchHandler(profile, () => active?.webContents, snapshot, "review");
  const provider = createLaunchHandler(profile, () => active?.webContents, snapshot, "provider");
  const paper = createLocalPaperHandler(profile, () => active?.webContents, snapshot);
  let readingWallet: AbortController | undefined;
  let lastWalletRead = -Infinity;
  const cancelReads = () => {
    readingWallet?.abort();
    purchases.cancel();
    personal.cancel();
    questions.cancel();
    creations.cancel();
    developer.cancel();
    fleet.cancel();
    review.cancel();
    provider.cancel();
    paper.cancel();
    preview.cancel();
    launch.cancel();
    availability.cancel();
  };
  const readTray = installTray(
    profile,
    (screen) => (screen ? showScreen(local, screen) : showWindow(local)),
    () => {
      cancelReads();
      invalidateWindow(local);
    },
    start,
    check,
    limits,
    managed ? local : undefined,
  );
  ipcMain.handle(statusChannel, (event, ...args: unknown[]) =>
    readStatus(event, args, active?.webContents, snapshot()),
  );
  ipcMain.handle(localWalletChannel, async (event, ...args: unknown[]) => {
    const current = () => readStatus(event, args, active?.webContents, snapshot());
    const before = current();
    if (!profile || managed || before.state !== "online" || readingWallet ||
        !active?.isVisible() || performance.now() - lastWalletRead < 1500) return undefined;
    const controller = new AbortController();
    readingWallet = controller;
    lastWalletRead = performance.now();
    try {
      const result = await localWallet(profile, before.status, controller.signal);
      const after = current();
      if (!controller.signal.aborted && after.state === "online" &&
          after.status.generation === before.status.generation && after.status.profile === before.status.profile)
        return result;
    } catch {
      return undefined;
    } finally {
      readingWallet = undefined;
    }
    return undefined;
  });
  ipcMain.handle(startNodeChannel, (event, ...args: unknown[]) => {
    // The same sender checks as a status read, and only for the window in front.
    const action = args[0];
    if (args.length === 1 && (action === "storage" || action === "drain" || action === "stop")) {
      readStatus(event, [], active?.webContents, snapshot());
      return active?.isVisible() === true && active.isFocused() && readTray.askNode(action);
    }
    readStatus(event, args, active?.webContents, snapshot());
    return active?.isVisible() === true && active.isFocused() && readTray.askStart();
  });
  ipcMain.handle(reviewChannel, review.handle);
  ipcMain.handle(developerFileChannel, developer.handle);
  ipcMain.handle(wasmFleetChannel, fleet.handle);
  ipcMain.handle(purchaseChannel, purchases.handle);
  ipcMain.handle(kitPurchaseChannel, purchases.handleKit);
  ipcMain.handle(privateChannel, personal.handle);
  ipcMain.handle(askChannel, questions.handle);
  ipcMain.handle(creationsChannel, creations.handle);
  ipcMain.handle(wasmSetupChannel, fleet.setup);
  ipcMain.handle(providerChannel, provider.handle);
  ipcMain.handle(localPaperChannel, paper.handle);
  ipcMain.handle(previewChannel, preview.handle);
  ipcMain.handle(availabilityChannel, availability.handle);
  ipcMain.handle(launchChannel, launch.handle);
  app.once("before-quit", cancelReads);
  app.on("browser-window-created", (_event, window) => {
    window.webContents.on("did-start-navigation", () => {
      if (!isMenuWindow(window) && !isSiteViewer(window)) cancelReads();
    });
    window.webContents.once("destroyed", () => {
      if (!isMenuWindow(window) && !isSiteViewer(window)) cancelReads();
    });
  });
  showWindow(local);
  app.on("activate", () => showWindow(local));
});

// Keep the tray alive after closing the final window on both platforms.
app.on("window-all-closed", () => {});
