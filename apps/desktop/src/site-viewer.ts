import { randomUUID } from "node:crypto";
import { BrowserWindow, session } from "electron";
import { siteSnapshot } from "./wasm-setup";

const viewers = new WeakSet<BrowserWindow>();

export function isSiteViewer(window: BrowserWindow) {
  return viewers.has(window);
}

export function previewRequest(origin: string, method: string, url: string) {
  if (method !== "GET" && method !== "HEAD") return false;
  try {
    const target = new URL(url);
    return target.origin === origin && target.protocol === "http:" && !target.username && !target.password;
  } catch {
    return false;
  }
}

// A different memory-only session for each preview. No preload, local app
// protocol, credentials, scripts, downloads, prompts or cross-origin loads.
export function siteWindow(origin: string, thumbnail: boolean) {
  const local = session.fromPartition(`website-${randomUUID()}`, { cache: false });
  local.setPermissionCheckHandler(() => false);
  local.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  local.on("will-download", (event) => event.preventDefault());
  local.webRequest.onBeforeRequest((request, callback) => {
    callback({ cancel: !previewRequest(origin, request.method, request.url) });
  });
  const window = new BrowserWindow({
    title: "Bunker · Local website · Scripts off",
    ...(thumbnail ? siteSnapshot : { width: 1080, height: 720 }),
    useContentSize: true, show: false, autoHideMenuBar: true,
    webPreferences: {
      session: local, sandbox: true, contextIsolation: true, nodeIntegration: false,
      nodeIntegrationInWorker: false, nodeIntegrationInSubFrames: false, webviewTag: false,
      javascript: false, plugins: false, webSecurity: true, devTools: false,
      navigateOnDragDrop: false, autoplayPolicy: "document-user-activation-required",
    },
  });
  viewers.add(window);
  const page = window.webContents;
  page.setWindowOpenHandler(() => ({ action: "deny" }));
  page.on("page-title-updated", event => event.preventDefault());
  page.on("will-frame-navigate", event => {
    if (!event.isMainFrame || !previewRequest(origin, "GET", event.url)) event.preventDefault();
  });
  page.on("will-redirect", (event, url) => {
    if (!previewRequest(origin, "GET", url)) event.preventDefault();
  });
  return window;
}

export async function showSite(window: BrowserWindow, url: string, thumbnail: boolean) {
  const page = window.webContents;
  let success = false;
  page.once("did-navigate", (_event, target, status) => {
    success = target === url && status === 200;
  });
  await window.loadURL(url);
  if (!success || page.getURL() !== url) throw new Error("Cannot verify home page");
  if (!thumbnail) {
    window.show();
    return;
  }
  const image = await page.capturePage();
  const raw = image.resize({ ...siteSnapshot, quality: "best" }).toBitmap();
  const { width, height } = siteSnapshot;
  if (raw.byteLength !== width * height * 4) throw new Error("Invalid preview size");
  // NativeImage is BGRA on Apple silicon. Only the pixels leave this view.
  const pixels = new Uint8Array(raw);
  for (let i = 0; i < pixels.length; i += 4) {
    pixels[i] = raw[i + 2] as number;
    pixels[i + 2] = raw[i] as number;
  }
  return pixels;
}
