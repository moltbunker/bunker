import { BrowserWindow, type Session, type Tray, screen } from "electron";
import { menuURL, origin } from "./assets";

// What the menu bar window may ask for. It has no bridge: it asks by trying
// to go to one of these addresses, and this process decides what happens.
export const menuActs = ["home", "wallet", "provide", "tor", "stop-work"] as const;
export type MenuAct = (typeof menuActs)[number];
export type MenuState = { title: string; sub: string; canStop: boolean };

export function menuAct(url: string): MenuAct | undefined {
  const prefix = `${origin}/menu/`;
  return url.startsWith(prefix) ? menuActs.find((name) => name === url.slice(prefix.length)) : undefined;
}

const width = 340;
const menus = new WeakSet<BrowserWindow>();
// The small window never holds a read of the main window, so what it does
// must not cancel one.
export const isMenuWindow = (window: BrowserWindow) => menus.has(window);

// The small window under the menu bar icon. It shows what this process
// tells it and never reads the daemon itself.
export function createPopover(local: Session, tray: Tray, state: () => MenuState, act: (name: MenuAct) => void) {
  let window: BrowserWindow | undefined;
  let loaded = false;
  let shown = 0;

  // Coming to the front can hand the focus to the main window for a moment.
  function front(target: BrowserWindow) {
    shown = Date.now();
    target.show();
    target.focus();
  }

  function push() {
    if (!window || window.isDestroyed() || !loaded) return;
    const detail = JSON.stringify(state());
    void window.webContents
      .executeJavaScript(`window.dispatchEvent(new CustomEvent("bunker-menu",{detail:${detail}}))`)
      .catch(() => undefined);
  }

  function place(target: BrowserWindow) {
    const icon = tray.getBounds();
    const middle = Math.round(icon.x + icon.width / 2);
    const area = screen.getDisplayNearestPoint({ x: middle, y: icon.y + icon.height }).workArea;
    const x = middle - width / 2;
    target.setPosition(
      Math.min(Math.max(x, area.x + 8), area.x + area.width - width - 8),
      Math.max(icon.y + icon.height + 6, area.y + 4),
    );
  }

  function open() {
    if (window && !window.isDestroyed()) {
      place(window);
      push();
      front(window);
      return;
    }
    loaded = false;
    const next = new BrowserWindow({
      width,
      height: 286,
      show: false,
      frame: false,
      resizable: false,
      movable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      skipTaskbar: true,
      alwaysOnTop: true,
      backgroundColor: "#090b10",
      webPreferences: {
        session: local,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        nodeIntegrationInWorker: false,
        nodeIntegrationInSubFrames: false,
        webSecurity: true,
        webviewTag: false,
        devTools: false,
      },
    });
    window = next;
    menus.add(next);
    next.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    // This event comes first and stops every navigation, so the request is
    // read here.
    next.webContents.on("will-frame-navigate", (event) => {
      event.preventDefault();
      const name = event.isMainFrame ? menuAct(event.url) : undefined;
      if (!name) return;
      next.hide();
      act(name);
    });
    next.webContents.on("will-navigate", (event) => event.preventDefault());
    next.webContents.on("will-redirect", (event) => event.preventDefault());
    next.webContents.on("will-attach-webview", (event) => event.preventDefault());
    next.webContents.once("render-process-gone", () => {
      if (!next.isDestroyed()) next.destroy();
    });
    next.on("blur", () => {
      if (next.isDestroyed() || !next.isVisible()) return;
      if (Date.now() - shown < 300) {
        shown = 0;
        next.focus();
      } else next.hide();
    });
    next.once("closed", () => {
      if (window === next) window = undefined;
    });
    next.webContents.once("did-finish-load", () => {
      if (next.isDestroyed()) return;
      loaded = true;
      push();
      // The page says how tall it drew itself, so the window fits its rows.
      void next.webContents
        .executeJavaScript(
          `new Promise((done) => setTimeout(() => done(document.querySelector(".pop")?.offsetHeight ?? 0), 60))`,
        )
        .catch(() => 0)
        .then((tall: unknown) => {
          if (next.isDestroyed()) return;
          if (typeof tall === "number" && tall >= 120 && tall <= 600) next.setContentSize(width, Math.ceil(tall));
          place(next);
          front(next);
        });
    });
    void next.loadURL(menuURL).catch(() => {
      if (!next.isDestroyed()) next.destroy();
    });
  }

  return {
    toggle() {
      if (window && !window.isDestroyed() && window.isVisible()) window.hide();
      else open();
    },
    visible: () => !!window && !window.isDestroyed() && window.isVisible(),
    update: push,
    close() {
      if (window && !window.isDestroyed()) window.destroy();
    },
  };
}
