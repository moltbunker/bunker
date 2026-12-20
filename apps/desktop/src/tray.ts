import { join } from "node:path";
import { brandAsset } from "./assets";
import type { Connection } from "@bunker/schemas";
import type { MenuScreen } from "./bridge";
import {
  Menu,
  type MenuItemConstructorOptions,
  Notification,
  type Session,
  Tray,
  app,
  dialog,
  nativeImage,
  powerMonitor,
} from "electron";
import { census, story } from "./agent-history";
import { listAgents } from "./control/agent-client";
import { type LifecycleAction, lifecycle, monitor } from "./control/client";
import { type MenuAct, type MenuState, createPopover } from "./popover";
import { allowAction, notice, sameTarget, statusLabel } from "./lifecycle";
import { type ProviderCheck, providerSummary } from "./provider-check";
import { type ProviderLimits, editProviderLimits, paperLimitDenial } from "./provider-limits";

function icon() {
  const head = nativeImage.createFromPath(join(app.getAppPath(), ".vite", "renderer", brandAsset));
  if (head.isEmpty()) throw new Error("Missing packaged Bunker mark");
  if (process.platform !== "darwin") return head.resize({ width: 30 });
  const image = nativeImage.createEmpty();
  for (const scaleFactor of [1, 2]) {
    const small = head.resize({ height: 22 * scaleFactor, quality: "best" });
    const pixels = small.crop({
      x: Math.floor((small.getSize().width - 22 * scaleFactor) / 2),
      y: 2 * scaleFactor,
      width: 22 * scaleFactor,
      height: 18 * scaleFactor,
    });
    image.addRepresentation({ scaleFactor, buffer: pixels.toPNG() });
  }
  image.setTemplateImage(true);
  return image;
}

function readSession(value: Connection) {
  if (
    value.state !== "online" ||
    value.status.state !== "ready" ||
    value.status.capabilities !== 15
  )
    return;
  return `${value.status.profile}/${value.status.generation}/${Boolean(value.status.localPaper)}`;
}

// Native menus and dialogs decide every lifecycle operation. The isolated
// renderer can ask for the start question to be shown. It has no IPC entry
// point for confirmation or authority selection.
export function installTray(
  profile: string | undefined,
  show: (screen?: MenuScreen) => void,
  invalidateReads: () => void,
  start?: (signal: AbortSignal, paper: boolean, storage?: string) => Promise<void>,
  check?: (signal: AbortSignal) => Promise<ProviderCheck>,
  limits?: ProviderLimits,
  // The session of the app's own pages. With it, a press on the Mac's menu
  // bar icon opens the small window, and the menu moves to the right button.
  local?: Session,
) {
  const tray = new Tray(icon());
  const quit = new AbortController();
  const holds = new Set<"sleep" | "screen" | "user">();
  let current: Connection = { state: "unconfigured" };
  let watcher: AbortController | undefined;
  let busy = false;
  let lastMenu = "";
  let notification: Notification | undefined;
  let nextNotice = 0;
  let prompt: AbortController | undefined;
  let diagnostic: AbortController | undefined;
  let starting: ReturnType<typeof setTimeout> | undefined;
  let startFailed = false;
  let menu: Menu | undefined;
  // The last agent list this process read: when, and how many clones answered.
  let counted: { at: number; agents: number; clones: number; alive: number } | undefined;
  let lastEscape: string | undefined;
  // Runs that were already said to be ending, by agent and end time.
  const warned = new Set<string>();
  const notices = new Set<Notification>();

  function offline() {
    return current.state === "unavailable" || current.state === "paused";
  }

  function projection(): Connection {
    if (!start || !profile || holds.size) return current;
    if (starting && (offline() || current.state === "connecting")) return { state: "local-starting" };
    if (!offline()) return current;
    return { state: startFailed ? "local-failed" : "local-offline" };
  }

  function cancelStart() {
    prompt?.abort();
    clearTimeout(starting);
    starting = undefined;
  }

  function update(snapshot: Connection, reset = false) {
    const body = notice(current, snapshot);
    const changed = readSession(current) !== readSession(snapshot);
    current = snapshot;
    if (!offline() && current.state !== "connecting") {
      cancelStart();
      startFailed = false;
    }
    // Signal both loss and restoration, even if a short outage leaves the
    // same boot online again before either the next poll or an RPC reply.
    if (reset || changed) invalidateReads();
    refresh();
    if (body && Notification.isSupported() && performance.now() >= nextNotice) {
      nextNotice = performance.now() + 10_000;
      notification?.close();
      notification = new Notification({ title: "Bunker", body, silent: true });
      notification.on("click", () => show());
      notification.show();
    }
  }

  function reconnect() {
    if (!profile || busy || holds.size || quit.signal.aborted) return;
    const replacing = watcher !== undefined;
    watcher?.abort();
    const next = new AbortController();
    watcher = next;
    update({ state: "connecting" }, replacing);
    void monitor(
      profile,
      (snapshot) => {
        if (!next.signal.aborted) update(snapshot);
      },
      next.signal,
    );
  }

  // Sleep, screen lock and a user switch may overlap. Discard the old
  // watch and require a new authenticated snapshot after the last hold.
  function hold(reason: "sleep" | "screen" | "user") {
    if (quit.signal.aborted || holds.has(reason)) return;
    holds.add(reason);
    if (holds.size !== 1) return;
    cancelStart();
    diagnostic?.abort();
    watcher?.abort();
    watcher = undefined;
    update({ state: profile ? "connecting" : "unconfigured" }, true);
  }
  function release(reason: "sleep" | "screen" | "user") {
    if (!holds.delete(reason) || holds.size || quit.signal.aborted) return;
    reconnect();
  }
  powerMonitor.on("suspend", () => hold("sleep"));
  powerMonitor.on("resume", () => release("sleep"));
  powerMonitor.on("lock-screen", () => hold("screen"));
  powerMonitor.on("unlock-screen", () => release("screen"));
  powerMonitor.on("user-did-resign-active", () => hold("user"));
  powerMonitor.on("user-did-become-active", () => release("user"));

  async function confirmStart(withStorage = false) {
    if (!start || !profile || !offline() || starting || busy || holds.size || quit.signal.aborted) return;
    const request = new AbortController();
    prompt = request;
    busy = true;
    refresh();
    try {
      let storage: string | undefined;
      if (withStorage) {
        const choice = await dialog.showOpenDialog({
          title: "Choose the private storage configuration folder",
          buttonLabel: "Review configuration",
          properties: ["openDirectory", "dontAddToRecent", "noResolveAliases", "showHiddenFiles"],
        });
        storage = choice.filePaths[0];
        if (choice.canceled || !storage || request.signal.aborted || !offline()) return;
        if (/[\p{Cc}\p{Cf}]/u.test(storage)) throw new Error("Invalid folder");
      }
      const { response, checkboxChecked } = await dialog.showMessageBox({
        type: "question",
        message: storage ? "Start with private storage?" : "Start a local node on this Mac?",
        detail:
          "Bunker will create or reopen a private profile here.\n\n" + profile +
          "\n\nThe node stays running after you quit Bunker. This start allows the Node menu to drain and stop it. The desktop can read public agent IDs, release history, grant status, queue totals and node health." +
          (storage ? "\n\nFor this start only, the daemon can contact the storage group and approved connectors configured here. Only use a trusted folder.\n\n" + storage
            : " It won’t join a network or start at login."),
        checkboxLabel: "Run the local paper index for desktop and CLI queries (1 job, 512 MiB memory, 128 MiB storage)",
        checkboxChecked: false,
        buttons: ["Cancel", "Start local node"],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      });
      if (response !== 1 || request.signal.aborted || !offline()) return;
      if (checkboxChecked === true && limits) {
        const denied = paperLimitDenial(await limits(request.signal));
        if (request.signal.aborted || !offline()) return;
        if (denied) {
          dialog.showErrorBox("Paper index unavailable", denied);
          return;
        }
      }
      if (storage) await start(request.signal, checkboxChecked === true, storage);
      else await start(request.signal, checkboxChecked === true);
      if (request.signal.aborted || !offline()) return;
      // The spawn event proves only that a process started. Keep the action
      // disabled until the authenticated monitor responds or the timer ends.
      startFailed = false;
      starting = setTimeout(() => {
        starting = undefined;
        startFailed = true;
        refresh();
      }, 12_000);
    } catch {
      if (!request.signal.aborted) {
        startFailed = true;
        dialog.showErrorBox(
          "Could not start the local node",
          "Check the profile permissions and use the original Bunker app with its matching daemon.",
        );
      }
    } finally {
      busy = false;
      prompt = undefined;
      if (starting || !watcher) reconnect();
      refresh();
    }
  }

  async function confirmProviderLimits() {
    if (!limits || !profile || !offline() || starting || busy || holds.size || quit.signal.aborted)
      return;
    const request = new AbortController();
    prompt = request;
    busy = true;
    refresh();
    try {
      await editProviderLimits(profile, limits, (options) => dialog.showMessageBox(options), request.signal);
    } catch {
      if (!request.signal.aborted)
        dialog.showErrorBox(
          "Provider limits unconfirmed",
          "Check the original app and profile permissions. Reopen Provider limits to confirm the saved values.",
        );
    } finally {
      prompt = undefined;
      busy = false;
      if (!watcher) reconnect();
      refresh();
    }
  }

  async function confirmProviderCheck() {
    if (!check || busy || holds.size || starting || quit.signal.aborted) return;
    const request = new AbortController();
    diagnostic = request;
    busy = true;
    refresh();
    try {
      const { response } = await dialog.showMessageBox({
        type: "question",
        message: "Check this Mac’s provider capacity?",
        detail:
          "Bunker will check power, memory and disk space, then validate and search the bundled paper index in isolation. This takes up to 15 seconds.\n\n" +
          "The check uses temporary storage. It won’t change your profile, join a network or accept jobs.",
        buttons: ["Cancel", "Run check"],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      });
      if (response !== 1 || request.signal.aborted) return;
      const result = await check(request.signal);
      if (request.signal.aborted) return;
      const passed = result.state === "passed";
      await dialog.showMessageBox({
        type: passed ? "info" : "warning",
        message: passed ? "Local provider check passed" : "Provider capacity unconfirmed",
        detail: providerSummary(result),
        buttons: ["Done"],
        noLink: true,
      });
    } catch {
      if (!request.signal.aborted)
        dialog.showErrorBox("Provider check unavailable", providerSummary({ state: "unknown" }));
    } finally {
      diagnostic = undefined;
      busy = false;
      if (!watcher) reconnect();
      refresh();
    }
  }

  async function confirm(action: LifecycleAction) {
    if (
      !profile ||
      busy ||
      quit.signal.aborted ||
      current.state !== "online" ||
      !allowAction(current.status, action)
    )
      return;
    busy = true;
    refresh();
    const expected = current.status;
    const label = action === "drain" ? "Drain node" : "Stop node";
    const consequence =
      action === "drain"
        ? "New jobs will be refused until the daemon restarts. Local jobs can finish. Provider work stops and reserved slots are freed. Signed lease records are kept."
        : "The drained local daemon will exit. Bunker will stay open.";
    try {
      const result = await dialog.showMessageBox({
        type: "warning",
        title: "Bunker",
        message: `${label}?`,
        detail:
          consequence +
          "\n\nProfile ID  " +
          expected.profile +
          "\nGeneration  " +
          expected.generation +
          "\n\nRequires the daemon's --desktop-lifecycle permission.",
        buttons: ["Cancel", label],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      });
      if (result.response !== 1 || quit.signal.aborted) return;
      if (!sameTarget(expected, current, action)) throw new Error("Status changed");
      await lifecycle(profile, action, expected, quit.signal);
    } catch {
      if (!quit.signal.aborted) {
        dialog.showErrorBox(
          "Command unconfirmed",
          "Check the current node status and the daemon's --desktop-lifecycle permission before trying again.",
        );
      }
    } finally {
      busy = false;
      if (!watcher) reconnect();
      refresh();
    }
  }

  // What the small window says. A count older than three missed looks is
  // not shown: nothing reads as alive unless it was just confirmed.
  function menuState(): MenuState {
    const now = projection();
    const canStop = !busy && current.state === "online" && allowAction(current.status, "drain");
    if (now.state !== "online") {
      const title = now.state === "local-starting" || now.state === "connecting" ? "Daemon starting"
        : now.state === "paused" ? "Paused while this Mac is locked"
        : now.state === "local-offline" || now.state === "local-failed" || now.state === "unconfigured" ? "Daemon off"
        : "Daemon isn’t answering";
      return { title, sub: "Nothing is confirmed right now", canStop };
    }
    if (!counted || Date.now() - counted.at > 16_000) return { title: "Daemon live", sub: "Reading your agents…", canStop };
    const { agents, clones, alive } = counted;
    return {
      title: clones === 0 ? "No clones yet" : alive === clones ? `All ${clones} clones alive` : `${alive} of ${clones} clones alive`,
      sub: `${agents} ${agents === 1 ? "agent" : "agents"} on this Mac`,
      canStop,
    };
  }

  let reading = false;
  async function look() {
    if (!profile || reading || quit.signal.aborted || holds.size || current.state !== "online") {
      if (!reading) popover?.update();
      return;
    }
    reading = true;
    try {
      const { fleets, events } = await listAgents(profile, quit.signal);
      counted = { at: Date.now(), ...census(fleets) };
      const escaped = story(events).findLast((item) => item.kind === "escaped");
      const id = escaped ? `${escaped.agent}/${escaped.at}/${escaped.say}` : "";
      // The first list only sets the mark: what happened before the app
      // looked is history, not news.
      if (escaped && lastEscape !== undefined && id !== lastEscape) tell(escaped.say, escaped.sub);
      lastEscape = id;
      // Once for each run, in its last quarter and never more than six hours ahead.
      const now = Date.now() / 1000;
      for (const fleet of fleets) {
        const left = fleet.expires - now;
        const key = `${fleet.agent}/${fleet.expires}`;
        if (!fleet.running || left <= 0 || warned.has(key)) continue;
        if (left > Math.min((fleet.expires - fleet.created) / 4, 6 * 3600)) continue;
        warned.add(key);
        const minutes = Math.max(1, Math.round(left / 60));
        const span = minutes < 90 ? `${minutes} ${minutes === 1 ? "minute" : "minutes"}` : `${Math.round(minutes / 60)} hours`;
        const at = new Date(fleet.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        tell(`${fleet.name} has ${span} left`, `Extend its runtime or it retires at ${at}.`);
      }
    } catch {
      counted = undefined;
    } finally {
      reading = false;
    }
    popover?.update();
  }

  // A notice about an agent. A press opens the agents.
  function tell(title: string, body: string) {
    if (!Notification.isSupported() || quit.signal.aborted) return;
    const notice = new Notification({ title, body, silent: true });
    notices.add(notice);
    notice.on("click", () => show("agents"));
    notice.on("close", () => notices.delete(notice));
    notice.show();
  }

  function menuAct(name: MenuAct) {
    if (name === "stop-work") void confirm("drain");
    else if (name === "home") show();
    else show(name);
  }
  const popover = local && process.platform === "darwin" ? createPopover(local, tray, menuState, menuAct) : undefined;

  function refresh() {
    if (quit.signal.aborted) return;
    const label = statusLabel(projection());
    const key = label + String(busy) + String(holds.size > 0) + String(Boolean(diagnostic));
    if (lastMenu === key) return;
    lastMenu = key;
    tray.setToolTip(`Bunker · ${label}`);
    const items = (): MenuItemConstructorOptions[] => [
      { id: "node-status", label, enabled: false },
      { id: "node-show", label: "Open MoltBunker", click: () => show() },
      ...(start ? [{
        id: "node-start",
        label: "Start local node…",
        accelerator: "Command+Shift+B",
        enabled: !busy && !holds.size && !starting && offline(),
        click: () => void confirmStart(),
      }, {
        id: "node-start-storage",
        label: "Start with private storage…",
        enabled: !busy && !holds.size && !starting && offline(),
        click: () => void confirmStart(true),
      }] : []),
      ...(limits ? [{
        id: "node-provider-limits",
        label: "Provider limits…",
        enabled: !busy && !holds.size && !starting && offline(),
        click: () => void confirmProviderLimits(),
      }] : []),
      ...(check ? [{
        id: "node-check-provider",
        label: diagnostic ? "Checking provider capacity…" : "Check provider capacity…",
        enabled: !busy && !holds.size && !starting,
        click: () => void confirmProviderCheck(),
      }] : []),
      {
        id: "node-reconnect",
        label: "Reconnect",
        enabled: Boolean(profile) && !busy && !holds.size && !starting,
        click: reconnect,
      },
      { type: "separator" },
      {
        id: "node-drain",
        label: "Stop taking work…",
        enabled: !busy && current.state === "online" && allowAction(current.status, "drain"),
        click: () => void confirm("drain"),
      },
      {
        id: "node-stop",
        label: "Stop node…",
        enabled: !busy && current.state === "online" && allowAction(current.status, "stop"),
        click: () => void confirm("stop"),
      },
      { type: "separator" },
      { id: "node-quit", label: "Quit Bunker", click: () => app.quit() },
    ];
    menu = Menu.buildFromTemplate(items());
    if (!popover) tray.setContextMenu(menu);
    popover?.update();
    Menu.setApplicationMenu(
      Menu.buildFromTemplate([
        { role: process.platform === "darwin" ? "appMenu" : "fileMenu" },
        { label: "Node", submenu: items() },
        { role: "editMenu" },
        { role: "windowMenu" },
      ]),
    );
  }
  tray.on("click", () => {
    if (popover) {
      if (!popover.visible()) void look();
      popover.toggle();
    } else if (process.platform !== "darwin") show();
  });
  tray.on("right-click", () => {
    if (popover && menu) tray.popUpContextMenu(menu);
  });
  // Often while the small window is open, so its headline stays true, and
  // slowly otherwise, to notice an agent that escaped.
  let looks = 0;
  const looking = setInterval(() => {
    if (popover?.visible() || ++looks % 3 === 0) void look();
  }, 5_000);
  app.once("before-quit", () => {
    clearInterval(looking);
    popover?.close();
    for (const notice of notices) notice.close();
    quit.abort();
    cancelStart();
    diagnostic?.abort();
    current = { state: "unavailable" };
    watcher?.abort();
    notification?.close();
    tray.destroy();
  });
  if (profile) reconnect();
  else refresh();
  return Object.assign(projection, {
    // Shows the same question as the menu, under the same conditions. The
    // answer comes once the owner has decided, so the caller can wait for it.
    askNode(action: "storage" | LifecycleAction): false | Promise<boolean> {
      if (!profile || busy || holds.size || quit.signal.aborted) return false;
      if (action === "storage") {
        if (!start || !offline() || starting) return false;
        return confirmStart(true).then(() => true);
      }
      if (current.state !== "online" || !allowAction(current.status, action)) return false;
      return confirm(action).then(() => true);
    },
    askStart(): false | Promise<boolean> {
      if (!start || !profile || !offline() || starting || busy || holds.size || quit.signal.aborted) return false;
      return confirmStart().then(() => true);
    },
  });
}
