import type { Connection } from "@bunker/schemas";
import type { ShellPage } from "@bunker/ui";
import type { DesktopBridge } from "../bridge";
import type { Daemon } from "../home";
import type { AgentEvent, WasmFleet } from "../wasm-bridge";

// Every screen of the app, by the name its drawing has.
export const screens = [
  "splash", "welcome", "quick", "kit", "kitcheck", "restore", "home", "off",
  "agents", "deploy", "build", "site", "github", "reserve", "sign", "key", "born",
  "agent", "talk", "web", "name", "storage", "unlock", "connect", "models", "secret", "versions", "snapshots", "inbox",
  "rights", "helper", "extend",
  "creations", "network", "share", "port", "tor", "provide", "staking", "stake", "wallet", "receive", "settings", "webhook",
] as const;
export type ScreenId = (typeof screens)[number];

// The menu entry a screen belongs to. Screens without the menu have none.
export const pageOf: Partial<Record<ScreenId, ShellPage>> = {
  home: "home", off: "home",
  agents: "agents", deploy: "agents", build: "agents", site: "agents", github: "agents", reserve: "agents", sign: "agents",
  key: "agents", agent: "agents", talk: "agents", web: "agents", name: "agents", storage: "agents", unlock: "agents",
  connect: "agents", models: "agents", secret: "agents", versions: "agents", snapshots: "agents", inbox: "agents",
  rights: "agents", helper: "agents", extend: "agents",
  creations: "creations",
  network: "network", share: "network", port: "network", tor: "network",
  provide: "provide", staking: "provide", stake: "provide",
  wallet: "wallet", receive: "wallet", quick: "wallet",
  settings: "settings", webhook: "settings", kit: "settings", kitcheck: "settings", restore: "settings",
};

// What the window last heard, for every screen. A screen shows nothing as
// alive, live or current unless `fresh` is true.
export type View = {
  daemon: Daemon;
  // The agent list is current: the daemon answered within the last 12 s.
  fresh: boolean;
  // Unix seconds of the last answered list. Zero before the first.
  checked: number;
  fleets: WasmFleet[];
  events: AgentEvent[];
  connection: Connection;
  bridge: DesktopBridge | undefined;
};

export type PageProps = {
  // Which screen of this page is open: its main one, a tab or a sheet.
  screen: ScreenId;
  go: (screen: ScreenId) => void;
  view: View;
};
