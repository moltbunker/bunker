import { lstatSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { app, type BrowserWindow, dialog } from "electron";
import { ownedDirectory } from "./local-node";
import type { SetupError } from "./wasm-setup";

export type Folder = { path: string; dev: bigint; ino: bigint };
export type Operation = {
  window: BrowserWindow;
  profile: string;
  signal: AbortSignal;
  current: () => boolean;
};

// Only fixed, redacted failure codes leave main.
export class SetupFailure extends Error {
  constructor(readonly code: SetupError) {
    super(code);
  }
}

export function allowed(path: string) {
  return /^\/(?:Users\/|private\/(?:tmp|var\/folders)\/)/.test(path) &&
    !/\.asar(?:\/|$)/i.test(path) && !/[\p{Cc}\p{Cf}\uFFFD]/u.test(path) &&
    Buffer.byteLength(path) < 1024 && path === resolve(path) && Buffer.from(path).toString() === path;
}

export function localFolder(path: string): Folder | undefined {
  if (!allowed(path)) return;
  const uid = ownedDirectory(path);
  const { mode, dev, ino, uid: owner } = lstatSync(path, { bigint: true });
  if (owner === BigInt(uid) && (mode & 0o177777n) === 0o40700n) return { path, dev, ino };
}

export function sameFolder(folder: Folder): boolean {
  const here = localFolder(folder.path);
  return !!here && here.dev === folder.dev && here.ino === folder.ino;
}

export function requireCurrent(op: Operation, ...folders: Folder[]) {
  if (!op.current() || !folders.every(sameFolder)) throw new SetupFailure("stale");
}

export async function choosePath(op: Operation, owner: boolean) {
  requireCurrent(op);
  const result = await dialog.showOpenDialog(op.window, {
    title: owner ? "Select the owner's encrypted vault file" : "Choose a project folder or a build folder containing agent.wasm and receipt.json",
    buttonLabel: owner ? "Unlock" : "Review build",
    properties: [owner ? "openFile" : "openDirectory", "noResolveAliases", "dontAddToRecent", "showHiddenFiles"],
  });
  requireCurrent(op);
  if (result.canceled) throw new SetupFailure("cancelled");
  const path = result.filePaths[0];
  if (!path || result.filePaths.length !== 1 || !allowed(path))
    throw new SetupFailure(owner ? "owner" : "build");
  return path;
}

// Save panels select a new directory name. Existing folders are never
// adopted, including after a cancelled or interrupted vault creation.
export async function ownerDestination(op: Operation) {
  requireCurrent(op);
  const result = await dialog.showSaveDialog(op.window, {
    title: "Create a private folder for your owner vault",
    nameFieldLabel: "New folder name",
    defaultPath: join(app.getPath("home"), "Bunker Owner"),
    buttonLabel: "Create owner folder",
    message: "Keep the whole owner folder, including its signing history, separate from your builds.",
    properties: ["dontAddToRecent", "createDirectory"],
  });
  requireCurrent(op);
  if (result.canceled) throw new SetupFailure("cancelled");
  const path = result.filePath;
  if (!path || !allowed(path) || !ownedDirectory(dirname(path)) ||
      lstatSync(path, { throwIfNoEntry: false }))
    throw new SetupFailure("destination");
  return path;
}

// The builder emits a fixed stage code on failure. Never relay compiler,
// guest or host diagnostics across the renderer boundary.
export function buildError(message: string): SetupError {
  switch (message.trim()) {
    case "wasm_create_input": return "source";
    case "wasm_create_toolchain": return "unavailable";
    case "wasm_create_capacity": return "capacity";
    case "wasm_create_destination": return "destination";
    case "wasm_create_validation": return "validation";
    case "wasm_create_test": return "test";
    case "wasm_create_mismatch": return "mismatch";
    case "wasm_create_timeout": return "timeout";
    case "wasm_create_cancelled": return "cancelled";
    default: return "compile";
  }
}
