import { execFile, spawn, type ChildProcessByStdio } from "node:child_process";
import { lstatSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { promisify } from "node:util";
import { type BrowserWindow, dialog } from "electron";
import { ownedDirectory, withLocalTool } from "./local-node";
import { agentName, contains, inspectBuild, type Build } from "./main-wasm-build";
import { allowed, type Folder, localFolder, type Operation, requireCurrent, SetupFailure } from "./main-wasm-tools";
import { showSite, siteWindow } from "./site-viewer";
import { digest, type SiteInfo, validSiteInfo } from "./wasm-setup";

declare const __BUNKER_CLI_SHA256__: string;
type Selection = { folder: Folder; name: string; info: SiteInfo };
type Server = ChildProcessByStdio<Writable, Readable, null>;
const failed = () => new SetupFailure("viewer");
const config = { cwd: "/", env: {} };

function run<T>(op: Operation, launch: (cli: string) => Promise<T>) {
  const sha = typeof __BUNKER_CLI_SHA256__ === "string" ? __BUNKER_CLI_SHA256__ : "";
  return withLocalTool(process.resourcesPath, "bunker", sha, op.signal, cli => {
    requireCurrent(op);
    return launch(cli);
  });
}

function disjoint(path: string, against: string[]) {
  const dir = path.toLowerCase();
  return against.every(other => !contains(dir, other.toLowerCase()) && !contains(other.toLowerCase(), dir));
}

async function choose(op: Operation, excluded: string[]) {
  requireCurrent(op);
  const picked = await dialog.showOpenDialog(op.window, {
    title: "Choose the finished public website folder",
    buttonLabel: "Use website", properties: ["openDirectory", "noResolveAliases", "dontAddToRecent"],
  });
  requireCurrent(op);
  if (picked.canceled) throw new SetupFailure("cancelled");
  const source = picked.filePaths[0];
  if (!source || picked.filePaths.length !== 1 || !allowed(source) || !disjoint(source, excluded) ||
      !ownedDirectory(source)) throw new SetupFailure("site");

  const root = dirname(op.profile);
  ownedDirectory(root);
  const packages = join(root, "Website packages");
  if (!lstatSync(packages, { throwIfNoEntry: false })) mkdirSync(packages, { mode: 0o700 });
  if (!localFolder(packages)) throw new SetupFailure("destination");
  const saved = await dialog.showSaveDialog(op.window, {
    title: "Save a new website package", nameFieldLabel: "New folder name",
    defaultPath: join(packages, agentName(source)), buttonLabel: "Pack website",
    message: "Use a new folder outside the site. Its name becomes the agent’s name. Anyone with access to the release can read every file.",
    properties: ["dontAddToRecent", "createDirectory"],
  });
  requireCurrent(op);
  if (saved.canceled) throw new SetupFailure("cancelled");
  const output = saved.filePath;
  if (!output || !allowed(output) || !localFolder(dirname(output)) ||
      !disjoint(output, [...excluded, source]) || lstatSync(output, { throwIfNoEntry: false }))
    throw new SetupFailure("destination");
  return { source, output };
}

export function previewAddress(value: unknown, manifest?: string): URL {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2) throw failed();
  const { url, manifest: pin } = value as { url?: unknown; manifest?: unknown };
  if (typeof url !== "string" || !/^http:\/\/127\.0\.0\.1:[1-9]\d{3,4}\/$/.test(url) ||
      !digest(pin) || (manifest !== undefined && manifest !== pin)) throw failed();
  const address = new URL(url);
  if (address.href !== url || Number(address.port) < 1024) throw failed();
  return address;
}

// The reviewed CLI announces exactly one ephemeral loopback listener. Closing
// stdin also closes the listener if the app exits before its normal cleanup.
function announcement(child: Server, pin?: string) {
  return new Promise<URL>((resolve, reject) => {
    let line = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      line += chunk;
      if (line.length > 512 || (line.includes("\n") && !/^[^\n]+\n$/.test(line))) {
        child.stdout.pause();
        return reject(failed());
      }
      if (!line.endsWith("\n")) return;
      try {
        resolve(previewAddress(JSON.parse(line), pin));
      } catch {
        reject(failed());
      }
    });
    child.once("error", () => reject(failed()));
    child.once("close", () => reject(failed()));
  });
}

export class SiteViewer {
  private selected?: Selection;
  private close?: () => void;

  cancel() { this.close?.(); }

  async pack(op: Operation, excluded: string[]) {
    let result: unknown;
    let output: string;
    try {
      const paths = await choose(op, excluded);
      output = paths.output;
      const { stdout } = await run(op, cli => promisify(execFile)(cli, [
        "site", "pack", paths.source, "--out", output, "--json",
      ], { ...config, signal: op.signal, timeout: 60_000, maxBuffer: 4096 }));
      result = JSON.parse(stdout);
    } catch (error) {
      if (error instanceof SetupFailure) throw error;
      throw new SetupFailure("site");
    }
    const folder = localFolder(output);
    if (!folder || !validSiteInfo(result)) throw new SetupFailure("site");
    requireCurrent(op, folder);
    const selection = { folder, info: result, name: agentName(output) };
    const pixels = await this.preview(op, selection, true);
    requireCurrent(op, folder);
    if (!pixels) throw failed();
    this.selected = selection;
    return { ...result, name: selection.name, pixels };
  }

  private selection(op: Operation, component: string) {
    const site = this.selected;
    if (!site || site.info.component !== component) throw new SetupFailure("stale");
    requireCurrent(op, site.folder);
    return site;
  }

  async reserve(op: Operation, component: string): Promise<Build> {
    const { folder, name, info } = this.selection(op, component);
    const review = await inspectBuild(op, folder);
    if (!review.website || review.component !== component || review.receipt !== info.receipt ||
        review.source !== info.manifest) throw new SetupFailure("stale");
    this.cancel();
    return { folder, name, review, created: false };
  }

  open(op: Operation, component: string) {
    return this.preview(op, this.selection(op, component), false);
  }

  serve(op: Operation, agent: string, release: string) {
    return this.view(op, ["serve", agent, "--release", release, "--node", op.profile], false);
  }

  private preview(op: Operation, site: Selection, thumbnail: boolean) {
    return this.view(op, ["preview", site.folder.path, "--sha256", site.info.component], thumbnail, site.info.manifest);
  }

  private async view(op: Operation, args: string[], thumbnail: boolean, manifest?: string) {
    this.cancel();
    return run(op, async cli => {
      const child = spawn(cli, ["site", ...args, "--watch-stdin", "--json"], {
        ...config, stdio: ["pipe", "pipe", "ignore"],
      });
      let viewer: BrowserWindow | undefined;
      let closed = false;
      const close = () => {
        if (closed) return;
        closed = true;
        if (this.close === close) delete this.close;
        clearTimeout(expiry);
        op.signal.removeEventListener("abort", close);
        if (viewer && !viewer.isDestroyed()) viewer.destroy();
        child.stdin.end();
        if (child.exitCode === null && !child.signalCode) child.kill();
      };
      this.close = close;
      const expiry = setTimeout(close, 15 * 60_000);
      child.stdin.once("error", close);
      child.stdout.once("error", close);
      child.once("close", close);
      op.signal.addEventListener("abort", close, { once: true });
      const timeout = setTimeout(close, 30_000);
      try {
        const address = await announcement(child, manifest);
        requireCurrent(op);
        if (closed) throw failed();
        viewer = siteWindow(address.origin, thumbnail);
        viewer.once("closed", close);
        const pixels = await showSite(viewer, address.href, thumbnail);
        if (closed) throw failed();
        requireCurrent(op);
        return pixels;
      } catch {
        close();
        throw failed();
      } finally {
        clearTimeout(timeout);
        if (thumbnail) close();
      }
    });
  }
}
