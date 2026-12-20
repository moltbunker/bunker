import { createHash } from "node:crypto";
import { type BigIntStats, constants, lstatSync } from "node:fs";
import { open } from "node:fs/promises";
import { basename, dirname, join, sep } from "node:path";
import { app, dialog } from "electron";
import * as builder from "./control/build-client";
import { AgentFailure } from "./control/agents";
import { BuildFailure } from "./control/grpc";
import { ControlError } from "./control/endpoint";
import { ownedDirectory } from "./local-node";
import {
  type Folder, type Operation, SetupFailure, allowed, localFolder, requireCurrent, buildError,
} from "./main-wasm-tools";
import { type AgentDraft, type AgentLanguage, type WasmBuild, agentLanguages, type SetupError } from "./wasm-setup";

export type Build = { name: string; folder: Folder; review: WasmBuild; created: boolean };

// The selected folder supplies the name even when a project resolves to a nested build.
export function agentName(folder: string) {
  const name = basename(folder).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 63).replace(/-+$/, "");
  return name || "agent";
}

export function hash(bytes: string | Buffer) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function contains(parent: string, child: string) {
  return parent === child || child.startsWith(parent + sep);
}

function decode(bytes: Buffer) {
  const text = bytes.toString("utf8");
  if (bytes.length > 65536 || text.includes("\0") || !Buffer.from(text).equals(bytes))
    throw new SetupFailure("output");
  return text;
}

// The native panel chooses one regular source file. Never hand a file
// path or a handle to the renderer or mount the source tree in the VM.
export async function readSource(op: Operation, excluded: string[], language: AgentLanguage) {
  const { label, extension } = agentLanguages[language];
  requireCurrent(op);
  const choice = await dialog.showOpenDialog(op.window, {
    title: `Open public ${label} source in the agent editor`, buttonLabel: "Open source",
    filters: [{ name: label + " source", extensions: [extension] }],
    properties: ["openFile", "noResolveAliases", "dontAddToRecent"],
  });
  requireCurrent(op);
  if (choice.canceled) throw new SetupFailure("cancelled");
  const path = choice.filePaths[0];
  const invalid = new SetupFailure("source");
  if (choice.filePaths.length !== 1 || !path || !allowed(path) || !path.endsWith("." + extension) ||
      excluded.some((dir) => contains(dir, path))) throw invalid;
  try {
    const uid = ownedDirectory(dirname(path));
    const before = lstatSync(path, { bigint: true });
    const check = (stat: BigIntStats) => {
      if (!stat.isFile() || stat.uid !== BigInt(uid) || stat.nlink !== 1n ||
          (stat.mode & 0o7133n) !== 0n || stat.size < 1n || stat.size > 65536n ||
          stat.dev !== before.dev || stat.ino !== before.ino || stat.size !== before.size ||
          stat.ctimeNs !== before.ctimeNs || stat.mtimeNs !== before.mtimeNs) throw invalid;
    };
    check(before);
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      check(await file.stat({ bigint: true }));
      const bytes = Buffer.alloc(Number(before.size));
      for (let offset = 0; offset < bytes.length;) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
        if (!bytesRead) throw invalid;
        offset += bytesRead;
      }
      check(await file.stat({ bigint: true }));
      check(lstatSync(path, { bigint: true }));
      const text = decode(bytes);
      if (!text.trim()) throw invalid;
      return text;
    } finally {
      await file.close();
    }
  } catch {
    throw invalid;
  }
}

async function request<T>(op: Operation, folders: Folder[], error: SetupError, call: () => Promise<T>) {
  requireCurrent(op, ...folders);
  try {
    const value = await call();
    requireCurrent(op, ...folders);
    return value;
  } catch (e) {
    if (op.signal.aborted) throw new SetupFailure("cancelled");
    if (e instanceof SetupFailure) throw e;
    if (e instanceof BuildFailure) throw new SetupFailure(buildError(e.stage));
    if (e instanceof AgentFailure && e.code === "unsupported") throw new SetupFailure("node");
    if (e instanceof AgentFailure && e.code === "busy") throw new SetupFailure("capacity");
    if (e instanceof ControlError) throw new SetupFailure(e.state === "timeout" ? "timeout" : "node");
    throw new SetupFailure(error);
  }
}

export function inspectBuild(op: Operation, folder: Folder): Promise<WasmBuild> {
  return request(op, [folder], "build", () => builder.inspectBuild(op.profile, op.signal, folder.path));
}

export async function importBuild(op: Operation, selected: Folder): Promise<Build> {
  const { output, review } = await request(op, [selected], "build",
    () => builder.resumeBuild(op.profile, op.signal, selected.path));
  const folder = output === selected.path ? selected : localFolder(output);
  if (!folder) throw new SetupFailure("build");
  requireCurrent(op, selected, folder);
  return { name: agentName(selected.path), folder, review, created: false };
}

export async function compileAgent(op: Operation, draft: AgentDraft, excluded: string[]) {
  requireCurrent(op);
  const choice = await dialog.showSaveDialog(op.window, {
    title: "Save a new agent build", nameFieldLabel: "New folder name",
    defaultPath: join(app.getPath("home"), draft.name), buttonLabel: "Choose build folder",
    message: "Choose a new folder for the source, WASM component and receipt. Each build uses its own folder.",
    properties: ["dontAddToRecent", "createDirectory"],
  });
  requireCurrent(op);
  if (choice.canceled) throw new SetupFailure("cancelled");
  const path = choice.filePath;
  if (!path || !allowed(path) || excluded.some((dir) => contains(dir, path)) ||
      !ownedDirectory(dirname(path)) || lstatSync(path, { throwIfNoEntry: false }))
    throw new SetupFailure("destination");
  const { name, route, source, input, expected } = draft;
  const sourcePin = hash(source);
  const inputPin = hash(input);
  const expectedPin = hash(expected);
  const approval = await dialog.showMessageBox(op.window, {
    type: "question", buttons: ["Cancel", "Build & test"], defaultId: 0, cancelId: 0, signal: op.signal,
    message: `Build ${name} in ${agentLanguages[draft.language].label} and test “${route}” on this Mac?`,
    detail: [
      "Use only public source and test data. Bunker saves the source, compiles twice in offline VMs and checks the reply in Wasmtime. Signing and deployment require separate approval.",
      `Source SHA-256\n${sourcePin}`, `Test input SHA-256\n${inputPin}`,
      `Expected reply SHA-256\n${expectedPin}`, path,
    ].join("\n\n"),
  });
  requireCurrent(op);
  if (approval.response !== 1) throw new SetupFailure("cancelled");
  const result = await request(op, [], "compile", () => builder.buildAgent(op.profile, op.signal, path, draft));
  const reply = decode(result.reply);
  if (reply !== expected) throw new SetupFailure("mismatch");
  const folder = localFolder(path);
  if (!folder) throw new SetupFailure("destination");
  // Independently reopen both files. The Go inspector enforces canonical
  // receipts, the pinned toolchain and two matched builds.
  const review = await inspectBuild(op, folder);
  if ((review.language ?? "c") !== draft.language || review.source !== sourcePin || review.input !== inputPin || review.expected !== expectedPin ||
      review.route !== route || review.receipt !== result.review.receipt)
    throw new SetupFailure("validation");
  return { build: { name: agentName(folder.path), folder, review, created: true }, reply };
}

export async function testAgent(op: Operation, build: Build, input: string) {
  if (!build.created) throw new SetupFailure("stale");
  const { folder, review } = build;
  const reply = await request(op, [folder], "test",
    () => builder.testBuild(op.profile, op.signal, join(folder.path, "agent.wasm"), review, input));
  return decode(reply);
}
