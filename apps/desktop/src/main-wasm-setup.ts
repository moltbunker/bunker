import { basename, dirname, join } from "node:path";
import { app, dialog } from "electron";
import {
  changeAgent, listAgents, prepareAgent, proveAgent,
} from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import { ControlError } from "./control/endpoint";
import { approveAgent, openOwner } from "./control/owner-client";
import type { WasmFleet } from "./wasm-bridge";
import type { SetupArgs, SetupError, WasmSetupResult } from "./wasm-setup";
import {
  type Build, compileAgent, contains, hash, inspectBuild, readSource, testAgent,
} from "./main-wasm-build";
import {
  type Operation, SetupFailure, choosePath, localFolder, ownerDestination, requireCurrent,
} from "./main-wasm-tools";

type Owner = { directory: string; key: string };
const releaseSeconds = 900;

async function consent(op: Operation, activate: boolean, detail: string[]) {
  requireCurrent(op);
  const choice = await dialog.showMessageBox(op.window, {
    type: "question", buttons: ["Cancel", activate ? "Review activation" : "Review signature"],
    message: activate ? "Allow public requests on this Mac?" : "Review the public release",
    detail: detail.join("\n\n"), defaultId: 0, cancelId: 0, signal: op.signal,
  });
  requireCurrent(op);
  if (choice.response !== 1) throw new SetupFailure("cancelled");
}

// Ask the node once. Keep only a fixed code from a refusal.
async function ask<T>(op: Operation, refused: SetupError, call: Promise<T>): Promise<T> {
  try {
    const value = await call;
    requireCurrent(op);
    return value;
  } catch (error) {
    if (error instanceof AgentFailure) {
      if (error.code === "busy") throw new SetupFailure("busy");
      if (error.code === "unsupported") throw new SetupFailure("node");
      throw new SetupFailure(error.code === "missing" ? "stale" : refused);
    }
    if (error instanceof ControlError) {
      if (error.state === "cancelled") throw new SetupFailure("cancelled");
      throw new SetupFailure(error.state === "incompatible" ? refused : "node");
    }
    throw error;
  }
}

// The daemon starts the trusted prompt. The selected path is never opened
// by this client and the renderer can only receive the public identity.
async function ownerCall<T>(op: Operation, refused: SetupError, call: Promise<T>) {
  try {
    return await ask(op, refused, call);
  } finally {
    if (op.current()) {
      app.focus();
      op.window.focus();
    }
  }
}

async function ownerFile(op: Operation, create: boolean, excluded: string[]): Promise<Owner> {
  const target = create ? await ownerDestination(op) : await choosePath(op, true);
  const directory = create ? target : dirname(target);
  if ([op.profile, ...excluded].some((path) => contains(path, directory) || contains(directory, path)))
    throw new SetupFailure("owner");
  const selection = create ? join(directory, "owner.vault") : target;
  if (basename(selection) !== "owner.vault" || Buffer.byteLength(selection) >= 1024) throw new SetupFailure("owner");
  const key = await ownerCall(op, "owner", openOwner(op.profile, op.signal, selection, create));
  return { directory, key };
}

// Name an agent after its build folder, as the command line does by default.
function agentName(folder: string) {
  const name = basename(folder).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 63).replace(/-+$/, "");
  return name || "agent";
}

async function release(op: Operation, build: Build, owner: Owner, input: string) {
  const b = build.review;
  requireCurrent(op, build.folder);
  const { fleet, payload } = await ask(op, "build", prepareAgent(op.profile, op.signal, {
    name: agentName(build.folder.path), buildDir: build.folder.path, component: b.component, receipt: b.receipt,
    owner: owner.key, input, seconds: releaseSeconds,
  }));
  let requested = false;
  try {
    const now = Math.floor(Date.now() / 1000);
    if (hash(payload) !== fleet.release || fleet.routes.length !== 1 || fleet.routes[0] !== b.route ||
        fleet.expires <= now || fleet.expires > now + releaseSeconds) throw new SetupFailure("build");
    await consent(op, false, [
      `${fleet.name} answers the public route “${b.route}” with three clones on this Mac. Each clone has one spare. It can’t spend money or act outside its replies. Expires ${new Date(fleet.expires * 1000).toLocaleString()}.`,
      "After you sign, the clones start and prove that they work. Requests stay blocked until you sign again.",
      "Compare both digests with your own build records. A receipt alone cannot establish who built the application.",
      `Component SHA-256\n${b.component}`, `Receipt SHA-256\n${b.receipt}`,
      `Owner\n${owner.key}`, `Release SHA-256\n${fleet.release}`,
    ]);
    requireCurrent(op, build.folder);
    requested = true;
    return await ownerCall(op, "signing", approveAgent(op.profile, op.signal, fleet));
  } catch (error) {
    // A lost response can mean enrollment already succeeded. Only discard
    // a draft before sending it, or after an explicit native cancellation.
    if (!requested || (!op.signal.aborted && error instanceof SetupFailure && error.code === "cancelled"))
      await changeAgent(op.profile, AbortSignal.timeout(5000), fleet, "remove").catch(() => undefined);
    throw error;
  }
}

async function activate(op: Operation, owner: Owner, fleet: WasmFleet) {
  const proof = await ask(op, "proof", proveAgent(op.profile, op.signal, fleet));
  await consent(op, true, [
    `All three clones of ${fleet.name} returned signed proofs that they are ready. Anyone you invited can send public requests until ${new Date(fleet.expires * 1000).toLocaleString()}.`,
    `Approved routes\n${fleet.routes.join(", ")}`,
    `Owner\n${owner.key}`, `Release SHA-256\n${fleet.release}`,
    `Activation SHA-256\n${proof.activation}`,
    "The owner authority checks proof freshness again when signing.",
  ]);
  const result = await ownerCall(op, "signing", approveAgent(op.profile, op.signal, fleet, proof.activation));
  if (!result.active) throw new SetupFailure("stale");
  return result;
}

// Native-only selection state. No renderer request can provide a path,
// an executable, an arbitrary signing packet, keys or provider addresses.
export class WasmPreparation {
  private build?: Build;
  private owner: Owner | undefined;

  async perform(op: Operation, args: SetupArgs): Promise<WasmSetupResult> {
    const [action, input] = args;
    if (action === "source" || action === "compile") {
      const excluded = [op.profile];
      if (this.owner) excluded.push(this.owner.directory);
      if (action === "source") {
        const source = await readSource(op, excluded, input);
        requireCurrent(op);
        return { ok: true, source };
      }
      if (this.build) excluded.push(this.build.folder.path);
      const { build, reply } = await compileAgent(op, input, excluded);
      requireCurrent(op, build.folder);
      this.build = build;
      this.owner = undefined;
      return { ok: true, build: build.review, name: agentName(build.folder.path), reply };
    }
    if (action === "inspect") {
      const folder = localFolder(await choosePath(op, false));
      if (!folder) throw new SetupFailure("build");
      const review = await inspectBuild(op, folder);
      this.build = { folder, review, created: false };
      this.owner = undefined;
      return { ok: true, build: review, name: agentName(folder.path) };
    }
    if (action === "activate") {
      const agents = await ask(op, "proof", listAgents(op.profile, op.signal));
      const fleet = agents.fleets.find((record) => record.agent === input);
      if (!fleet) throw new SetupFailure("stale");
      if (fleet.active) return { ok: true, fleet };
      if (fleet.state !== "ready" || fleet.slots.some((s) => s.replacement)) throw new SetupFailure("proof");
      if (this.owner?.key !== fleet.owner) this.owner = await ownerFile(op, false, []);
      if (this.owner.key !== fleet.owner) throw new SetupFailure("owner");
      return { ok: true, fleet: await activate(op, this.owner, fleet) };
    }
    if (!this.build) throw new SetupFailure("stale");
    if (action === "test") return { ok: true, reply: await testAgent(op, this.build, input) };
    if (action === "new-owner" || action === "open-owner") {
      this.owner = await ownerFile(op, action === "new-owner", [this.build.folder.path]);
      return { ok: true, owner: this.owner.key };
    }
    if (action !== "release" || !this.owner) throw new SetupFailure("owner");
    if (hash(input) !== this.build.review.input) throw new SetupFailure("input");
    const fleet = await release(op, this.build, this.owner, input);
    delete this.build;
    return { ok: true, fleet };
  }
}
