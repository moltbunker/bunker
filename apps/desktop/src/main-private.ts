import { lstatSync, mkdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog } from "electron";
import type { Connection } from "@bunker/schemas";
import { readStatus } from "./access";
import { type BrowserDecision, browserReview } from "./browser-wallet-review";
import { ControlError } from "./control/endpoint";
import { ownerFile } from "./main-wasm-setup";
import { type Operation, SetupFailure, allowed, choosePath, localFolder, ownerDestination, requireCurrent } from "./main-wasm-tools";
import { type PrivateAction, type PrivateRequest, type PrivateResult, validPrivateReport, validPrivateRequest } from "./private-bridge";
import { terminalReview } from "./terminal-review";

const prompts: Record<PrivateAction, string> = {
  "owner-create": "Create a new owner vault",
  "kit-make": "Show the recovery kit and check three words",
  "kit-check": "Verify all twelve recovery words",
  "kit-restore": "Restore an owner into a new private folder",
  "wallet-address": "Read the recovery wallet address",
  discover: "Find the stored agents and this device ID",
  init: "Create an encrypted store", list: "Read the names of stored items",
  put: "Store a value or file, replacing any item with the same name",
  get: "Save a decrypted copy on this Mac", export: "Export all items as plaintext",
  delete: "Delete this item from the replicated store",
  erase: "Permanently erase the store and retire this agent ID",
  renew: "Extend storage from today", handoff: "Transfer write access to another device",
  recover: "Take write access back on this device",
  run: "Run this program once and replace the selected value",
  allow: "Share a new hosting key with every hosting node and spare",
  seal: "Keep the next hosting key private. Previous holders may retain earlier keys",
  "secret-list": "Read local secret names and grants",
  "secret-set": "Save a local credential and revoke any previous grant",
  "secret-grant": "Allow a trusted connector to receive this credential",
  "secret-use": "Send the credential once to the pinned connector",
  "secret-run": "Allow one program run to request one call using this credential",
  "secret-revoke": "Withdraw the connector grant",
  "secret-remove": "Delete the credential and its grant from this Mac",
};
function overlaps(a: string, b: string) {
  const x = `${a.toLowerCase()}/`;
  const y = `${b.toLowerCase()}/`;
  return x.startsWith(y) || y.startsWith(x);
}

async function selectVault(op: Operation, restore = false) {
  const path = restore ? join(await ownerDestination(op), "owner.vault") : await choosePath(op, true);
  requireCurrent(op);
  if (basename(path) !== "owner.vault" || overlaps(dirname(path), op.profile) ||
      (!restore && !localFolder(dirname(path)))) throw new SetupFailure("owner");
  return path;
}

async function selectFile(op: Operation, q: PrivateRequest, vault: string) {
  const output = q.action === "get" || q.action === "export";
  const program = q.action === "run" || q.action === "secret-run";
  if (!output && !program && q.action !== "put" && q.action !== "secret-set") return;
  const title = output ? "Choose a new destination in a private folder" : program
    ? "Choose the reviewed WASM program" : "Choose a private file (owner only)";
  requireCurrent(op);
  const choice = output
    ? await dialog.showSaveDialog(op.window, { title, buttonLabel: "Use destination", properties: ["dontAddToRecent", "showHiddenFiles"] })
    : await dialog.showOpenDialog(op.window, { title, buttonLabel: "Review", properties: ["openFile", "dontAddToRecent", "showHiddenFiles", "noResolveAliases"] });
  requireCurrent(op);
  if (choice.canceled) throw new SetupFailure("cancelled");
  const path = "filePath" in choice ? choice.filePath : choice.filePaths[0];
  if (!path || !allowed(path) || !localFolder(dirname(path)) || overlaps(dirname(vault), path) ||
      overlaps(op.profile, path) || basename(path).toLowerCase() === "owner.vault")
    throw new SetupFailure("destination");
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (output ? !!st : !st?.isFile() || st.uid !== process.geteuid?.() ||
      st.nlink !== 1 || ![0o600, 0o400].includes(st.mode & 0o7777)) throw new SetupFailure("destination");
  return path;
}

// Each transaction has its own native vault selection. The signer checks the
// complete decision, including the payer, and asks for fresh approval.
export async function signKit(request: BrowserDecision, op: Operation): Promise<Uint8Array> {
  const review = browserReview(request);
  const vault = await selectVault(op);
  requireCurrent(op);
  const answer = await terminalReview({ action: "wallet-sign", profile: op.profile, vault, decision: request.decision },
    op.signal, () => op.current() && Date.now() < review.expires);
  requireCurrent(op);
  const proof = answer && typeof answer === "object" && "signature" in answer && Object.keys(answer).length === 1
    ? answer.signature : undefined;
  if (typeof proof !== "string" || !/^[0-9a-f]+$/.test(proof) ||
      proof.length !== (review.documents?.length === 2 ? 260 : 130)) throw new ControlError("denied");
  return Buffer.from(proof, "hex");
}

export function reviewText(q: PrivateRequest, vault?: string, file?: string) {
  return [
    q.owner && `Owner  ${q.owner}`, q.agent && `Agent  ${q.agent}`, q.name && `Name  ${q.name}`,
    q.revision && `Expected revision  ${q.revision}`, q.days && `Days  ${q.days}`,
    q.peer && `Peer  ${q.peer}`, q.binding && `Connector  ${q.binding}`,
    q.seconds && `Grant duration in seconds  ${q.seconds}`, q.digest && `Program SHA-256  ${q.digest}`,
    q.artifact && "Store as a file", file && `File  ${file}`, vault && `Vault  ${vault}`,
    "The signed Bunker tools will open in Terminal. Enter private information only in the signer.",
  ].filter(Boolean).join("\n\n");
}

export function createPrivateHandler(
  active: () => BrowserWindow | undefined, session: Session, profile: string | undefined, snapshot: () => Connection,
) {
  let pending: AbortController | undefined;
  const cancel = () => pending?.abort();
  async function handle(event: IpcMainInvokeEvent, ...args: unknown[]): Promise<PrivateResult> {
    const q = args[0];
    const window = active();
    const frame = event.senderFrame;
    if (!profile || args.length !== 1 || !validPrivateRequest(q) || !window || !frame ||
      !window.isFocused() || !window.isVisible() || event.sender.session !== session ||
      event.sender.isLoadingMainFrame()) return { ok: false, error: "denied" };
    if (pending) return { ok: false, error: "busy" };
    const controller = new AbortController();
    const { signal } = controller;
    pending = controller;
    try {
      const before = readStatus(event, [], window.webContents, snapshot());
      if (before.state !== "online" || before.status.state !== "ready") return { ok: false, error: "unavailable" };
      const expected = { profile: before.status.profile, generation: BigInt(before.status.generation) };
      const current = () => {
        try {
          if (signal.aborted || window !== active() || window.isDestroyed() || !window.isVisible() ||
              frame.detached || frame !== event.sender.mainFrame || event.sender.isLoadingMainFrame()) return false;
          const now = readStatus(event, [], window.webContents, snapshot());
          return now.state === "online" && now.status.state === "ready" && now.status.profile === expected.profile &&
            BigInt(now.status.generation) === expected.generation;
        } catch { return false; }
      };
      const op = { window, profile, signal, current };
      if (q.action === "owner-create") {
        const owner = await ownerFile(op, true, [], expected);
        requireCurrent(op);
        return { ok: true, report: { owner: owner.key } };
      }
      const restore = q.action === "kit-restore";
      const vault = q.action === "discover" ? undefined : await selectVault(op, restore);
      const file = vault ? await selectFile(op, q, vault) : undefined;
      requireCurrent(op);
      const choice = await dialog.showMessageBox(window, {
        type: "question", buttons: ["Cancel", "Continue in Terminal"], defaultId: 0, cancelId: 0,
        message: prompts[q.action], detail: reviewText(q, vault, file), signal,
      });
      if (choice.response !== 1) return { ok: false, error: "cancelled" };
      requireCurrent(op);
      if (vault && restore) mkdirSync(dirname(vault), { mode: 0o700 });
      const report = await terminalReview({ ...q, profile, profileID: expected.profile, generation: String(expected.generation),
        ...(vault ? { vault } : {}), ...(file ? { file } : {}) }, signal, current);
      if (!current()) return { ok: false, error: "stale" };
      if (q.action === "allow" || q.action === "seal") {
        if (!report || typeof report !== "object" || !("agent" in report) || report.agent !== q.agent)
          return { ok: false, error: "failed" };
        Reflect.deleteProperty(report, "agent");
      }
      if (!validPrivateReport(q.action, report)) return { ok: false, error: "failed" };
      return { ok: true, report };
    } catch (error) {
      if (signal.aborted || error instanceof SetupFailure && error.code === "cancelled") return { ok: false, error: "cancelled" };
      if (error instanceof SetupFailure && error.code === "stale") return { ok: false, error: "stale" };
      return { ok: false, error: error instanceof Error && error.message === "timeout" ? "timeout" : "failed" };
    } finally {
      controller.abort();
      pending = undefined;
    }
  }
  return { handle, cancel };
}
