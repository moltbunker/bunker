import type { Connection } from "@bunker/schemas";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog, shell } from "electron";
import { readStatus } from "./access";
import { browserSign } from "./browser-wallet";
import { browserReview } from "./browser-wallet-review";
import { ControlError } from "./control/endpoint";
import { type PurchaseContext, PurchaseFailure, purchase } from "./control/purchase";
import { signKit } from "./main-private";
import { hash, importBuild } from "./main-wasm-build";
import { ownerFile } from "./main-wasm-setup";
import { type Operation, SetupFailure, choosePath, localFolder, requireCurrent } from "./main-wasm-tools";
import { type PurchaseArgs, type PurchaseResult, purchaseArgs } from "./purchase-bridge";

type Signer = "browser" | "kit";

export function purchaseContext(op: Operation, expected: PurchaseContext["expected"], signer: Signer = "browser"): PurchaseContext {
  const { window, signal } = op;
  return {
    ...op, expected, signer,
    async confirm(message, detail, button) {
      requireCurrent(op);
      window.focus();
      const choice = await dialog.showMessageBox(window, {
        type: "question", buttons: ["Cancel", button], defaultId: 0, cancelId: 0,
        message, detail, signal,
      });
      return choice.response === 1;
    },
    async selectBuild(input) {
      const selected = localFolder(await choosePath(op, false));
      if (!selected) throw new PurchaseFailure("build");
      const { folder, review } = await importBuild(op, selected);
      requireCurrent(op, folder);
      if (hash(input) !== review.input) throw new PurchaseFailure("build");
      return { buildDir: folder.path, component: review.component, receipt: review.receipt, route: review.route };
    },
    selectOwner: buildDir => ownerFile(op, false, buildDir ? [buildDir] : [], expected),
    async signWallet(request) {
      try {
        requireCurrent(op);
        if (signer === "kit") {
          // Check the typed documents against the authenticated decision
          // before the independent signer reviews the same operation.
          browserReview(request);
          return await signKit(request, op);
        }
        return await browserSign(request, signal, async url => {
          requireCurrent(op);
          await shell.openExternal(url);
        });
      } catch (error) {
        if (error instanceof SetupFailure && (error.code === "cancelled" || error.code === "stale"))
          throw new PurchaseFailure(error.code);
        if (error instanceof ControlError && error.state === "cancelled") throw new PurchaseFailure("cancelled");
        throw new PurchaseFailure("wallet");
      }
    },
  };
}

export function createPurchaseHandler(
  active: () => BrowserWindow | undefined, session: Session, profile: string | undefined, snapshot: () => Connection,
  context: typeof purchaseContext = purchaseContext,
) {
  let pending: { controller: AbortController; signer: Signer } | undefined;
  const cancel = () => pending?.controller.abort();
  async function perform(signer: Signer, event: IpcMainInvokeEvent, args: unknown[]): Promise<PurchaseResult> {
    if (!profile || !purchaseArgs(args)) return { ok: false, error: "denied" };
    const window = active();
    const frame = event.senderFrame;
    if (!window || !frame || !window.isFocused() || !window.isVisible() || event.sender.session !== session ||
        event.sender.isLoadingMainFrame()) return { ok: false, error: "denied" };
    let before: Connection;
    try {
      before = readStatus(event, [], window.webContents, snapshot());
    } catch { return { ok: false, error: "denied" }; }
    if (args[0] === "cancel") {
      if (pending && pending.signer !== signer) return { ok: false, error: "denied" };
      cancel();
      return { ok: true };
    }
    if (pending) return { ok: false, error: "busy" };
    if (before.state !== "online") return { ok: false, error: "unavailable" };
    const expected = { profile: before.status.profile, generation: BigInt(before.status.generation) };
    const controller = new AbortController();
    pending = { controller, signer };
    // The browser and the independent owner prompt can take focus. Losing
    // this specific document, node generation or profile ends the operation.
    const current = () => {
      if (controller.signal.aborted || window !== active() || window.isDestroyed() || !window.isVisible() ||
          frame.detached || frame !== event.sender.mainFrame || event.sender.isLoadingMainFrame()) return false;
      const after = readStatus(event, [], window.webContents, snapshot());
      return after.state === "online" && after.status.profile === expected.profile &&
        BigInt(after.status.generation) === expected.generation;
    };
    try {
      const op = context({ profile, current, window, signal: controller.signal }, expected, signer);
      await purchase(op, args);
      return current() ? { ok: true } : { ok: false, error: "stale" };
    } catch (error) {
      if (controller.signal.aborted) return { ok: false, error: "cancelled" };
      return failedPurchase(error, args);
    } finally {
      controller.abort();
      pending = undefined;
    }
  }
  // The trusted channel fixes the signer before any payment arguments
  // are read. Both channels share one lock and the same lifetime checks.
  return {
    handle: (event: IpcMainInvokeEvent, ...args: unknown[]) => perform("browser", event, args),
    handleKit: (event: IpcMainInvokeEvent, ...args: unknown[]) => perform("kit", event, args),
    cancel,
  };
}

function failedPurchase(error: unknown, args: PurchaseArgs): PurchaseResult {
  if (error instanceof PurchaseFailure) return { ok: false, error: error.code };
  if (error instanceof SetupFailure) {
    if (error.code === "cancelled") return { ok: false, error: "cancelled" };
    return { ok: false, error: error.code === "owner" ? "owner" : "build" };
  }
  if (error instanceof ControlError && error.state === "denied") return { ok: false, error: "denied" };
  return { ok: false, error: args[0] === "pair" || args[0] === "disconnect" ? "wallet" : "payment" };
}
