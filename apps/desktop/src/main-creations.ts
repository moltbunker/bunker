import { execFile } from "node:child_process";
import { get } from "node:http";
import { homedir } from "node:os";
import type { Connection } from "@bunker/schemas";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog, shell } from "electron";
import { readStatus } from "./access";
import { type CreationRequest, type CreationResult, validCreationRequest, validCreations } from "./creations-bridge";
import { withLocalTool } from "./local-node";

declare const __BUNKER_CLI_SHA256__: string;
const denied = { ok: false, error: "denied" } as const;
const invalid = { ok: false, error: "invalid" } as const;
// The renderer can select neither the endpoint nor the CLI environment.
const mode = process.env.BUNKER_CREATIONS_PORT || "4350";
export const creationsLab = mode === "14310";
const launcher = creationsLab ? "http://127.0.0.1:14310/" :
  mode === "4310" ? "http://127.0.0.1:4310/" : "http://127.0.0.1:4350/";

export type ToolRequest = CreationRequest | { version: 1; action: "launcher" };
type Pins = { origin: string; deployment: string };
const direct = (q: ToolRequest) => q.action === "launch" || q.action === "launch_status";

function validPins(origin: unknown, deployment: unknown): Pins | undefined {
  if (typeof origin !== "string" || typeof deployment !== "string" || !/^0x[0-9a-f]{64}$/.test(deployment) ||
      /^0x0+$/.test(deployment) || origin.length > 261) return;
  if (origin === "http://127.0.0.1:14532") return { origin, deployment };
  if (!/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(origin)) return;
  try {
    if (new URL(origin).origin === origin) return { origin, deployment };
  } catch { return; }
}

function request(q: ToolRequest, signal: AbortSignal, selected?: Pins): Promise<unknown> {
  const sha = typeof __BUNKER_CLI_SHA256__ === "string" ? __BUNKER_CLI_SHA256__ : "";
  return withLocalTool(process.resourcesPath, "bunker", sha, signal, path =>
    new Promise((resolve, reject) => {
      const args = ["creations", "request"];
      if (q.action === "discard") args.push("--yes"); // Native confirmation succeeded.
      const env: NodeJS.ProcessEnv = { HOME: homedir(), BUNKER_CREATIONS_PORT: mode };
      if (direct(q)) {
        if (!selected) return reject(new Error("Missing launcher settings"));
        env.BUNKER_CREATIONS_ORIGIN = selected.origin;
        env.BUNKER_CREATIONS_DEPLOYMENT = selected.deployment;
      } else if (q.action === "launcher") {
        const { BUNKER_CREATIONS_ORIGIN: origin, BUNKER_CREATIONS_DEPLOYMENT: deployment } = process.env;
        if (origin !== undefined || deployment !== undefined) {
          const pins = validPins(origin, deployment);
          if (!pins) return reject(new Error("Missing launcher settings"));
          env.BUNKER_CREATIONS_ORIGIN = pins.origin;
          env.BUNKER_CREATIONS_DEPLOYMENT = pins.deployment;
        }
      }
      const child = execFile(path, args, {
        cwd: "/", env, signal, timeout: 12_000, maxBuffer: 512 * 1024 + 1,
      }, (error, stdout) => {
        if (error) return reject(error);
        try { resolve(JSON.parse(stdout)); } catch { reject(new Error("Invalid result")); }
      });
      child.stdin?.once("error", reject);
      child.stdin?.end(JSON.stringify(q));
    }),
  );
}

// Check only the fixed local test service. Never follow a redirect or send
// draft text, wallet details or credentials as part of this check.
function ready(signal: AbortSignal) {
  return new Promise<boolean>(resolve => {
    const probe = get(`${launcher}api/v1/health`, { agent: false, signal }, res => {
      const finish = (ok: boolean) => { res.destroy(); resolve(ok); };
      if (res.statusCode !== 200) return finish(false);
      let body = "";
      res.setEncoding("utf8").on("data", (chunk: string) => {
        body += chunk;
        if (body.length > 32768) finish(false);
      });
      res.once("error", () => finish(false));
      res.once("end", () => {
        try {
          const value = JSON.parse(body);
          finish(value?.chainId === 31337 && value.source === "postgresql");
        } catch { finish(false); }
      });
    });
    probe.setTimeout(2000, () => probe.destroy());
    probe.once("error", () => resolve(false));
    probe.once("close", () => resolve(false));
  });
}

// Older installations open the creation form but cannot import a draft.
// Check the local HTML with no draft data before deciding which URL to use.
export function draftSupport(signal: AbortSignal) {
  const limit = 64 * 1024;
  return new Promise<"manual" | "prefill" | "offline">(resolve => {
    const probe = get(launcher, {
      agent: false, signal: AbortSignal.any([signal, AbortSignal.timeout(2000)]),
      headers: { Accept: "text/html", "Cache-Control": "no-store" },
    }, res => {
      const fail = () => { resolve("offline"); res.destroy(); };
      res.once("error", fail);
      if (res.statusCode !== 200 || res.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "text/html" ||
          Number(res.headers["content-length"]) > limit) return fail();
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > limit) return fail();
        chunks.push(chunk);
      });
      res.once("end", () => {
        if (!res.complete || !total || total > limit) return fail();
        try {
          const html = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
          if (!html.trim()) return fail();
          const head = html.replace(/<!--[\s\S]*?-->/g, "").match(/<head\b[^>]*>([\s\S]*?)<\/head>/i)?.[1] ?? "";
          const markup = head.replace(/<(script|style|title|template)\b[^>]*>[\s\S]*?<\/\1>/gi, "");
          resolve(/<meta\s+name="bunker-creations"\s+content="1"\s*\/?>/.test(markup) ? "prefill" : "manual");
        } catch { fail(); }
      });
    });
    probe.once("error", () => resolve("offline"));
    probe.once("close", () => resolve("offline"));
  });
}

// Never pass through a CLI-supplied URL. Check its exact origin, path and
// payload against the fresh result, then construct the browser link locally.
export function checkCreation(q: CreationRequest, wire: unknown, pins?: Pins) {
  if (!wire || typeof wire !== "object" || Array.isArray(wire)) return;
  const { reviewUrl, ...data } = wire as Record<string, unknown>;
  if (!validCreations(q, data)) return;
  if (q.action === "launch" || q.action === "launch_status") {
    if (!pins || !validPins(pins.origin, pins.deployment) || data.deployment !== pins.deployment) return;
    if (q.action === "launch_status") return reviewUrl === undefined ? { data, url: undefined } : undefined;
    const first = data.drafts?.[0];
    if (!first) return;
    const fields = { version: 3, chainId: 84532, deployment: pins.deployment,
      name: first.name, symbol: first.symbol, account: q.account.toLowerCase() };
    // The CLI uses Go's JSON encoder. Mirror its escaped ampersand in public names.
    const body = JSON.stringify(fields).replaceAll("&", "\\u0026");
    const url = `${pins.origin}/#/create?draft=` + Buffer.from(body).toString("base64url");
    return reviewUrl === url ? { data, url } : undefined;
  }
  if (q.action === "claim") {
    const url = `${launcher}#/admin/${q.poolId}/fees`;
    return reviewUrl === url ? { data, url } : undefined;
  }
  if (q.action !== "resume" && q.action !== "prepare")
    return reviewUrl === undefined ? { data, url: undefined } : undefined;
  const prefix = `${launcher}#/create?draft=`;
  const first = data.drafts?.[0];
  if (!first || typeof reviewUrl !== "string" || !reviewUrl.startsWith(prefix)) return;
  const encoded = reviewUrl.slice(prefix.length);
  if (!/^[a-zA-Z0-9_-]{1,8192}$/.test(encoded)) return;
  const bytes = Buffer.from(encoded, "base64url");
  if (bytes.toString("base64url") !== encoded) return;
  const { name, symbol, category, description } = first;
  const expected = { version: 1, name, symbol, category, description };
  try {
    const fields = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (Object.keys(fields).length !== Object.keys(expected).length ||
        !Object.entries(expected).every(([key, value]) => fields[key] === value)) return;
  } catch { return; }
  // Saving a draft never opens a browser. Review requires a separate click.
  const url = q.action === "resume" ? prefix + Buffer.from(JSON.stringify(expected)).toString("base64url") : undefined;
  return { data, url };
}

// Ask the pinned CLI for the configured public deployment, independently
// of the review payload. A Finder launch uses the same saved settings.
async function launcherPins(run: typeof request, signal: AbortSignal) {
  const raw = await run({ version: 1, action: "launcher" }, signal).catch(() => undefined);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return;
  const v = raw as Record<string, unknown>;
  if (v.version !== 1 || v.action !== "launcher" || v.chainId !== 84532 || Object.keys(v).length !== 5) return;
  return validPins(v.origin, v.deployment);
}

export function createCreationsHandler(
  active: () => BrowserWindow | undefined, session: Session, snapshot: () => Connection,
  run = request, online = ready, support = draftSupport,
) {
  let pending: AbortController | undefined;
  async function handle(event: IpcMainInvokeEvent, ...args: unknown[]): Promise<CreationResult> {
    const window = active();
    const frame = event.senderFrame;
    if (mode !== "4350" && mode !== "4310" && !creationsLab) return denied;
    if (!window || !frame || args.length !== 1 || !validCreationRequest(args[0])) return denied;
    const q = args[0];
    const current = () => {
      try {
        if (active() !== window || window.isDestroyed() || !window.isFocused() || !window.isVisible() ||
            frame !== event.sender.mainFrame || event.sender.session !== session || event.sender.isLoadingMainFrame()) return false;
        readStatus(event, [], window.webContents, snapshot());
        return true;
      } catch { return false; }
    };
    if (!current()) return denied;
    if (pending) return { ok: false, error: "busy" };
    const controller = new AbortController();
    const { signal } = controller;
    pending = controller;
    const timer = setTimeout(() => controller.abort(), q.action === "discard" || q.action === "launch" ? 90_000 : 22_000);
    try {
      if (q.action === "discard") {
        const lookup = { version: 1, action: "resume", id: q.id } as const;
        const draft = checkCreation(lookup, await run(lookup, signal))?.data.drafts?.[0];
        if (!draft || signal.aborted || !current()) return denied;
        const choice = await dialog.showMessageBox(window, {
          type: "warning", buttons: ["Cancel", "Discard draft"], cancelId: 0, defaultId: 0, signal,
          message: "Discard this local token draft?",
          detail: [draft.name, draft.symbol, draft.id, "This deletes only the saved draft on this Mac."].join("\n"),
        });
        if (choice.response !== 1 || signal.aborted || !current()) return denied;
      }
      const pins = direct(q) ? await launcherPins(run, signal) : undefined;
      if (signal.aborted || !current()) return denied;
      if (direct(q) && !pins) return { ok: false, error: "unconfigured" };
      const result = checkCreation(q, pins ? await run(q, signal, pins) : await run(q, signal), pins);
      if (!result) return invalid;
      if (signal.aborted || !current()) return denied;
      if (q.action === "launch") {
        const draft = result.data.drafts?.[0];
        if (!pins || !draft || !result.url) return invalid;
        const rehearsal = pins.origin === "http://127.0.0.1:14532";
        const choice = await dialog.showMessageBox(window, {
          type: "question", buttons: ["Cancel", "Open review"], defaultId: 0, cancelId: 0, signal,
          message: "Review this launch on Base Sepolia?",
          detail: [`${draft.name} · ${draft.symbol}`, `Issuer  ${q.account}`,
            rehearsal ? "Local rehearsal · 84532" : "Base Sepolia testnet · 84532",
            `Launcher  ${pins.origin}`, `Deployment  ${pins.deployment}`,
            "Check the destination before continuing. Approve issuance separately in your wallet."].join("\n\n"),
        });
        if (choice.response !== 1 || signal.aborted || !current()) return denied;
        const after = await launcherPins(run, signal);
        if (signal.aborted || !current() || after?.origin !== pins.origin || after.deployment !== pins.deployment) return denied;
        await shell.openExternal(result.url);
        return { ok: true, data: result.data };
      }
      if (result.url) {
        if (!(await online(signal))) return { ok: false, error: "offline" };
        if (signal.aborted || !current()) return denied;
        if (q.action === "resume") {
          const handoff = await support(signal);
          if (handoff === "offline") return { ok: false, error: "offline" };
          if (signal.aborted || !current()) return denied;
          if (handoff === "manual") {
            await shell.openExternal(`${launcher}#/create`);
            return { ok: true, data: result.data, manual: true };
          }
        }
        await shell.openExternal(result.url);
      }
      return { ok: true, data: result.data };
    } catch {
      return { ok: false, error: signal.aborted ? "unavailable" : "failed" };
    } finally {
      clearTimeout(timer);
      controller.abort();
      pending = undefined;
    }
  }
  return { handle, cancel: () => pending?.abort() };
}
