import { useEffect, useRef, useState } from "react";
import type { DesktopBridge } from "../bridge";
import {
  type PrivateAction, type PrivateReport, type PrivateRequest, type PrivateResult, privateReply, validPrivateRequest,
} from "../private-bridge";
import type { WasmFleet } from "../wasm-bridge";

export type StorageAction = Exclude<PrivateAction, "owner-create" | "wallet-address" | `kit-${string}`>;
export type StorageTarget = Pick<WasmFleet, "owner" | "agent" | "name"> &
  Partial<Pick<WasmFleet, "release" | "component" | "expires" | "state" | "hosting">>;
export type PanelProps = {
  fleet: StorageTarget;
  fresh: boolean;
  privateAction: NonNullable<DesktopBridge["privateAction"]>;
};
export type Draft = {
  action: StorageAction;
  name?: string;
  artifact?: boolean;
  peer?: string;
  binding?: string;
  duration?: string;
};

const failures: Record<Extract<PrivateResult, { ok: false }>["error"], string> = {
  busy: "Finish the open request first.",
  cancelled: "Review cancelled. Check the latest details before trying again.",
  stale: "Something changed. Refresh and review the new details.",
  unavailable: "The service didn’t answer. Check the owner daemon and its storage configuration.",
  denied: "Access denied. Check the owner, current writer or connector grant.",
  failed: "The request wasn’t confirmed. Check the latest details before trying again.",
  timeout: "The request timed out. Check what happened before trying again.",
};

const confirmed: Record<StorageAction, string> = {
  list: "Storage checked.", discover: "Storage group checked.", init: "Encrypted storage created.",
  put: "Saved.", get: "Downloaded.", delete: "Item deleted.", export: "Download complete.",
  run: "Value updated.", erase: "Storage erased. This agent ID is retired in this group.",
  renew: "Storage extended.", recover: "This device now writes to the store.", handoff: "Write access transferred.",
  allow: "Hosting key signed.", seal: "A new key was signed with no hosting nodes.",
  "secret-list": "Secrets checked.", "secret-set": "Secret saved locally. Check secrets to see the new list.",
  "secret-grant": "Grant saved. Check secrets before using it.",
  "secret-use": "The connector confirmed the request.", "secret-run": "The connector confirmed the agent’s request.",
  "secret-revoke": "Grant revoked. Check secrets to refresh the list.",
  "secret-remove": "Secret removed from this device. Check secrets to refresh the list.",
};

// The caller keys a panel by this identity, so neither an open confirmation
// nor an in-flight reply can carry over to another release or device view.
export function panelKey({ fleet, fresh }: PanelProps) {
  return [fleet.owner, fleet.agent, fleet.release, fleet.component, fleet.expires, fresh].join("/");
}

const seconds = () => Math.floor(Date.now() / 1000);
const duration = (v = "") => /^[1-9][0-9]{0,6}$/.test(v) ? Number(v) : 0;

export function current(fleet: StorageTarget, fresh: boolean, now = seconds()) {
  return fresh && (fleet.expires === undefined || fleet.expires > now) && fleet.state !== "expired";
}

// Only the action-specific fields are sent. The latest signed catalog
// supplies the revision. The local grant supplies both connector IDs.
export function requestFor(draft: Draft, fleet: StorageTarget, report?: PrivateReport, now = seconds()): PrivateRequest | undefined {
  const { action, name } = draft;
  const { owner, agent, component } = fleet;
  const base = { owner, agent, action };
  const { revision, writer, device, expires = 0 } = report ?? {};
  const item = report?.items?.find(i => i.name === name);
  const secret = report?.secrets?.find(i => i.name === name);
  const term = duration(draft.duration);
  const mine = !!writer && writer === device;
  const active = expires > now;
  const retained = expires + 30 * 86400 > now;
  let request: unknown;
  switch (action) {
    case "discover": request = { owner, action }; break;
    case "list": case "secret-list": request = base; break;
    case "allow": case "seal":
      if (fleet.release && fleet.state !== "prepared" && fleet.hosting?.nodes &&
          (action === "allow" ? !fleet.hosting.holders && fleet.hosting.nodes <= 4 : fleet.hosting.holders > 0)) request = base;
      break;
    case "init": if (!revision) request = { ...base, days: term }; break;
    case "export": if (revision && retained) request = base; break;
    case "get": if (item && retained) request = { ...base, name }; break;
    case "put": if (mine && active) request = { ...base, name, revision, artifact: !!draft.artifact }; break;
    case "delete": if (mine && active && item) request = { ...base, name, revision }; break;
    case "run":
      if (mine && active && !item?.artifact) request = { ...base, name, revision, digest: component };
      break;
    case "renew":
      if (mine && retained && now + term * 86400 > expires) request = { ...base, days: term, revision };
      break;
    case "recover": if (retained && writer && device && !mine) request = { ...base, revision }; break;
    case "handoff":
      if (mine && active && draft.peer !== device) request = { ...base, peer: draft.peer, revision };
      break;
    case "erase": if (mine && retained) request = { ...base, revision }; break;
    case "secret-set": request = { ...base, name }; break;
    case "secret-grant":
      if (secret) request = { ...base, name, peer: draft.peer, binding: draft.binding, seconds: term };
      break;
    case "secret-use": case "secret-run":
      if (secret?.active && secret.until && secret.until > now) {
        request = { ...base, name, peer: secret.node, binding: secret.binding,
          ...(action === "secret-run" ? { digest: component } : {}) };
      }
      break;
    case "secret-revoke": case "secret-remove":
      if (secret) request = { ...base, name };
      break;
  }
  return validPrivateRequest(request) ? request : undefined;
}

export type Snapshot = {
  catalog?: PrivateReport;
  discovery?: PrivateReport;
  hosting?: PrivateReport;
  secrets?: PrivateReport;
  retired?: boolean;
};

export function nextSnapshot(last: Snapshot, action: StorageAction, result: PrivateResult): Snapshot {
  // A failure can follow a committed change. Never offer a retry against
  // a catalog or grant that may have changed.
  if (!result.ok) return {};
  const { report } = result;
  switch (action) {
    case "discover": return { ...last, discovery: report };
    case "allow": case "seal": return { ...last, hosting: report };
    case "get": return last.catalog?.revision === report.revision ? last : {};
    case "erase": return { retired: true };
    case "secret-list": return { secrets: report };
    case "secret-set": case "secret-grant": case "secret-revoke": case "secret-remove": return {};
    case "secret-use": case "secret-run": return last;
    default: return { ...last, catalog: report };
  }
}

export function usePrivateCommands({ fleet, fresh, privateAction }: PanelProps) {
  const live = useRef(true);
  const busy = useRef(false);
  const [snapshot, setSnapshot] = useState<Snapshot>({});
  const [pending, setPending] = useState<StorageAction>();
  const [notice, setNotice] = useState<{ ok: boolean; message: string }>();
  const [now, setNow] = useState(seconds);
  useEffect(() => {
    live.current = true;
    const tick = setInterval(() => setNow(seconds()), 1000);
    return () => { live.current = false; clearInterval(tick); };
  }, []);
  const ready = current(fleet, fresh, now);
  const metadata = snapshot.catalog ?? snapshot.secrets;
  function canSend(draft: Draft) {
    if ((draft.action === "allow" || draft.action === "seal") &&
        (snapshot.hosting?.epoch ?? 0) > (fleet.hosting?.epoch ?? 0)) return false;
    return ready && !pending && !!requestFor(draft, fleet, metadata, now);
  }
  async function submit(draft: Draft) {
    if (!live.current || busy.current || !current(fleet, fresh)) return;
    const request = requestFor(draft, fleet, metadata);
    if (!request) return;
    busy.current = true;
    setPending(draft.action);
    setNotice(undefined);
    try {
      // Call synchronously in the button gesture, before the first await.
      const result = privateReply(draft.action, await privateAction(request));
      if (!live.current) return;
      setSnapshot(last => nextSnapshot(last, draft.action, result));
      setNotice({ ok: result.ok, message: result.ok ? confirmed[draft.action] : failures[result.error] });
    } catch {
      if (!live.current) return;
      setSnapshot({});
      setNotice({ ok: false, message: failures.unavailable });
    } finally {
      busy.current = false;
      if (live.current) {
        setNow(seconds());
        setPending(undefined);
      }
    }
  }
  return { fleet, ready, pending, notice, snapshot, now, submit, canSend };
}

export type Commands = ReturnType<typeof usePrivateCommands>;
