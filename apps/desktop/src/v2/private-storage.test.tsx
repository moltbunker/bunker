import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { PrivateCall, PrivateReport, PrivateResult } from "../private-bridge";
import {
  type Commands, type Draft, type PanelProps, type Snapshot, nextSnapshot, panelKey, requestFor, usePrivateCommands,
} from "./private-commands";
import { PrivateButton, ReviewSheet, type Selection } from "./private-review";
import { SecretContents, StorageContents, StoragePanel } from "./private-storage";

const owner = "a".repeat(64), agent = "b".repeat(64), digest = "c".repeat(64), peer = "d".repeat(64), device = "e".repeat(64);
const now = 1800000000;
const fleet = { owner, agent, name: "test agent", release: "f".repeat(64), component: digest, expires: now + 3600 };
const base = { owner, agent };
const catalog: PrivateReport = {
  revision: 3, expires: now + 86400, writer: device, device, bytes: 42, items: [
    { name: "counter", artifact: false, bytes: 1 }, { name: "report.csv", artifact: true, bytes: 41 },
  ],
};
const grant = { name: "token", binding: "search", node: peer, until: now + 60, active: true };
const secrets: PrivateReport = { secrets: [grant] };
const privateAction = vi.fn<PrivateCall>();
const props = { fleet, fresh: true, privateAction };
beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(now * 1000);
  privateAction.mockReset();
});
afterEach(() => vi.useRealTimers());

test("commands bind the selected owner, agent, catalog revision and local program", () => {
  expect(requestFor({ action: "discover" }, fleet)).toEqual({ owner, action: "discover" });
  expect(requestFor({ action: "init", duration: "30" }, fleet)).toEqual({ ...base, action: "init", days: 30 });
  for (const action of ["list", "export", "secret-list"] as const) {
    expect(requestFor({ action }, fleet, catalog)).toEqual({ ...base, action });
  }
  const hosted = { ...fleet, hosting: { nodes: 4, epoch: 0, holders: 0, confirmed: 0 } };
  const shared = { ...fleet, hosting: { nodes: 4, epoch: 1, holders: 4, confirmed: 2 } };
  expect(requestFor({ action: "allow" }, fleet)).toBeUndefined();
  expect(requestFor({ action: "allow" }, hosted)).toEqual({ ...base, action: "allow" });
  expect(requestFor({ action: "allow" }, shared)).toBeUndefined();
  expect(requestFor({ action: "seal" }, hosted)).toBeUndefined();
  expect(requestFor({ action: "seal" }, shared)).toEqual({ ...base, action: "seal" });
  expect(requestFor({ action: "put", name: "report.csv", artifact: true }, fleet, catalog))
    .toEqual({ ...base, action: "put", name: "report.csv", artifact: true, revision: 3 });
  expect(requestFor({ action: "run", name: "counter" }, fleet, catalog))
    .toEqual({ ...base, action: "run", name: "counter", digest, revision: 3 });
  expect(requestFor({ action: "run", name: "new" }, fleet, catalog)?.digest).toBe(digest);
  expect(requestFor({ action: "get", name: "counter" }, fleet, catalog))
    .toEqual({ ...base, action: "get", name: "counter" });
  expect(requestFor({ action: "delete", name: "counter" }, fleet, catalog))
    .toEqual({ ...base, action: "delete", name: "counter", revision: 3 });
  expect(requestFor({ action: "erase" }, fleet, catalog)).toEqual({ ...base, action: "erase", revision: 3 });
  expect(requestFor({ action: "renew", duration: "7" }, fleet, catalog))
    .toEqual({ ...base, action: "renew", revision: 3, days: 7 });
  expect(requestFor({ action: "handoff", peer }, fleet, catalog))
    .toEqual({ ...base, action: "handoff", peer, revision: 3 });
  expect(requestFor({ action: "recover" }, fleet, { ...catalog, device: peer }))
    .toEqual({ ...base, action: "recover", revision: 3 });
});

test("writes require an active local writer and refuse unsafe names or stale metadata", () => {
  const put = { action: "put", name: "x" } as const;
  expect(requestFor(put, fleet)).toBeUndefined();
  expect(requestFor(put, fleet, { ...catalog, device: peer })).toBeUndefined();
  for (const name of ["", ".", "..", "a/b", "-".repeat(129)]) {
    expect(requestFor({ ...put, name }, fleet, catalog)).toBeUndefined();
  }
  const invalid: Draft[] = [
    { action: "init", duration: "1" }, { action: "renew", duration: "1" }, { action: "renew", duration: "367" },
    { action: "recover" }, { action: "handoff", peer: device }, { action: "run", name: "report.csv" },
    { action: "delete", name: "none" }, { action: "get", name: "none" },
  ];
  for (const draft of invalid) expect(requestFor(draft, fleet, catalog)).toBeUndefined();
  const expired = { ...catalog, expires: now };
  expect(requestFor(put, fleet, expired)).toBeUndefined();
  expect(requestFor({ action: "export" }, fleet, expired)).toBeDefined();
  expect(requestFor({ action: "export" }, fleet, expired, now + 30 * 86400)).toBeUndefined();
  expect(requestFor({ action: "renew", duration: "1" }, fleet, expired)).toBeDefined();
});

test("connector usage takes the approved peer and binding from a live grant", () => {
  const name = "token";
  expect(requestFor({ action: "secret-set", name }, fleet)).toEqual({ ...base, action: "secret-set", name });
  expect(requestFor({ action: "secret-grant", name, peer, binding: "search", duration: "300" }, fleet, secrets))
    .toEqual({ ...base, action: "secret-grant", name, peer, binding: "search", seconds: 300 });
  for (const action of ["secret-revoke", "secret-remove"] as const) {
    expect(requestFor({ action, name }, fleet, secrets)).toEqual({ ...base, action, name });
  }
  for (const action of ["secret-use", "secret-run"] as const) {
    const draft = { action, name, peer: device, binding: "unapproved" };
    expect(requestFor(draft, fleet, secrets)).toEqual({
      ...base, action, name, peer, binding: "search", ...(action === "secret-run" ? { digest } : {}),
    });
    expect(requestFor(draft, fleet, secrets, grant.until)).toBeUndefined();
    expect(requestFor(draft, fleet, { secrets: [{ ...grant, active: false }] })).toBeUndefined();
    expect(requestFor(draft, fleet)).toBeUndefined();
  }
  const bad = { action: "secret-grant", name, peer, binding: "search", duration: "0" } as const;
  for (const duration of ["", "0", "005", "3e3", "2.5", "2592001"]) {
    expect(requestFor({ ...bad, duration }, fleet, secrets)).toBeUndefined();
  }
  expect(requestFor({ ...bad, duration: "60", binding: "https://invalid" }, fleet, secrets)).toBeUndefined();
});

test("changed grants, unknown outcomes and newer revisions require rechecking", () => {
  const snapshot = { catalog };
  const failed: PrivateResult = { ok: false, error: "timeout" };
  expect(nextSnapshot(snapshot, "put", failed)).toEqual({});
  expect(nextSnapshot(snapshot, "get", { ok: true, report: { revision: 4 } })).toEqual({});
  expect(nextSnapshot(snapshot, "erase", { ok: true, report: {} })).toEqual({ retired: true });
  const hosting = { epoch: 1, nodes: 3, holders: 0, pending: 1, confirmed: 2 };
  expect(nextSnapshot(snapshot, "seal", { ok: true, report: hosting })).toEqual({ ...snapshot, hosting });
  for (const action of ["secret-set", "secret-grant", "secret-revoke", "secret-remove"] as const) {
    expect(nextSnapshot({ secrets }, action, { ok: true, report: {} })).toEqual({});
  }
  for (const key of ["owner", "agent", "release", "component"] as const) {
    expect(panelKey({ ...props, fleet: { ...fleet, [key]: device } })).not.toBe(panelKey(props));
  }
  expect(panelKey({ ...props, fresh: false })).not.toBe(panelKey(props));
});

// Server rendering leaves effects off. Capture the synchronous click handler
// and use real command validation for deterministic catalog and grant views.
function Capture({ options, bind }: { options: PanelProps; bind: (commands: Commands) => void }) {
  bind(usePrivateCommands(options));
  return null;
}

function controller(snapshot: Snapshot = {}, options: PanelProps = props): Commands {
  const result: Commands[] = [];
  renderToStaticMarkup(<Capture options={options} bind={commands => result.push(commands)} />);
  const captured = result[0];
  if (!captured) throw new Error("Could not render panel");
  if (!Object.keys(snapshot).length) return captured;
  return { ...captured, snapshot, canSend: draft =>
    !!requestFor(draft, options.fleet, snapshot.catalog ?? snapshot.secrets) && options.fresh };
}

test("a button calls the bridge in its own gesture and suppresses repeated activation", async () => {
  const response = Promise.resolve<PrivateResult>({ ok: true, report: catalog });
  privateAction.mockReturnValueOnce(response);
  const commands = controller();
  const button = PrivateButton({ commands, draft: { action: "list" }, label: "Check" });
  expect(privateAction).not.toHaveBeenCalled();
  button.props.onClick();
  button.props.onClick();
  expect(privateAction).toHaveBeenCalledExactlyOnceWith({ action: "list", ...base });
  await response;
  vi.setSystemTime(fleet.expires * 1000);
  await commands.submit({ action: "list" });
  expect(privateAction).toHaveBeenCalledTimes(1);
});

test("catalog views separate signed entries, hosting acknowledgments and recovery controls", () => {
  const render = (snapshot: Snapshot) => renderToStaticMarkup(<StorageContents commands={controller(snapshot)} review={vi.fn()} />);
  const html = render({ catalog, hosting: { epoch: 2, nodes: 4, confirmed: 3, pending: 1, holders: 4 } });
  for (const value of ["counter", "report.csv", "42 bytes", "Revision 3", "3 of 4 nodes confirmed",
    "Transfer write access", "Download everything", "Erase storage", "Save data", "Run on one value"]) expect(html).toContain(value);
  expect(html).not.toContain("Recover write access");
  const readOnly = render({ catalog: { ...catalog, device: peer } });
  expect(readOnly).toContain("Recover write access");
  expect(readOnly).not.toContain("Save data");
  expect(render({ discovery: { agents: [peer], device } })).not.toContain(peer);
  const restored = renderToStaticMarkup(<StoragePanel {...props} fleet={{ owner, agent, name: "Restored" }} />);
  expect(restored).not.toContain("Hosting key");
  expect(restored).not.toContain("Run on one value");
  expect(privateAction).not.toHaveBeenCalled();
});

test("a grant is usable only before expiry, and confirmation shows the exact delegated action", () => {
  const render = () => renderToStaticMarkup(<SecretContents commands={controller({ secrets })} review={vi.fn()} />);
  const html = render();
  for (const value of ["token", "search", peer, "Use secret", "Run with a connector", "Revoke access"]) expect(html).toContain(value);
  const selection: Selection = { action: "secret-run", name: "token" };
  const sheet = renderToStaticMarkup(<ReviewSheet commands={controller({ secrets })} selection={selection} close={vi.fn()} />);
  for (const value of [digest, peer, "search", "raw credential", 'data-bunker-private="secret-run"']) expect(sheet).toContain(value);
  vi.setSystemTime(grant.until * 1000);
  expect(render()).not.toContain("Use secret");
  expect(render()).not.toContain("Run with a connector");
  expect(render()).toContain("Revoke access");
  expect(privateAction).not.toHaveBeenCalled();
});
