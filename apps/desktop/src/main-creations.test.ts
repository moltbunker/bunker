import { EventEmitter } from "node:events";
import { get, type IncomingMessage } from "node:http";
import { Readable } from "node:stream";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog, shell } from "electron";
import { beforeEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { creationsReply, validCreationRequest, validCreations } from "./creations-bridge";
import { checkCreation, createCreationsHandler, creationsLab, draftSupport, type ToolRequest } from "./main-creations";

vi.mock("electron", () => ({ dialog: { showMessageBox: vi.fn() }, shell: { openExternal: vi.fn() } }));
vi.mock("./local-node", () => ({ withLocalTool: vi.fn() }));
vi.mock("node:http", () => ({ get: vi.fn() }));

const port = creationsLab ? "14310" : process.env.BUNKER_CREATIONS_PORT === "4310" ? "4310" : "4350";
const base = `http://127.0.0.1:${port}/`;
const fields = { name: "Pulse", symbol: "PULS", category: "Research", description: "Test survey" } as const;
const draft = { ...fields, id: "c".repeat(32), agent: "local-project", createdAt: 1800000000 };
const prepare = { version: 1, action: "prepare", agent: draft.agent, ...fields } as const;
const resume = { version: 1, action: "resume", id: draft.id } as const;
const discard = { ...resume, action: "discard" } as const;
const prefix = `${base}#/create?draft=`;
const link = (meta: unknown) => prefix + Buffer.from(JSON.stringify(meta)).toString("base64url");
const reviewUrl = link({ version: 1, ...fields });
const response = { version: 1, action: "resume", drafts: [draft], reviewUrl };
const creator = `0x${"a".repeat(40)}`;
const poolId = `0x${"b".repeat(64)}`;
const market = {
  poolId, creator, agentId: `0x${"c".repeat(64)}`, token: `0x${"d".repeat(40)}`, name: fields.name, symbol: fields.symbol,
  earned: "5.000000000000000001", claimed: "5", claimable: "0.000000000000000001",
};
const claim = { version: 1, action: "claim", account: creator, poolId } as const;
const claimURL = `${base}#/admin/${poolId}/fees`;
const fees = { version: 1, action: "claim", markets: [market], reviewUrl: claimURL };

function setup() {
  const session = {} as Session;
  const frame = { url: entryURL, origin, detached: false };
  const sender = { mainFrame: frame, session, isDestroyed: () => false, isLoadingMainFrame: () => false };
  const isFocused = vi.fn(() => true);
  const win = { webContents: sender, isDestroyed: () => false, isVisible: () => true, isFocused } as unknown as BrowserWindow;
  const event = { senderFrame: frame, sender } as unknown as IpcMainInvokeEvent;
  const run = vi.fn<(q: ToolRequest, signal: AbortSignal, selected?: { origin: string; deployment: string }) => Promise<unknown>>().mockResolvedValue(response);
  const online = vi.fn(async () => true);
  const support = vi.fn<typeof draftSupport>().mockResolvedValue("prefill");
  const handler = createCreationsHandler(() => win, session, () => ({ state: "local-offline" }), run, online, support);
  return { ...handler, event, frame, run, online, isFocused, support };
}

beforeEach(() => vi.resetAllMocks());

test("Creations accepts bounded public inputs, never extra wallet fields, local paths or links", () => {
  for (const q of [prepare, resume, discard, claim, { ...prepare, name: "✦".repeat(16) }]) expect(validCreationRequest(q)).toBe(true);
  for (const changes of [{ name: "✦".repeat(17) }, { name: " " }, { agent: "../file" }, { symbol: "1A" }, { category: "New" },
    { description: "<html>" }, { description: "line\nline" }, { description: "x".repeat(1001) }, { version: 2 },
    { reviewUrl }, { url: "file:///" }, { key: "secret" }, { id: draft.id }]) expect(validCreationRequest({ ...prepare, ...changes })).toBe(false);
  expect(validCreationRequest({ ...claim, account: market.agentId })).toBe(false);
  expect(validCreationRequest({ ...claim, poolId: `0x${"0".repeat(64)}` })).toBe(false);
  expect(validCreationRequest({ ...claim, signature: "unknown" })).toBe(false);
});

test("save stays on the Mac and only an explicit resume opens a freshly validated draft", async () => {
  const { handle, event, run, online } = setup();
  run.mockResolvedValueOnce({ ...response, action: "prepare" });
  expect(await handle(event, prepare)).toEqual({ ok: true, data: { version: 1, action: "prepare", drafts: [draft] } });
  expect(online).not.toHaveBeenCalled();
  expect(shell.openExternal).not.toHaveBeenCalled();
  expect(await handle(event, resume)).toEqual({ ok: true, data: { version: 1, action: "resume", drafts: [draft] } });
  expect(run).toHaveBeenLastCalledWith(resume, expect.any(AbortSignal));
  expect(shell.openExternal).toHaveBeenCalledExactlyOnceWith(reviewUrl);
  expect(creationsReply(resume, { ok: true, data: response })).toEqual({ ok: false, error: "invalid" });
});

test("the HTML probe is bounded, follows no redirects and recognizes only the marker in the document head", async () => {
  const marker = '<meta name="bunker-creations" content="1">';
  const html = `<!doctype html><html><head>${marker}</head><body></body></html>`;
  const probe = (body: string, status = 200, mime = "text/html; charset=utf-8", complete = true) => {
    vi.mocked(get).mockImplementationOnce((...args: unknown[]) => {
      expect(args[0]).toBe(base);
      expect(args[1]).toEqual({ agent: false, signal: expect.any(AbortSignal),
        headers: { Accept: "text/html", "Cache-Control": "no-store" } });
      const callback = args[2] as (res: IncomingMessage) => void;
      const response = Object.assign(Readable.from([Buffer.from(body)]), {
        statusCode: status, headers: { "content-type": mime }, complete,
      });
      callback(response as unknown as IncomingMessage);
      return new EventEmitter() as ReturnType<typeof get>;
    });
    return draftSupport(new AbortController().signal);
  };
  expect(await probe(html)).toBe("prefill");
  expect(await probe(html.padEnd(65536))).toBe("prefill");
  expect(await probe(html.replace(marker, "<title>Launcher</title>"))).toBe("manual");
  expect(await probe(`<head><!--${marker}--><script>${marker}</script></head><body>${marker}</body>`)).toBe("manual");
  expect(await probe(html.replace('content="1"', 'content="2"'))).toBe("manual");
  expect(await probe(html + "é".repeat(32768))).toBe("offline");
  expect(await probe(html, 302)).toBe("offline");
  expect(await probe(html, 200, "text/plain")).toBe("offline");
  expect(await probe(html, 200, "text/html", false)).toBe("offline");
});

test("older clients get a bare creation form and an offline or stale client gets no browser handoff", async () => {
  const { handle, event, support, frame } = setup();
  support.mockResolvedValueOnce("offline").mockResolvedValueOnce("manual")
    .mockImplementationOnce(async () => { frame.detached = true; return "manual"; });
  expect(await handle(event, resume)).toEqual({ ok: false, error: "offline" });
  expect(shell.openExternal).not.toHaveBeenCalled();
  const reply = await handle(event, resume);
  expect(reply).toEqual({ ok: true, manual: true, data: { version: 1, action: "resume", drafts: [draft] } });
  expect(creationsReply(resume, reply)).toEqual(reply);
  expect(await handle(event, resume)).toEqual({ ok: false, error: "denied" });
  expect(shell.openExternal).toHaveBeenCalledExactlyOnceWith(`${base}#/create`);
});

test("only the correct local origin and exact public fields can reach the browser", () => {
  for (const url of [reviewUrl.replace("127.0.0.1", "localhost"), reviewUrl.replace("127.0.0.1", "127.0.0.1@invalid.test"),
    reviewUrl.replace(port, "4311"), reviewUrl.replace("http:", "file:"), `${reviewUrl}=`, `${reviewUrl}#`,
    link({ version: 1, ...fields, agent: draft.agent }), link({ version: 1, ...fields, name: "Changed" })])
    expect(checkCreation(resume, { ...response, reviewUrl: url })).toBeUndefined();
  expect(checkCreation(resume, { ...response, drafts: [{ ...draft, id: "a".repeat(32) }] })).toBeUndefined();
  expect(checkCreation(resume, { ...response, token: "unexpected" })).toBeUndefined();
});

test("claims require a matching creator, pool and positive amount in the fresh response", async () => {
  const { handle, event, run, support } = setup();
  for (const changed of [{ creator: market.token }, { poolId: market.agentId }, { claimable: "0.000" }, { claimable: 1 },
    { claimable: "1e10" }, { signature: "never" }]) expect(checkCreation(claim, { ...fees, markets: [{ ...market, ...changed }] })).toBeUndefined();
  expect(checkCreation(claim, { ...fees, reviewUrl: claimURL.replace(poolId, market.agentId) })).toBeUndefined();
  run.mockResolvedValueOnce(fees);
  expect(await handle(event, claim)).toEqual({ ok: true, data: { version: 1, action: "claim", markets: [market] } });
  expect(shell.openExternal).toHaveBeenCalledExactlyOnceWith(claimURL);
  expect(support).not.toHaveBeenCalled();
});

test("reject the wrong frame, duplicate attempts, cancellation, offline review and a late reply", async () => {
  const { handle, cancel, run, event, frame, isFocused, online } = setup();
  const denied = { ok: false, error: "denied" };
  isFocused.mockReturnValueOnce(false);
  expect(await handle(event, resume)).toEqual(denied);
  expect(await handle({ ...event, senderFrame: null } as IpcMainInvokeEvent, resume)).toEqual(denied);
  expect(await handle(event, resume, "extra")).toEqual(denied);
  expect(run).not.toHaveBeenCalled();
  const pending = handle(event, resume);
  expect(await handle(event, resume)).toEqual({ ok: false, error: "busy" });
  cancel();
  expect(await pending).toEqual(denied);
  online.mockResolvedValueOnce(false);
  expect(await handle(event, resume)).toEqual({ ok: false, error: "offline" });
  run.mockRejectedValueOnce(new Error("private diagnostic"));
  expect(await handle(event, resume)).toEqual({ ok: false, error: "failed" });
  online.mockImplementationOnce(async () => { frame.detached = true; return true; });
  expect(await handle(event, resume)).toEqual(denied);
  expect(shell.openExternal).not.toHaveBeenCalled();
});

test("discard first confirms the exact local draft and defaults to keeping it", async () => {
  const { handle, run, event } = setup();
  vi.mocked(dialog.showMessageBox).mockResolvedValueOnce({ response: 0, checkboxChecked: false })
    .mockResolvedValueOnce({ response: 1, checkboxChecked: false });
  expect(await handle(event, discard)).toEqual({ ok: false, error: "denied" });
  expect(run).toHaveBeenCalledExactlyOnceWith(resume, expect.any(AbortSignal));
  expect(dialog.showMessageBox).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
    defaultId: 0, cancelId: 0, detail: expect.stringContaining(draft.id),
  }));
  const data = { version: 1, action: "discard" };
  run.mockResolvedValueOnce(response).mockResolvedValueOnce(data);
  expect(await handle(event, discard)).toEqual({ ok: true, data });
  expect(run).toHaveBeenLastCalledWith(discard, expect.any(AbortSignal));
  expect(shell.openExternal).not.toHaveBeenCalled();
});

test("empty, oversized and mismatched catalog responses remain distinct", () => {
  const activity = { version: 1, action: "activity", account: creator } as const;
  const row = { kind: "launch", hash: poolId, block: 1, time: 1800000000 };
  const data = { version: 1, action: "activity" };
  expect(validCreations(activity, data)).toBe(true);
  expect(validCreations(activity, { ...data, events: [row] })).toBe(true);
  expect(validCreations(activity, { ...data, events: Array(101).fill(row) })).toBe(false);
  expect(validCreations(activity, { ...data, markets: [] })).toBe(false);
  expect(validCreations(activity, { ...data, events: [{ ...row, kind: "unknown" }] })).toBe(false);
});

const pins = { version: 1, action: "launcher", origin: "https://issuer.example.test", chainId: 84532,
  deployment: `0x${"1".repeat(64)}` } as const;
const launch = { version: 1, action: "launch", id: draft.id, account: creator } as const;
const query = { ...launch, action: "launch_status" } as const;
const body = { version: 3, chainId: pins.chainId, deployment: pins.deployment, name: draft.name, symbol: draft.symbol, account: creator };
const linkV3 = (o: string, value: unknown) =>
  `${o}/#/create?draft=` + Buffer.from(JSON.stringify(value).replaceAll("&", "\\u0026")).toString("base64url");
const direct = { version: 1, action: "launch", drafts: [draft], chainId: pins.chainId,
  deployment: pins.deployment, agentId: market.agentId, account: creator };
const handoff = { ...direct, reviewUrl: linkV3(pins.origin, body) };
const listed = { ...direct, action: "launch_status", token: market.token, poolId, status: "recent" };

test("V3 requires the exact pinned issuer review and a separate native decision", async () => {
  const { handle, event, run, online } = setup();
  expect(validCreationRequest(launch)).toBe(true);
  for (const q of [pins, { ...launch, account: market.agentId }, { ...launch, origin: pins.origin },
    { ...launch, deployment: pins.deployment }, { ...launch, feeRecipients: [] }]) expect(validCreationRequest(q)).toBe(false);
  run.mockResolvedValueOnce(pins).mockResolvedValueOnce(handoff);
  vi.mocked(dialog.showMessageBox).mockResolvedValueOnce({ response: 0, checkboxChecked: false });
  expect(await handle(event, launch)).toEqual({ ok: false, error: "denied" });
  expect(run).toHaveBeenCalledWith(launch, expect.any(AbortSignal), { origin: pins.origin, deployment: pins.deployment });
  expect(shell.openExternal).not.toHaveBeenCalled();
  run.mockResolvedValueOnce(pins).mockResolvedValueOnce(handoff).mockResolvedValueOnce(pins);
  vi.mocked(dialog.showMessageBox).mockResolvedValueOnce({ response: 1, checkboxChecked: false });
  expect(await handle(event, launch)).toEqual({ ok: true, data: direct });
  expect(run).toHaveBeenLastCalledWith({ version: 1, action: "launcher" }, expect.any(AbortSignal));
  const consent = vi.mocked(dialog.showMessageBox).mock.calls.at(-1)?.at(-1);
  expect(consent).toMatchObject({ defaultId: 0, cancelId: 0, message: "Review this launch on Base Sepolia?" });
  for (const field of [pins.origin, pins.deployment, draft.name, draft.symbol, creator, "84532"]) expect(consent?.detail).toContain(field);
  expect(shell.openExternal).toHaveBeenCalledExactlyOnceWith(handoff.reviewUrl);
  expect(online).not.toHaveBeenCalled();
  expect(creationsReply(launch, { ok: true, data: handoff })).toEqual({ ok: false, error: "invalid" });
});

test("V3 refuses unknown or changed pins, unsolicited fields and mismatched account, chain or draft", async () => {
  const { run, handle, event } = setup();
  for (const origin of ["https://example.test:443", "https://user@example.test", "https://example.test/",
    "https://example.test?x", "http://example.test", "http://127.0.0.1:4350", "file:///"]) {
    run.mockResolvedValueOnce({ ...pins, origin });
    expect(await handle(event, launch)).toEqual({ ok: false, error: "unconfigured" });
  }
  run.mockResolvedValueOnce(pins).mockResolvedValueOnce(handoff).mockResolvedValueOnce({ ...pins, deployment: poolId });
  vi.mocked(dialog.showMessageBox).mockResolvedValueOnce({ response: 1, checkboxChecked: false });
  expect(await handle(event, launch)).toEqual({ ok: false, error: "denied" });
  expect(shell.openExternal).not.toHaveBeenCalled();
  for (const override of [{ chainId: 31337 }, { deployment: poolId }, { account: market.token },
    { reviewUrl: linkV3(pins.origin, { ...body, agent: draft.agent }) }, { reviewUrl: handoff.reviewUrl + "=" },
    { reviewUrl: linkV3("https://elsewhere.test", body) }, { drafts: [{ ...draft, id: "a".repeat(32) }] },
    { drafts: [{ ...draft, name: "Changed" }] }, { instructions: "unknown" }])
    expect(checkCreation(launch, { ...handoff, ...override }, pins)).toBeUndefined();
  const origin = "http://127.0.0.1:14532";
  const name = "P & Q";
  const reviewUrl = linkV3(origin, { ...body, name });
  expect(checkCreation(launch, { ...handoff, drafts: [{ ...draft, name }], reviewUrl }, { ...pins, origin })?.url).toBe(reviewUrl);
});

test("V3 status distinguishes a pending listing from a finalized one and never opens a browser", async () => {
  const { run, event, handle } = setup();
  for (const state of [listed, { ...listed, status: "finalized" }, { ...direct, action: "launch_status", status: "not_found" }]) {
    run.mockResolvedValueOnce(pins).mockResolvedValueOnce(state);
    expect(await handle(event, query)).toEqual({ ok: true, data: state });
  }
  for (const override of [{ poolId: "bad" }, { status: "not_found" }, { status: "approved" },
    { reviewUrl: handoff.reviewUrl }, { token: market.poolId }, { agentId: "bad" }])
    expect(checkCreation(query, { ...listed, ...override }, pins)).toBeUndefined();
  expect(dialog.showMessageBox).not.toHaveBeenCalled();
  expect(shell.openExternal).not.toHaveBeenCalled();
});
