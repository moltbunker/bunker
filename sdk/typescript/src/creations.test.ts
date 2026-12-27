import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { Creations } from "./creations";

let home: string;
beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), "creations-")));
  vi.stubEnv("HOME", home);
  vi.stubEnv("BUNKER_CREATIONS_PORT", "14310");
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(home, { recursive: true, force: true });
});

test("uses a private pipe, checks replies and supports cancellation", async () => {
  const binary = join(home, "bunker");
  const sdk = new Creations({ binary });
  const q = { action: "drafts" } as const;
  const fixture = (script: string) =>
    writeFileSync(binary, `#!/bin/sh\n${script}\n`, { mode: 0o700 });
  vi.stubEnv("BUNKER_SENTINEL", "hidden");
  fixture(`test "$#" = 2 && test "$1" = creations && test "$2" = request && test -z "$BUNKER_SENTINEL" || exit 1
test "$BUNKER_CREATIONS_PORT" = 14310 && test "$(/bin/cat)" = '{"version":1,"action":"drafts"}' || exit 2
echo '{"version":1,"action":"drafts"}'`);
  await expect(sdk.request(q)).resolves.toEqual({ version: 1, action: "drafts" });
  await expect(sdk.request({ ...q, actor: "codex" } as typeof q)).rejects.toMatchObject({
    kind: "invalid",
  });
  await expect(
    sdk.request({ action: "claim", account: `0x${"0".repeat(40)}`, poolId: `0x${"1".repeat(64)}` }),
  ).rejects.toMatchObject({ kind: "invalid" });
  for (const raw of [
    '{"version":1,"action":"resume"}',
    '{"version":1,"action":"drafts","action":"drafts"}',
    '{"version":1,"action":"drafts","reviewUrl":"https://example.invalid/"}',
    "{}{}",
  ]) {
    fixture(`/bin/cat >/dev/null\necho '${raw}'`);
    await expect(sdk.request(q)).rejects.toMatchObject({ kind: "protocol" });
  }
  fixture("exec /bin/sleep 3");
  await expect(sdk.request(q, { timeoutMs: 60 })).rejects.toMatchObject({ kind: "timeout" });
  const controller = new AbortController();
  const waiting = sdk.request(q, { signal: controller.signal });
  controller.abort();
  await expect(waiting).rejects.toMatchObject({ kind: "cancelled" });
});

test("claim review must match the owned market and have a positive balance", async () => {
  const binary = join(home, "bunker");
  const sdk = new Creations({ binary });
  const account = `0x${"1".repeat(40)}`;
  const poolId = `0x${"2".repeat(64)}`;
  const q = { action: "claim", account, poolId } as const;
  const link = `http://127.0.0.1:14310/#/admin/${poolId}/fees`;
  const fixture = (reviewUrl: string, claimable: string) => {
    const market = {
      poolId,
      creator: account,
      agentId: `0x${"3".repeat(64)}`,
      token: `0x${"4".repeat(40)}`,
      name: "Nova",
      symbol: "NV",
      earned: claimable,
      claimed: "0",
      claimable,
    };
    const reply = JSON.stringify({ version: 1, action: q.action, markets: [market], reviewUrl });
    writeFileSync(binary, `#!/bin/sh\n/bin/cat >/dev/null\necho '${reply}'\n`, { mode: 0o700 });
  };
  fixture(link, "0.000000000000000001");
  await expect(sdk.request(q)).resolves.toMatchObject({ reviewUrl: link });
  fixture(link, "0.000");
  await expect(sdk.request(q)).rejects.toMatchObject({ kind: "protocol" });
  fixture(link.replace(poolId, "another"), "1");
  await expect(sdk.request(q)).rejects.toMatchObject({ kind: "protocol" });
});

test("local reads use the current or explicitly selected previous Launcher without direct settings", async () => {
  const binary = join(home, "bunker");
  const sdk = new Creations({ binary });
  vi.stubEnv("BUNKER_CREATIONS_ORIGIN", "https://issuer.example.test");
  vi.stubEnv("BUNKER_CREATIONS_DEPLOYMENT", `0x${"1".repeat(64)}`);
  for (const port of [undefined, "4350", "4310", "14310"]) {
    vi.stubEnv("BUNKER_CREATIONS_PORT", port);
    writeFileSync(
      binary,
      `#!/bin/sh
/bin/cat >/dev/null
test "$BUNKER_CREATIONS_PORT" = ${port ?? "4350"} || exit 1
test -z "$BUNKER_CREATIONS_ORIGIN$BUNKER_CREATIONS_DEPLOYMENT" || exit 2
echo '{"version":1,"action":"drafts"}'
`,
      { mode: 0o700 },
    );
    await expect(sdk.request({ action: "drafts" })).resolves.toEqual({
      version: 1,
      action: "drafts",
    });
  }
});

test("V3 binds a private CLI profile, issuer and draft to one exact public review", async () => {
  const binary = join(home, "bunker");
  const sdk = new Creations({ binary });
  const profile = {
    version: 1,
    action: "launcher",
    origin: "https://issuer.example.test",
    chainId: 84532,
    deployment: `0x${"2".repeat(64)}`,
  };
  const draft = {
    id: "a".repeat(32),
    agent: "local-agent",
    name: "Pulse & Flux",
    symbol: "PULS",
    category: "Research",
    description: "Local notes",
    createdAt: 123,
  };
  const q = { action: "launch", id: draft.id, account: `0x${"A".repeat(40)}` } as const;
  const status = { ...q, action: "launch_status" } as const;
  const reply = {
    version: 1,
    action: q.action,
    chainId: 84532,
    deployment: profile.deployment,
    drafts: [draft],
    account: q.account.toLowerCase(),
    agentId: `0x${"3".repeat(64)}`,
  };
  const publicFields = {
    version: 3,
    chainId: 84532,
    deployment: profile.deployment,
    name: draft.name,
    symbol: draft.symbol,
    account: reply.account,
  };
  const json = (data: unknown) => JSON.stringify(data).replaceAll("&", "\\u0026");
  const link = (data: unknown) =>
    `${profile.origin}/#/create?draft=${Buffer.from(json(data)).toString("base64url")}`;
  const reviewUrl = link(publicFields);
  const fixture = (result: unknown) =>
    writeFileSync(
      binary,
      `#!/bin/sh
body=$(/bin/cat)
if test "$body" = '{"version":1,"action":"launcher"}'; then
  printf '%s\\n' '${json(profile)}'
else
  test "$BUNKER_CREATIONS_ORIGIN" = "${profile.origin}" && test "$BUNKER_CREATIONS_DEPLOYMENT" = "${profile.deployment}" || exit 1
  test "$body" = '${json({ version: 1, ...q })}' || test "$body" = '${json({ version: 1, ...status })}' || exit 2
  printf '%s\\n' '${json(result)}'
fi
`,
      { mode: 0o700 },
    );
  vi.stubEnv("BUNKER_CREATIONS_ORIGIN", undefined);
  vi.stubEnv("BUNKER_CREATIONS_DEPLOYMENT", undefined);
  fixture({ ...reply, reviewUrl });
  await expect(sdk.request(q)).resolves.toEqual({ ...reply, reviewUrl });
  await expect(sdk.request({ ...q, origin: profile.origin } as typeof q)).rejects.toMatchObject({
    kind: "invalid",
  });
  vi.stubEnv("BUNKER_CREATIONS_ORIGIN", profile.origin);
  await expect(sdk.request(q)).rejects.toMatchObject({ kind: "invalid" });
  vi.stubEnv("BUNKER_CREATIONS_DEPLOYMENT", reply.agentId);
  await expect(sdk.request(q)).rejects.toMatchObject({ kind: "protocol" });
  vi.stubEnv("BUNKER_CREATIONS_DEPLOYMENT", profile.deployment);
  for (const origin of [
    "http://issuer.example.test",
    "https://issuer.example.test:443",
    "https://issuer.example.test/",
    "http://127.0.0.1:4350",
  ]) {
    vi.stubEnv("BUNKER_CREATIONS_ORIGIN", origin);
    await expect(sdk.request(q)).rejects.toMatchObject({ kind: "invalid" });
  }
  vi.stubEnv("BUNKER_CREATIONS_ORIGIN", profile.origin);
  for (const extra of [
    { chainId: 31337 },
    { deployment: reply.agentId },
    { account: q.account },
    { drafts: [{ ...draft, id: "b".repeat(32) }] },
    { reviewUrl: link({ ...publicFields, agent: draft.agent }) },
    { reviewUrl: reviewUrl.replace(profile.origin, "https://other.example.test") },
    { reviewUrl: `${reviewUrl}=` },
    { status: "recent" },
  ]) {
    fixture({ ...reply, reviewUrl, ...extra });
    await expect(sdk.request(q)).rejects.toMatchObject({ kind: "protocol" });
  }
  const listed = {
    ...reply,
    action: status.action,
    status: "recent",
    token: `0x${"4".repeat(40)}`,
    poolId: `0x${"5".repeat(64)}`,
  };
  const missing = { ...reply, action: status.action, status: "not_found" };
  for (const valid of [listed, { ...listed, status: "finalized" }, missing]) {
    fixture(valid);
    await expect(sdk.request(status)).resolves.toEqual(valid);
  }
  for (const invalid of [
    { ...listed, reviewUrl },
    { ...missing, token: listed.token },
    { ...missing, status: "finalized" },
  ]) {
    fixture(invalid);
    await expect(sdk.request(status)).rejects.toMatchObject({ kind: "protocol" });
  }
});

const installed = process.env.BUNKER_CREATIONS_TEST_BINARY;
const rehearsal = "http://127.0.0.1:14532";
test.runIf(installed && process.env.BUNKER_CREATIONS_ORIGIN === rehearsal)(
  "direct review and finalized listing through the installed CLI and local V3 rehearsal",
  async () => {
    if (!installed) return;
    const sdk = new Creations({ binary: installed });
    const deployment = process.env.BUNKER_CREATIONS_DEPLOYMENT;
    expect(deployment).toMatch(/^0x[0-9a-f]{64}$/);
    const account = `0x${"1".repeat(40)}`;
    const token = { name: "Local pulse", symbol: "PULS" };
    const prepared = await sdk.request({ action: "prepare", agent: "local-agent", ...token });
    const id = prepared.drafts?.[0]?.id ?? "";
    const launch = await sdk.request({ action: "launch", id, account });
    const body = JSON.stringify({ version: 3, chainId: 84532, deployment, ...token, account });
    expect(launch.reviewUrl).toEqual(
      `${rehearsal}/#/create?draft=${Buffer.from(body).toString("base64url")}`,
    );
    const status = await sdk.request({ action: "launch_status", id, account });
    expect(status).toMatchObject({
      status: "finalized",
      chainId: 84532,
      deployment,
      agentId: launch.agentId,
      account,
    });
    expect(status.token).toMatch(/^0x[0-9a-f]{40}$/);
    expect(status.poolId).toMatch(/^0x[0-9a-f]{64}$/);
  },
  35_000,
);
test.runIf(installed)(
  "round trip through the installed CLI",
  async () => {
    if (!installed) return;
    const sdk = new Creations({ binary: installed });
    const q = {
      action: "prepare",
      agent: "3-stars",
      symbol: "PULS",
      name: "Pulsar Scout",
      description: "Read & compare",
      category: "Research",
    } as const;
    const prepared = await sdk.request(q);
    expect(await sdk.request(q)).toEqual(prepared);
    expect((await sdk.request({ action: "drafts" })).drafts).toEqual(prepared.drafts);
    expect(
      (await sdk.request({ action: "resume", id: prepared.drafts?.[0]?.id ?? "" })).reviewUrl,
    ).toEqual(prepared.reviewUrl);
    const account = process.env.BUNKER_CREATIONS_TEST_ACCOUNT;
    const poolId = process.env.BUNKER_CREATIONS_TEST_POOL;
    if (account) {
      for (const action of ["list", "earnings", "activity"] as const)
        await sdk.request({ action, account });
      if (poolId) await sdk.request({ action: "claim", account, poolId });
    }
  },
  75_000,
);
