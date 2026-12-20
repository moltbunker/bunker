import { expect, test } from "vitest";
import { privateReply, validPrivateReport, validPrivateRequest } from "./private-bridge";

const owner = "1".repeat(64), agent = "2".repeat(64), peer = "3".repeat(64);
const base = { owner, agent };

test("only typed public identifiers and bounded operations enter private review", () => {
  const put = { ...base, action: "put", name: "test.txt", revision: 1, artifact: false };
  const grant = { ...base, action: "secret-grant", peer, name: "demo", binding: "demo", seconds: 1 };
  for (const request of [{ action: "owner-create" }, { action: "kit-restore" }, { action: "discover", owner }, put, grant,
    { ...base, action: "secret-run", peer, name: "demo", binding: "key", digest: agent }]) {
    expect(validPrivateRequest(request)).toBe(true);
    for (const field of ["file", "vault", "path", "passphrase", "signature", "profile", "decision", "value"]) {
      expect(validPrivateRequest({ ...request, [field]: "unexpected" })).toBe(false);
    }
  }
  for (const invalid of [{ ...put, name: "../test" }, { ...put, name: ".." }, { ...put, revision: 0 },
    { ...put, revision: Number.MAX_SAFE_INTEGER + 1 }, { ...grant, peer: "0".repeat(64) }, { ...grant, seconds: 2592001 },
    { ...grant, seconds: 0 }, { ...grant, binding: "not valid" }, { ...base, action: "discover" },
    { ...base, action: "secret-run", digest: peer }, { action: "wallet-sign" }, { action: "kit-restore", owner }])
    expect(validPrivateRequest(invalid)).toBe(false);
});

test("replies cannot include private values, paths or signer output", () => {
  const receipt = { ok: true, report: { owner, kit: "make" } };
  expect(privateReply("kit-make", receipt)).toEqual(receipt);
  expect(privateReply("kit-check", receipt).ok).toBe(false);
  expect(privateReply("kit-make", { ...receipt, words: [] }).ok).toBe(false);
  expect(privateReply("kit-make", { ok: false, error: "failed", stack: "raw" })).toEqual({ ok: false, error: "failed" });
  expect(validPrivateReport("secret-set", { value: "private" })).toBe(false);
  expect(validPrivateReport("wallet-address", { address: `0x${"1".repeat(40)}`, signature: "invalid" })).toBe(false);
  expect(validPrivateReport("wallet-address", { address: `0x${"0".repeat(40)}` })).toBe(false);
  const item = { name: "counter", bytes: 42, artifact: false };
  const catalog = { writer: peer, device: agent, revision: 1, expires: 5, items: [item] };
  expect(validPrivateReport("list", catalog)).toBe(true);
  expect(validPrivateReport("list", { ...catalog, items: [{ ...item, value: "unsafe" }] })).toBe(false);
  expect(validPrivateReport("secret-list", { secrets: [{ name: "example", active: true }] })).toBe(false);
});
