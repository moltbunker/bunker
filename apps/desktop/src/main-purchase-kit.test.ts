import type { BrowserWindow } from "electron";
import { beforeEach, expect, test, vi } from "vitest";
import type { BrowserDecision } from "./browser-wallet-review";
import { signKit } from "./main-private";
import { purchaseContext } from "./main-purchase";
import { choosePath, localFolder, type Operation, SetupFailure } from "./main-wasm-tools";
import { terminalReview } from "./terminal-review";

vi.mock("electron", () => ({ app: {}, dialog: {}, shell: {} }));
vi.mock("./browser-wallet", () => ({ browserSign: vi.fn() }));
vi.mock("./local-node", () => ({ ownedDirectory: vi.fn() }));
vi.mock("./main-wasm-build", () => ({}));
vi.mock("./main-wasm-setup", () => ({}));
vi.mock("./main-wasm-tools", async original => ({
  ...await original<typeof import("./main-wasm-tools")>(), choosePath: vi.fn(), localFolder: vi.fn(),
}));
vi.mock("./terminal-review", () => ({ terminalReview: vi.fn() }));

const addr = (digit: string) => `0x${digit.repeat(40)}`;
const hash = (digit: string) => `0x${digit.repeat(64)}`;
const payer = addr("a"), token = addr("1"), escrow = addr("2"), sponsor = addr("3");
const pins = [31337, payer, hash("d"), token, escrow, sponsor];
const time = () => Math.floor(Date.now() / 1000);
const vault = "/private/tmp/test-owner/owner.vault";
const signature = `${"1".repeat(128)}1b`;
const profile = "/private/tmp/test-node";

function op(): Operation {
  return { profile, signal: new AbortController().signal, window: {} as BrowserWindow, current: vi.fn(() => true) };
}

function pair(): BrowserDecision {
  return { payer, decision: ["Bunker-local-pair-v1", ...pins, hash("6"), hash("7"), time() + 120].join(":") };
}

function reserve(): BrowserDecision {
  const deadline = String(time() + 500);
  const fields = (...types: string[]) => types.map(spec => {
    const [name, type] = spec.split(" ");
    return { name, type };
  });
  const EIP712Domain = fields("name string", "version string", "chainId uint256", "verifyingContract address");
  return {
    payer,
    decision: ["Bunker-local-pay-v1", ...pins, "reserve", hash("c"), hash("e"),
      addr("4"), addr("5"), addr("6"), "100", "2", "7", "3", deadline, time() + 150].join(":"),
    typedData: {
      domain: { name: "BunkerAgentEscrow", version: "2", chainId: 31337, verifyingContract: escrow },
      primaryType: "Sponsored",
      types: { EIP712Domain, Sponsored: fields("payer address", "sponsor address", "nonce uint256", "deadline uint256", "callHash bytes32") },
      message: { payer, sponsor, nonce: "7", deadline, callHash: hash("c") },
    },
    permitTypedData: {
      domain: { name: "Bunker Token", version: "1", chainId: 31337, verifyingContract: token },
      primaryType: "Permit",
      types: { EIP712Domain, Permit: fields("owner address", "spender address", "value uint256", "nonce uint256", "deadline uint256") },
      message: { owner: payer, spender: escrow, value: "600", nonce: "3", deadline },
    },
  };
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(choosePath).mockResolvedValue(vault);
  vi.mocked(localFolder).mockImplementation(path => ({ path, dev: 1n, ino: 1n }));
});

test("pairing and funding each choose a fresh vault and forward only the reviewed decision", async () => {
  const operation = op();
  const context = purchaseContext(operation, { profile, generation: 1n }, "kit");
  const sign = vi.mocked(terminalReview);
  for (const [request, expected] of [[pair(), signature], [reserve(), signature.repeat(2)]] as const) {
    sign.mockImplementationOnce(async (input, signal, current) => {
      expect(input).toEqual({ action: "wallet-sign", profile, vault, decision: request.decision });
      expect(signal).toBe(operation.signal);
      expect(current()).toBe(true);
      return { signature: expected };
    });
    const proof = await context.signWallet(request);
    expect(proof).toEqual(Buffer.from(expected, "hex"));
    proof.fill(0);
  }
  expect(choosePath).toHaveBeenCalledTimes(2);
  expect(choosePath).toHaveBeenCalledWith(operation, true);
  expect(sign).toHaveBeenCalledTimes(2);
});

test("an invalid document, cancelled selection or a vault in the node profile never opens the signer", async () => {
  const operation = op();
  await expect(signKit({ ...reserve(), permitTypedData: {} }, operation)).rejects.toThrow();
  expect(choosePath).not.toHaveBeenCalled();
  vi.mocked(choosePath).mockRejectedValueOnce(new SetupFailure("cancelled"))
    .mockResolvedValueOnce(`${profile}/owner.vault`)
    .mockResolvedValueOnce("/private/tmp/test-owner/other.vault");
  await expect(signKit(pair(), operation)).rejects.toMatchObject({ code: "cancelled" });
  for (let i = 0; i < 2; i++) await expect(signKit(pair(), operation)).rejects.toMatchObject({ code: "owner" });
  expect(terminalReview).not.toHaveBeenCalled();
});

test("the signer accepts one pairing proof or two spending proofs and no extra data", async () => {
  const operation = op();
  for (const reply of [{ signature, other: true }, { signature: signature.repeat(2) },
    { signature: "x".repeat(130) }, { signature: signature.slice(2) }, null]) {
    vi.mocked(terminalReview).mockResolvedValueOnce(reply);
    await expect(signKit(pair(), operation)).rejects.toMatchObject({ state: "denied" });
  }
  vi.mocked(terminalReview).mockResolvedValueOnce({ signature });
  await expect(signKit(reserve(), operation)).rejects.toMatchObject({ state: "denied" });
});

test("a node change during review invalidates the response", async () => {
  const operation = op();
  vi.mocked(terminalReview).mockImplementationOnce(async (_request, _signal, current) => {
    vi.mocked(operation.current).mockReturnValue(false);
    expect(current()).toBe(false);
    return { signature };
  });
  await expect(signKit(pair(), operation)).rejects.toMatchObject({ code: "stale" });
});
