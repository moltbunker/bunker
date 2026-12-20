import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import type { LocalPurchase, PurchaseResult } from "../purchase-bridge";
import type { LocalOrder, LocalWallet } from "../wallet-bridge";
import { WalletSnapshot } from "./wallet";
import { PurchaseActions, PurchaseSheet, usePurchase } from "./wallet-purchase";

const draft: LocalOrder = { name: "research", state: "missing", hours: 0, deposited: "0", spent: "0", refunded: "0" };
const funded: LocalOrder = { ...draft, name: "lab", state: "funded", hours: 2, deposited: "600000000000000000000" };
const active: LocalOrder = { ...funded, name: "index", state: "active", spent: "300000000000000000000" };
const closed: LocalOrder = { ...active, name: "scan", state: "refunded", refunded: "300000000000000000000" };
const account = { payer: `0x${"a".repeat(40)}`, generation: "7", balance: "1", orders: [draft, funded, active, closed] };
const sponsored = { ...account, sponsor: `0x${"b".repeat(40)}`, paired: true };

function show(wallet: LocalWallet | undefined, refreshing = false) {
  return renderToStaticMarkup(<WalletSnapshot screen="wallet" go={vi.fn()} wallet={wallet} purchase={vi.fn()}
    refresh={vi.fn()} refreshing={refreshing} />);
}

test("only sponsored accounts expose browser pairing and only paired accounts expose spending", () => {
  for (const wallet of [undefined, account]) expect(show(wallet)).not.toContain("data-bunker-purchase");
  const unpaired = show({ ...sponsored, paired: false });
  expect(unpaired).toContain('data-bunker-purchase="pair"');
  expect(unpaired).not.toContain('id="wallet-deploy"');
  expect(unpaired).not.toContain('id="wallet-manage-');
  const paired = show(sponsored);
  expect(paired).toContain('data-bunker-purchase="disconnect"');
  expect(paired).toContain('id="wallet-deploy"');
  expect(paired).toContain("Chain ID 31337");
  expect(paired.match(/>Deposited</g)).toHaveLength(3);
  expect(paired.match(/>Draft</g)).toHaveLength(1);
  expect(paired).toContain("<b>900</b>");
  for (const order of [draft, funded, active]) expect(paired).toContain(`id="wallet-manage-${order.name}"`);
  expect(paired).not.toContain('id="wallet-manage-scan"');
  const refreshing = show(sponsored, true);
  for (const button of refreshing.match(/<button[^>]+>/g) ?? []) expect(button).toContain("disabled");
});

function sheet(order?: LocalOrder) {
  return renderToStaticMarkup(<PurchaseSheet order={order} held="300" close={vi.fn()} submit={vi.fn()} />);
}

test("new orders use the build chooser and existing orders bind every action to their agent", () => {
  const create = sheet();
  expect(create).toContain('data-bunker-purchase="deploy"');
  expect(create).toMatch(/id="wallet-submit"[^>]*disabled/);
  expect(create).not.toContain("data-bunker-agent");
  for (const field of ["name", "input", "hours"]) expect(create).toContain(`id="wallet-${field}"`);
  const missing = sheet(draft);
  expect(missing).toContain('data-bunker-purchase="resume" data-bunker-agent="research"');
  expect(missing).toContain('id="wallet-hours"');
  expect(missing).not.toContain('id="wallet-refund"');
  const reserved = sheet(funded);
  expect(reserved).toContain('data-bunker-purchase="resume" data-bunker-agent="lab"');
  expect(reserved).toContain('data-bunker-purchase="refund" data-bunker-agent="lab"');
  expect(reserved).not.toContain('id="wallet-hours"');
  const live = sheet(active);
  expect(live).toContain('data-bunker-purchase="extend" data-bunker-agent="index"');
  expect(live).toContain('data-bunker-purchase="refund" data-bunker-agent="index"');
  expect(live).toMatch(/id="wallet-hours"[^>]*value="3"/);
  const max = sheet({ ...active, hours: 8783 });
  expect(max).not.toContain('data-bunker-purchase="extend"');
  expect(max).toContain('data-bunker-purchase="refund"');
});

type Submit = ReturnType<typeof usePurchase>["submit"];

test("the built-in wallet marks every gesture for its own signer only", () => {
  for (const paired of [true, false]) {
    const buttons = renderToStaticMarkup(<PurchaseActions kit paired={paired} refreshing={false} busy={false}
      deploy={vi.fn()} submit={vi.fn()} refresh={vi.fn()} />);
    expect(buttons).toContain(`data-bunker-kit-purchase="${paired ? "disconnect" : "pair"}"`);
    if (!paired) expect(buttons).toContain("Pair built-in wallet");
    expect(buttons).not.toContain("data-bunker-purchase=");
  }
  for (const [order, action, refund] of [
    [undefined, "deploy", false], [draft, "resume", false], [funded, "resume", true], [active, "extend", true],
  ] as const) {
    const html = renderToStaticMarkup(<PurchaseSheet kit order={order} held="300" close={vi.fn()} submit={vi.fn()} />);
    expect(html).toContain("Built-in test wallet");
    expect(html).not.toContain("data-bunker-purchase=");
    const target = order ? ` data-bunker-agent="${order.name}"` : "";
    expect(html).toContain(`data-bunker-kit-purchase="${action}"${target}`);
    expect(html.includes(`data-bunker-kit-purchase="refund"${target}`)).toBe(refund);
    if (!order) expect(html).not.toContain("data-bunker-agent=");
  }
});

function Capture({ purchase, refresh, bind }: { purchase: LocalPurchase; refresh: () => void; bind: (fn: Submit) => void }) {
  bind(usePurchase(purchase, refresh).submit);
  return null;
}

test("one request may be active and even a cancelled review refreshes the ledger", async () => {
  const purchase = vi.fn<LocalPurchase>();
  const refresh = vi.fn();
  let submit!: Submit;
  renderToStaticMarkup(<Capture purchase={purchase} refresh={refresh} bind={fn => { submit = fn; }} />);
  let resolve!: (result: PurchaseResult) => void;
  purchase.mockReturnValueOnce(new Promise<PurchaseResult>(done => { resolve = done; }));
  const task = submit("refund", "lab");
  await submit("refund", "lab");
  await submit("extend", "lab", 3);
  expect(purchase.mock.calls).toEqual([["refund", "lab"]]);
  expect(refresh).not.toHaveBeenCalled();
  resolve({ ok: false, error: "cancelled" });
  await task;
  expect(refresh).toHaveBeenCalledOnce();
  purchase.mockRejectedValueOnce(new Error("lost reply"));
  await submit("disconnect");
  expect(refresh).toHaveBeenCalledTimes(2);
});
