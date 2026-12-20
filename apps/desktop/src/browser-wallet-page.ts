// Static page only. Terms are fetched once with the transient fragment, never
// interpolated into markup or script. No storage, remote assets or node RPC.
export function browserPage(nonce: string) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bunker · Wallet approval</title>
<style nonce="${nonce}">
:root{color-scheme:dark;font:16px/1.5 system-ui,sans-serif;background:#100e10;color:#faf7f6}
*{box-sizing:border-box}
body{margin:0;padding:clamp(16px,5vw,56px) 16px}
main{max-width:660px;border:1px solid #43373a;border-radius:20px;margin:auto;padding:clamp(16px,5vw,40px);background:#191619}
header,footer{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header{font:600 13px ui-monospace,monospace;letter-spacing:.08em;color:#fe837d}
header span{font-weight:500;letter-spacing:0;border:1px solid #644041;padding:4px 10px;border-radius:20px}
h1{font-size:clamp(23px,5vw,32px);letter-spacing:-.03em;line-height:1.15;margin:28px 0 12px}
#amount{font-weight:600;font-size:1.28rem;overflow-wrap:anywhere}
p{color:#d3c9c8;margin:12px 0}
#status{font-size:.92rem;color:#ffc6bd;margin:20px 0 0}
summary{cursor:pointer;color:#f0d7d4}
dl{margin:8px 0 16px}
dt{color:#baaeae;font-size:.82rem;margin-top:12px}
dd{font:14px/1.5 ui-monospace,monospace;overflow-wrap:anywhere;margin:2px 0}
button{color:inherit;font:600 15px system-ui;border:1px solid #584d4d;background:none;border-radius:10px;min-height:44px;padding:10px 18px;cursor:pointer}
#approve{background:#ff756d;border-color:#ff756d;color:#280b0b}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,summary:focus-visible{outline:2px solid #fff;outline-offset:3px}
footer{border-top:1px solid #43373a;margin-top:24px;padding-top:22px}
</style></head>
<body><main>
<header>BUNKER <span>LOCAL TEST · 31337</span></header>
<h1 id="title">Check wallet request</h1>
<div id="amount"></div><p id="note">Use a disposable test account. Never enter a recovery phrase on this page.</p>
<dl id="main"></dl>
<details id="more" hidden><summary>Review all details</summary><dl id="details"></dl></details>
<p id="status" role="status">Waiting for the desktop app…</p>
<footer><button id="cancel" disabled>Cancel</button><button id="approve" disabled>Approve</button></footer>
</main><script nonce="${nonce}">
"use strict";
(() => {
  const token = location.hash.slice(1);
  history.replaceState(null, "", "/");
  const el = id => document.getElementById(id);
  const approve = el("approve"), cancel = el("cancel"), status = el("status");
  const post = (path, body) => fetch(path, {
    method: "POST", headers: { "X-Bunker-Review": token }, mode: "same-origin", credentials: "omit",
    cache: "no-store", redirect: "error", keepalive: true, body
  });
  let done = false, started = false, timeout;
  function finish(message, abort = true) {
    if (done) return;
    done = true;
    clearTimeout(timeout);
    approve.disabled = cancel.disabled = true;
    status.textContent = message;
    if (abort) post("/cancel").catch(() => {});
  }
  function show(rows, list) {
    for (const [name, value] of rows) {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = name;
      dd.textContent = value;
      list.append(dt, dd);
    }
  }
  function signature(value) {
    if (typeof value !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(value)) throw Error();
    const raw = value.slice(2).toLowerCase();
    const v = raw.slice(-2);
    if (!["00","01","1b","1c"].includes(v)) throw Error();
    return raw.slice(0, -2) + (v === "00" ? "1b" : v === "01" ? "1c" : v);
  }
  async function sign(review) {
    if (started || done) return;
    started = approve.disabled = true;
    const wallet = window.ethereum;
    if (!wallet || !wallet.request || !wallet.on || !wallet.removeListener) {
      finish("No injected browser wallet found. Retry from Bunker in a browser with an EIP-1193 wallet.");
      return;
    }
    const changed = () => finish("The wallet or network changed. Start again in Bunker.");
    const matches = accounts => Array.isArray(accounts) && typeof accounts[0] === "string" &&
      accounts[0].toLowerCase() === review.payer;
    const accountsChanged = accounts => { if (!matches(accounts)) changed(); };
    function fresh() {
      if (done || Date.now() >= review.expires || window.ethereum !== wallet) throw Error();
    }
    async function ask(method, params = []) {
      fresh();
      if (method === "eth_requestAccounts" || method === "personal_sign" || method === "eth_signTypedData_v4") {
        if (!(await post("/ready")).ok) throw Error();
        fresh();
      }
      const value = await wallet.request({ method, params });
      fresh();
      return value;
    }
    async function checkChain() {
      if ((await ask("eth_chainId")) !== "0x7a69") {
        finish("Select the local test chain 31337 and retry from Bunker.");
        throw Error();
      }
    }
    async function checkAccount(request = false) {
      if (!matches(await ask(request ? "eth_requestAccounts" : "eth_accounts"))) {
        finish("The selected account does not match the test payer. Start again in Bunker.");
        throw Error();
      }
    }
    try {
      wallet.on("chainChanged", changed);
      wallet.on("disconnect", changed);
      wallet.on("accountsChanged", accountsChanged);
      status.textContent = "Select the test payer in your wallet.";
      await checkChain();
      await checkAccount(true);
      const documents = review.documents || [null];
      let proof = "";
      for (const doc of documents) {
        await checkChain();
        await checkAccount();
        status.textContent = !doc ? "Sign the pairing challenge." :
          doc.primaryType === "Permit" ? "Sign the exact token permit." : "Sign the escrow operation.";
        const result = doc ? await ask("eth_signTypedData_v4", [review.payer, JSON.stringify(doc)]) :
          await ask("personal_sign", [review.personal, review.payer]);
        await checkChain();
        await checkAccount();
        proof += signature(result);
      }
      fresh();
      cancel.disabled = true;
      if (!(await post("/signature", proof)).ok) throw Error();
      finish("Signature sent. Return to Bunker to check the result. You can close this tab.", false);
    } catch {
      finish("Wallet approval did not complete. Return to Bunker to retry.");
    } finally {
      wallet.removeListener("chainChanged", changed);
      wallet.removeListener("disconnect", changed);
      wallet.removeListener("accountsChanged", accountsChanged);
    }
  }
  async function start() {
    if (!/^[a-zA-Z0-9_-]{43}$/.test(token)) throw Error();
    const response = await post("/review");
    if (!response.ok) throw Error();
    const review = await response.json();
    if (Date.now() >= review.expires) throw Error();
    timeout = setTimeout(() => finish("This review expired. Start again in Bunker."), review.expires - Date.now());
    el("title").textContent = review.title;
    el("note").textContent = review.note;
    el("amount").textContent = review.amount || "";
    const visible = review.personal ? 2 : 4;
    show(review.details.slice(0, visible), el("main"));
    show(review.details.slice(visible), el("details"));
    el("more").hidden = false;
    status.textContent = "Use only a disposable wallet. Never enter recovery words here. Review expires at " +
      new Date(review.expires).toLocaleTimeString() + ".";
    approve.textContent = review.button;
    approve.onclick = () => sign(review);
    cancel.onclick = () => finish("Cancelled. Return to Bunker.");
    addEventListener("pagehide", () => finish("Cancelled."), { once: true });
    approve.disabled = cancel.disabled = false;
  }
  start().catch(() => finish("This link is no longer available. Start again in Bunker.", false));
})();
</script></body></html>`;
}
