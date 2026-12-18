"use strict";

(() => {
  const byId = id => document.getElementById(id);
  const token = location.hash.slice(1);
  history.replaceState(null, "", "/");
  const field = byId("term");
  const form = byId("lookup");
  const run = byId("run");
  const intro = byId("browse");
  const list = byId("results");
  const output = byId("output");
  const message = byId("message");
  const retry = byId("retry");
  const summary = byId("summary");
  const details = byId("about-title").closest("dialog");
  let active;
  let previous = "";
  let expired = false;

  function note(text) {
    message.textContent = text;
    message.hidden = !text;
  }

  function cancel() {
    active?.abort();
    active = undefined;
    form.setAttribute("aria-busy", "false");
    run.disabled = expired;
    output.hidden = true;
    intro.hidden = expired;
    retry.hidden = true;
    list.replaceChildren();
    note("");
    summary.textContent = "";
    byId("clear").hidden = !field.value;
  }

  function reconnect() {
    expired = true;
    cancel();
    field.disabled = true;
    byId("reset").hidden = true;
    byId("clear").hidden = true;
    output.hidden = false;
    summary.textContent = "Reconnect to the reader";
    note("Open the full link from your terminal. If the session has ended, run bunker browse-public again for a new link.");
  }

  async function read(route, input, signal) {
    let response;
    try {
      response = await fetch("/" + route, {
        method: "POST", body: input, mode: "same-origin", credentials: "omit",
        cache: "no-store", redirect: "error", signal,
        headers: { "Content-Type": "text/plain;charset=UTF-8", "X-Bunker-Session": token },
      });
    } catch {
      throw new Error("offline");
    }
    if (!response.ok) throw new Error(String(response.status));
    const { reply } = await response.json();
    if (typeof reply !== "string") throw new Error("invalid");
    return reply;
  }

  function row(id, title) {
    const item = byId("row").content.cloneNode(true);
    item.querySelector("code").textContent = id;
    const heading = item.querySelector("h3");
    heading.dir = "auto";
    heading.textContent = title;
    const button = item.querySelector("button");
    button.setAttribute("aria-label", "Copy paper ID " + id);
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(id);
        if (button.isConnected) note("Copied " + id + ".");
      } catch {
        if (button.isConnected) note("Select the ID " + id + " and copy it manually.");
      }
    });
    return item;
  }

  async function lookup(value) {
    if (expired) return;
    field.value = value.trim();
    cancel();
    if (!field.value) {
      field.focus();
      return;
    }
    const term = field.value;
    previous = term;
    intro.hidden = true;
    output.hidden = false;
    if (new TextEncoder().encode(term).length > 4096) {
      summary.textContent = "Shorten your search";
      note("Enter a query of 4,096 UTF-8 bytes or less.");
      return;
    }
    active = new AbortController();
    const { signal } = active;
    run.disabled = true;
    form.setAttribute("aria-busy", "true");
    summary.textContent = "Searching the index…";
    try {
      const byID = /^p[0-9]{3}$/i.test(term);
      const result = byID ? term.toLowerCase() : await read("search", term, signal);
      if (signal.aborted) return;
      if (!result) {
        summary.textContent = "No papers found";
        note("Try a shorter title or a different keyword.");
        return;
      }
      const ids = result.split("\n");
      if (ids.length > 8 || ids.some(id => !/^p[0-9]{3}$/.test(id))) throw new Error("invalid");
      // Resolve titles in order. A remote reply cannot trigger an unbounded
      // series of reads, link navigation or a change to the selected app.
      const rows = document.createDocumentFragment();
      for (const id of ids) {
        const title = await read("document", id, signal);
        if (signal.aborted) return;
        rows.append(row(id, title));
      }
      list.replaceChildren(rows);
      summary.textContent = ids.length === 1 ? "1 paper" : ids.length + " papers";
    } catch (error) {
      if (signal.aborted) return;
      if (error.message === "403" || error.message === "offline") {
        reconnect();
        return;
      }
      if (error.message === "404" && /^p[0-9]{3}$/i.test(term)) {
        summary.textContent = "Paper not found";
        note("Check the paper ID or search by title.");
        return;
      }
      summary.textContent = "Search unavailable";
      note(error.message === "429" ? "The reader is busy. Wait a few seconds and try again." :
        "The reader could not confirm a result. Check the daemon and the provider connection, then retry.");
      retry.hidden = false;
    } finally {
      if (!signal.aborted) {
        active = undefined;
        run.disabled = false;
        form.setAttribute("aria-busy", "false");
      }
    }
  }

  byId("about").addEventListener("click", () => details.showModal());
  byId("close").addEventListener("click", () => details.close());
  form.addEventListener("submit", event => {
    event.preventDefault();
    lookup(field.value);
  });
  field.addEventListener("input", cancel);
  for (const id of ["clear", "reset"]) {
    byId(id).addEventListener("click", () => lookup(""));
  }
  retry.addEventListener("click", () => lookup(previous));
  for (const button of intro.querySelectorAll("button")) {
    button.addEventListener("click", () => lookup(button.textContent));
  }
  if (!/^[a-zA-Z0-9_-]{32}$/.test(token)) reconnect();
})();
