import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { buildChecks, buildProgress, WasmBuilder } from "./wasm-builder";

const draw = () => renderToStaticMarkup(
  <WasmBuilder visible setup={vi.fn()} onReview={vi.fn()} onClose={vi.fn()} />,
);
const tag = (html: string, id: string) => html.match(new RegExp(`<[a-z0-9]+ [^>]*id="${id}"[^>]*>`))?.[0] ?? "";

test("before a build the three checks wait and nothing is ticked", () => {
  const html = draw();
  expect(html).toContain("<h2 tabindex=\"-1\">Not built yet</h2>");
  expect(html).not.toContain("It works");
  const rows = html.match(/<li data-state="[a-z]+">.*?<\/li>/g) ?? [];
  expect(rows).toHaveLength(3);
  for (const [row, text] of ["Built once, offline", "Built again, same result", "Gave the right answer"].entries()) {
    expect(rows[row]).toContain('data-state="wait"');
    expect(rows[row]).toContain(`<span>${text}</span><span>Not yet</span>`);
    expect(rows[row]).toContain("lucide-circle-dashed");
  }
  expect(html).not.toContain("lucide-circle-check");
  expect(html).not.toContain("Passed");
  // No time is reported by a build, so none is shown, and no reply exists yet.
  expect(html).not.toMatch(/\d\s?(ms|s)</);
  expect(html).toContain('<p class="wide says">—</p>');
  expect(html).not.toContain('id="agent-reply"');
});

test("a tick only comes from what a build answered", () => {
  expect(buildChecks(false).map((c) => c.state)).toEqual(["wait", "wait", "wait"]);
  expect(buildChecks(true).map((c) => c.state)).toEqual(["ok", "ok", "ok"]);
  expect(buildChecks(true, "compile").map((c) => c.state)).toEqual(["ok", "ok", "ok"]);
  expect(buildChecks(false, "compile")).toEqual([
    { state: "fail", text: "Didn’t build" },
    { state: "wait", text: "Built again, same result" },
    { state: "wait", text: "Gave the right answer" },
  ]);
  // The builder tests only what built twice with the same result.
  for (const [error, text] of [["mismatch", "Gave a different answer"], ["test", "Failed in the sandbox"],
    ["output", "Gave a reply that isn’t text"]] as const) {
    expect(buildChecks(false, error)).toEqual([
      { state: "ok", text: "Built once, offline" },
      { state: "ok", text: "Built again, same result" },
      { state: "fail", text },
    ]);
  }
  // A failure that names no step proves none.
  for (const error of ["timeout", "capacity", "validation", "unavailable", "busy", "destination", "stale", "denied"] as const) {
    expect(buildChecks(false, error).map((c) => c.state)).toEqual(["wait", "wait", "wait"]);
  }
});

test("stopping the wait leaves accepted builds running and explains how to recover the result", () => {
  const active = buildProgress(false);
  expect(active).toMatchObject({ action: "Stop waiting", stopping: false });
  expect(active?.message).toContain("won’t cancel a build the daemon has accepted");
  const stopping = buildProgress(true);
  expect(stopping).toMatchObject({ action: "Stop waiting", stopping: true });
  expect(stopping?.message).not.toMatch(/stopping the builder|build cancelled/i);

  const cancelled = { ok: false, error: "cancelled" } as const;
  expect(buildProgress(true, cancelled)).toEqual({
    message: "Stopped waiting. If the daemon accepted the build, it keeps running. Reopen the same build folder to see the result.",
  });
  expect(buildProgress(false, cancelled)).toEqual({
    message: "Build request cancelled. Your draft is still here.",
  });
});

test("the original compile result takes precedence over a simultaneous stop request", () => {
  expect(buildProgress(true, { ok: true, reply: "done" })).toBeUndefined();
  expect(buildProgress(true, { ok: false, error: "compile" })).toBeUndefined();
  expect(buildProgress(false, { ok: false, error: "mismatch" })).toBeUndefined();
});

test("reserve runtime is the one red button and waits for a tested build", () => {
  const html = draw();
  expect(html.match(/class="btn go"/g)).toHaveLength(1);
  expect(html).not.toContain("primary");
  const reserve = tag(html, "agent-review");
  expect(reserve).toContain('class="btn go"');
  expect(reserve).toContain("disabled");
  expect(reserve).toContain('title="Build it first"');
  expect(html).toMatch(/id="agent-review"[^>]*>Reserve runtime<\/button>/);
  // Nothing was built, so there is nothing to send to.
  expect(tag(html, "agent-test")).toContain("disabled");
  expect(tag(html, "agent-compile")).not.toContain("disabled");
  expect(html).toMatch(/id="agent-compile"[^>]*>.*?<\/svg>Build<\/button>/);
  expect(html).not.toContain("Build again");
});

test("the head is the drawing's and the controls keep their ids", () => {
  const html = draw();
  expect(html).toContain('<h1 id="wasm-title" tabindex="-1">Uppercase</h1>');
  expect(html).toContain("<p>C11, one file. It builds offline in a sealed box on this Mac.</p>");
  expect(html).not.toMatch(/Create agent|Compile &amp; test|class="trail"|agent-editor/);
  for (const [id, action] of [["agent-open", "source"], ["agent-compile", "compile"], ["agent-test", "test"]] as const) {
    expect(tag(html, id), id).toContain(`data-bunker-setup="${action}"`);
  }
  for (const id of ["agent-language", "agent-name", "agent-route", "agent-source", "agent-input", "agent-expected",
    "agent-review", "agent-close", "wasm-builder", "agent-source-info", "agent-input-size", "agent-expected-size"]) {
    expect(html, id).toContain(`id="${id}"`);
  }
  expect(html).toMatch(/id="agent-open"[^>]*>.*?<\/svg>Open file<\/button>/);
  expect(html).toContain('<label for="agent-input">You say</label>');
  expect(html).toContain('<label for="agent-expected">It should say</label>');
  expect(html).toContain("10 / 1,024 B");
  expect(html).toContain("10 / 65,536 B");
  expect(tag(html, "agent-source")).toContain('aria-label="C11 source"');
  expect(tag(html, "agent-source")).toContain('maxLength="65536"');
  expect(html).toContain("450 / 65,536 B");
  // The line numbers are drawn beside the source, one for each line.
  expect(html).toMatch(/<pre aria-hidden="true">1\n2\n[\d\n]*\n16<\/pre>/);
  // None of the drawing's sample values reach the app.
  expect(html).not.toMatch(/Fusion|are you alive|ARE YOU ALIVE|21 s|19 s|3 ms/);
});

test("hidden, it draws nothing", () => {
  expect(renderToStaticMarkup(
    <WasmBuilder visible={false} setup={vi.fn()} onReview={vi.fn()} onClose={vi.fn()} />,
  )).toBe("");
});
