import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { WasmDraft, missing, runSeconds } from "./wasm-draft";
import type { WasmBuild } from "./wasm-setup";

const build: WasmBuild = {
  language: "rust",
  component: "c0".repeat(32),
  receipt: "1e".repeat(32),
  source: "50".repeat(32),
  route: "shift",
  input: "1f".repeat(32),
  expected: "e9".repeat(32),
};
const draw = (props: Partial<Parameters<typeof WasmDraft>[0]> = {}) =>
  renderToStaticMarkup(<WasmDraft build={build} owner={undefined} busy={false} onSetup={() => undefined} {...props} />);
const tag = (html: string, id: string) => html.match(new RegExp(`<[a-z]+[^>]* id="${id}"[^>]*>`))?.[0] ?? "";

test("the screen to sign lists the real build and nothing from the drawing", () => {
  const html = draw({ name: "cli-shift", owner: "0b".repeat(32) });
  for (const heading of ["You’re signing", "What it can do", "What it can’t do", "Before you sign"]) {
    expect(html).toContain(`${heading}</h2>`);
  }
  expect(html).not.toContain("Prepare release");
  expect(html).toContain("<dt>Agent</dt><dd>cli-shift</dd>");
  expect(html).toContain('<span class="wasm-caption">Rust · Public WASM · This Mac</span>');
  expect(html).toContain("<dt>Lifetime</dt><dd>15 minutes</dd>");
  expect(html).toContain(`<span class="code">${"c0".repeat(5)}…${"c0".repeat(3)}</span>`);
  // The whole digests stay one press away, and the open vault shows its key.
  for (const digest of [build.component, build.receipt, build.source, build.input, build.expected]) {
    expect(html).toContain(`<span class="code">${digest}</span>`);
  }
  expect(html).toContain(`<dd class="code">${"0b".repeat(32)}</dd>`);
  expect(html).toContain("<code>shift</code>");
  for (const sample of ["Fusion agent", "43,750", "Claude Code", "7be1", "Goes to", "Fee", "Escrow", "three regions", "BUNKER"]) {
    expect(html).not.toContain(sample);
  }
  expect(html).not.toMatch(/waiting for (a|your|the) signature/i);
});

test("the agent row and Not now appear only when the page gives them", () => {
  const bare = draw();
  expect(bare).not.toContain("<dt>Agent</dt>");
  expect(bare).not.toContain("Not now");
  expect(bare).toContain("Enter your passphrase only in the native signing window.");
  expect(tag(bare, "wasm-owner")).toBe("");
  expect(draw({ leave: () => undefined })).toMatch(/<button type="button" id="wasm-not-now" class="btn">Not now<\/button>/);
});

test("every control keeps its id and action, and only Sign and reserve is red", () => {
  const html = draw({ leave: () => undefined });
  expect(html.match(/class="btn go"/g)).toHaveLength(1);
  expect(html).not.toContain("primary");
  expect(tag(html, "wasm-release")).toContain('class="btn go" data-bunker-setup="release"');
  expect(html).toMatch(/id="wasm-release"[^>]*>(<svg.*?<\/svg>)?Sign and reserve<\/button>/);
  expect(tag(html, "wasm-inspect")).toContain('class="btn quiet" data-bunker-setup="inspect"');
  expect(tag(html, "wasm-new-owner")).toContain('data-bunker-setup="new-owner"');
  expect(tag(html, "wasm-open-owner")).toContain('data-bunker-setup="open-owner"');
  expect(tag(html, "wasm-probe")).toMatch(/^<textarea[^>]* maxLength="1024"/);
  expect(tag(html, "wasm-probe-status")).toContain('data-status="checking"');
  expect(html).toContain('<article id="wasm-draft"');
  expect(tag(html, "wasm-build-evidence")).toBe('<details id="wasm-build-evidence">');
  expect(html).toContain("Peers can read this text. Never enter a secret or passphrase here.");
});

test("the sign button says what is missing while it is disabled", () => {
  // Nothing has checked the input in a first drawing, and no vault is open.
  expect(tag(draw(), "wasm-release")).toMatch(/disabled="" title="Wait for the test input to be checked and create or open your vault first"/);
  expect(missing(false, undefined, "mismatch", "")).toBe("Enter the test input and create or open your vault first");
  expect(missing(false, "key", "mismatch", "")).toBe("Enter the test input first");
  expect(missing(false, "key", "mismatch", "xy")).toBe("Correct the test input first");
  expect(missing(false, "key", "invalid", "xy")).toBe("Correct the test input first");
  expect(missing(false, "key", "unavailable", "xy")).toBe("Reopen this build first");
  expect(missing(false, undefined, "match", "xyz")).toBe("Create or open your vault first");
  expect(missing(true, "key", "match", "xyz")).toBe("Wait for this step to finish first");
  expect(missing(false, "key", "match", "xyz")).toBeUndefined();
  // While a step runs, every button is held and says so.
  const busy = draw({ busy: true, owner: "key", leave: () => undefined });
  for (const id of ["wasm-inspect", "wasm-new-owner", "wasm-open-owner", "wasm-not-now", "wasm-release"]) {
    expect(tag(busy, id)).toMatch(/disabled="" title="Wait for this step to finish first"/);
  }
  expect(tag(busy, "wasm-probe")).toContain('readOnly=""');
});

test("the lifetime shown is the one the main process asks for", () => {
  const main = readFileSync(new URL("./main-wasm-setup.ts", import.meta.url), "utf8");
  expect(main).toContain(`const releaseSeconds = ${runSeconds};`);
});
