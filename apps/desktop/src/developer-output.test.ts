import { expect, test } from "vitest";
import { sanitizeOutput } from "./developer-output";

test("keeps plain lines, expands tabs and renders controls visibly", () => {
  expect(sanitizeOutput("ok\t1\r\nok\n")).toBe("ok  1\nok\n");
  expect(sanitizeOutput("a\r\b\x07\x00\x7fb")).toBe(
    "a<U+000D><U+0008><U+0007><U+0000><U+007F>b",
  );
  expect(sanitizeOutput("a\u202e\u200b\u0301\u{1f600}\ud800b")).toBe(
    "a<U+202E><U+200B><U+0301><U+1F600><U+D800>b",
  );
});

test("removes clipboard, hyperlink, title, cursor and device commands", () => {
  const osc = "\x1b]";
  const st = "\x1b\\";
  const input = [
    osc, "52;c;payload", "\x07",
    osc, "8;;https://invalid.example", st, "label", osc, "8;;", st,
    "\x9d0;title\x9c",
    "\x9d52;c;payload", st,
    "\x1b[2J\x9b?25l\x1b[1;9H\x1b(0",
    "\x1bPprivate\ncommand", st, "\x9fprivate\x9c",
    "\nend", osc, "52;c;unfinished",
  ].join("");
  expect(sanitizeOutput(input)).toBe("label\nend");
});

test("caps columns and rows, keeping the clipping notice inside the limit", () => {
  expect(sanitizeOutput("a".repeat(160))).toBe("a".repeat(160));
  expect(sanitizeOutput(`${"a".repeat(161)}\nnext`)).toBe(
    `${"a".repeat(157)}...\nnext\n[Output clipped]`,
  );
  const lines = sanitizeOutput("row\n".repeat(500)).split("\n");
  expect(lines).toHaveLength(256);
  expect(lines.at(-1)).toBe("[Output clipped]");
});

test("bounds even hidden payloads by UTF-8 bytes before parsing", () => {
  const hidden = `\x1b]0;${"é".repeat(32765)}\x07`;
  expect(sanitizeOutput(`${hidden}x`)).toBe("x");
  expect(sanitizeOutput(`${hidden}xyz`)).toBe("x\n[Output clipped]");
});

test("only printable ASCII and LF survive the full control ranges", () => {
  for (let i = 0; i < 256; i++) {
    const output = sanitizeOutput(String.fromCharCode(i));
    if (i === 10) expect(output).toBe("\n");
    else expect(output).toMatch(/^[ -~]{0,160}$/);
  }
});
