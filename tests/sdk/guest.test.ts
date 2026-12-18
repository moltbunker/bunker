import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { corpus, lookup } from "../../sdk/typescript/guest/paper";

test("the TypeScript guest uses the reviewed public corpus and canonical replies", () => {
  const read = (file: string) =>
    readFileSync(new URL(`../fixtures/${file}`, import.meta.url), "utf8");
  expect(corpus).toBe(read("papers.tsv"));
  for (const entry of JSON.parse(read("papers.json"))) {
    expect(lookup(entry.route, entry.input)).toBe(entry.reply ?? null);
  }
  expect(lookup("search", "\u0085\u00a0AGENT\u3000")).toBe("p001\np003");
  expect(lookup("search", "\ufeffsearch")).toBe("");
  expect(lookup("document", " p002 ")).toBeNull();
  expect(lookup("document", "p003")).toBe("Distributed search for agents");
});
