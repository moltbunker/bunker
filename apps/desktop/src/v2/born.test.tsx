import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { Born } from "./born";

test("the announcement names the agent and its three clones, and nothing from the drawing", () => {
  const html = renderToStaticMarkup(<Born name="shout" where="This Mac" open={() => undefined} />);
  expect(html).toContain('<h1 id="wasm-title">shout is alive</h1>');
  expect(html.match(/>Clone [123]</g)).toEqual([">Clone 1<", ">Clone 2<", ">Clone 3<"]);
  expect(html.match(/>This Mac</g)).toHaveLength(3);
  expect(html).not.toMatch(/Fusion|harbor|northlight|attic|Americas|Europe|Asia|region/i);
});

test("one red button opens the agent and the other copies its terminal command", () => {
  const html = renderToStaticMarkup(<Born name="shout" where="This Mac" open={() => undefined} />);
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
  expect(html).toMatch(/<button type="button" id="wasm-meet" class="btn go big">Open shout<\/button>/);
  expect(html).toMatch(/<button type="button" class="btn big">.*Copy its command<\/button>/);
  expect(html).not.toContain("disabled");
});
