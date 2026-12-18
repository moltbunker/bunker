import { expect, test } from "vitest";
import { assetPath, entryURL, menuURL } from "./assets";

test("the shell serves its local renderer and approved mark and JS/CSS bundles only", () => {
  expect(assetPath(entryURL)).toBe("index.html");
  expect(assetPath(menuURL)).toBe("index.html");
  for (const path of ["assets/index-AB_e31.js", "assets/index-fixture.css", "assets/moltbot_head-2110a461d916.png", "assets/moltbot-GN0xExpB.svg"]) {
    expect(assetPath(`bunker-app://desktop/${path}`)).toBe(path);
  }
});
test.each([
  "https://desktop/index.html",
  "file:///index.html",
  "bunker-app://desktop.invalid/index.html",
  "bunker-app://desktop@other/index.html",
  "bunker-app://desktop/index.html?query",
  "bunker-app://desktop/index.html?menu=1",
  "bunker-app://desktop/menu/wallet",
  "bunker-app://desktop/assets/../main.js",
  "bunker-app://desktop/assets/%2e%2e%2fmain.js",
  "bunker-app://desktop/assets/evil.js#hash",
  "bunker-app://desktop/assets/evil.js?query",
  "bunker-app://desktop/assets/image.svg",
  "bunker-app://desktop/assets/moltbot-GN0xExpB.svg?query",
  "bunker-app://desktop/assets/moltbot-other-GN0xExpB.svg",
  "bunker-app://desktop/assets/moltbot_head-other.png",
  "bunker-app://desktop/assets/moltbot_head-2110a461d916.png?query",
  "bunker-app://desktop//assets/index.js",
  "bunker-app://desktop/.vite/build/preload.cjs",
  "bunker-app://desktop/assets/index.js\n",
])("denies unexpected renderer URL %s", (url) => {
  expect(assetPath(url)).toBeUndefined();
});
