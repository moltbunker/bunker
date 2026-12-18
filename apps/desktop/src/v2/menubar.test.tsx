import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";

vi.mock("electron", () => ({ BrowserWindow: class {}, screen: {} }));

test("the menu bar window says nothing is alive before it is told", async () => {
  const { MenuBar } = await import("./menubar");
  const html = renderToStaticMarkup(<MenuBar />);
  expect(html).toContain("Checking your daemon");
  expect(html).not.toMatch(/alive|\$|BUNKER\b.*\d/);
  for (const row of ["Wallet", "None yet", "Earned today", "Nothing yet", "Tor", "Off", "Open MoltBunker", "Stop taking work"])
    expect(html).toContain(row);
  // Stopping work is off until the main process says the daemon takes work.
  expect(html).toMatch(/<button[^>]*disabled[^>]*>.*Stop taking work/);
});

test("the main process reads only the five fixed requests of the menu bar window", async () => {
  const { menuAct, menuActs } = await import("../popover");
  for (const name of menuActs) expect(menuAct(`bunker-app://desktop/menu/${name}`)).toBe(name);
  for (const url of [
    "bunker-app://desktop/menu/stop",
    "bunker-app://desktop/menu/wallet/",
    "bunker-app://desktop/menu/wallet?x",
    "bunker-app://desktop.invalid/menu/wallet",
    "https://desktop/menu/wallet",
    "bunker-app://desktop/index.html",
  ])
    expect(menuAct(url)).toBeUndefined();
});
