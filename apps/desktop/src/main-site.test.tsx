import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { previewAddress } from "./main-site";
import { previewRequest } from "./site-viewer";
import { SiteScreen } from "./v2/deploy-ways";
import { setupReply, siteSnapshot } from "./wasm-setup";

vi.mock("electron", () => ({}));

const pin = "a".repeat(64);
const site = {
  name: "observatory", pages: 2, files: 5, bytes: 3051435,
  manifest: pin, component: "b".repeat(64), receipt: "c".repeat(64),
  pixels: new Uint8Array(siteSnapshot.width * siteSnapshot.height * 4),
};

test("a local viewer accepts only the pinned CLI's exact loopback origin", () => {
  const local = "http://127.0.0.1:51354";
  const opening = { url: `${local}/`, manifest: pin };
  expect(previewAddress(opening, pin).origin).toBe(local);
  expect(previewRequest(local, "GET", `${local}/path/image.png?size=2`)).toBe(true);
  expect(previewRequest(local, "POST", opening.url)).toBe(false);
  for (const url of ["https://example.test/", "file:///private/tmp/file", "bunker-app://desktop/index.html",
    "http://user@127.0.0.1:51354/", "http://localhost:51354/", "http://127.0.0.1:2200/other", "data:text/html,test"]) {
    expect(() => previewAddress({ ...opening, url })).toThrow();
    expect(previewRequest(local, "GET", url)).toBe(false);
  }
  for (const changed of [{ url: `${opening.url}path` }, { manifest: site.component }, { note: "diagnostic" }])
    expect(() => previewAddress({ ...opening, ...changed }, pin)).toThrow();
});

test("only fixed-sized preview pixels and validated public counts cross the setup bridge", () => {
  const packed = { ok: true, site };
  expect(setupReply("site-pack", packed)).toMatchObject({ ok: true });
  for (const changed of [{ name: "../site" }, { name: "" }, { pages: 6 }, { files: 1025 }, { bytes: 64 << 20 },
    { manifest: "0".repeat(64) }, { folder: "/tmp/contents" }, { pixels: new Uint8Array(4) }, { pixels: "markup" }])
    expect(setupReply("site-pack", { ...packed, site: { ...site, ...changed } })).toEqual({ ok: false, error: "denied" });
});

test("website review shows counts and enables launch only after packing", () => {
  const render = (ready: boolean) => renderToStaticMarkup(<SiteScreen steps={null} back={vi.fn()} busy={false}
    prepare={vi.fn()} site={ready ? site : undefined} notices={null} />);
  const empty = render(false);
  expect(empty).toMatch(/id="site-reserve"[^>]*disabled/);
  expect(empty).toMatch(/id="site-preview"[^>]*disabled/);
  expect(empty).not.toContain("<canvas");
  const ready = render(true);
  expect(ready).toContain("5, 3.1 MB");
  expect(ready).toContain("observatory / index.html");
  expect(ready).toContain("<canvas");
  expect(ready).not.toMatch(/id="site-(reserve|preview)"[^>]*disabled/);
  expect(ready).not.toMatch(/<iframe|<script|<webview/);
});
