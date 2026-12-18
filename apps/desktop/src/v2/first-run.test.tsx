import { isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, test, vi } from "vitest";
import { Splash, Welcome } from "./first-run";
import type { ScreenId } from "./view";

// The page is rendered for real and every button it draws is remembered, so
// a test can press one without a browser.
type Drawn = { label: string; onClick?: (() => void) | undefined };
const drawn = vi.hoisted(() => [] as Drawn[]);
vi.mock("./kit", async (original) => {
  const kit = await original<typeof import("./kit")>();
  return { ...kit, Btn: (props: Parameters<typeof kit.Btn>[0]) => { drawn.push(props); return kit.Btn(props); } };
});
beforeEach(() => { drawn.length = 0; });

function press(label: string) {
  const button = drawn.findLast((b) => b.label === label);
  expect(button?.onClick, label).toBeTypeOf("function");
  button?.onClick?.();
}

test("the splash is one button that goes on", () => {
  const open = vi.fn();
  const html = renderToStaticMarkup(<Splash open={open} />);
  expect(html).toContain('class="v2 screen full" data-screen="splash"');
  expect(html).toContain('<button type="button" class="splash" aria-label="Open MoltBunker">');
  expect(html).toContain('<span class="title">MoltBunker</span>');
  expect(html).toMatch(/<img src="[^"]*moltbot\.svg[^"]*" alt=""/);
  expect(html.match(/<button/g)).toHaveLength(1);

  const screen = Splash({ open }) as ReactElement<{ children: ReactNode[] }>;
  const button = screen.props.children.find((child): child is ReactElement<{ onClick: () => void }> =>
    isValidElement(child) && child.type === "button");
  button?.props.onClick();
  expect(open).toHaveBeenCalledOnce();
});

test("welcome draws the three roles and claims nothing unconfirmed", () => {
  const html = renderToStaticMarkup(<Welcome go={() => {}} />);
  expect(html).toContain('class="v2 screen full" data-screen="welcome"');
  expect(html).toContain("<h1>Autonomous infrastructure<br/>for AI agents</h1>");
  expect(html).toContain("clone and migrate without human intervention.</p>");
  expect(html).not.toMatch(/No logs|No kill switch/);
  const radios = html.match(/<input[^>]*type="radio"[^>]*>/g) ?? [];
  expect(radios).toHaveLength(3);
  expect(radios.map((radio) => radio.includes('checked=""'))).toEqual([true, false, false]);
  for (const radio of radios) {
    expect(radio).toContain('name="role"');
    expect(radio).not.toContain("disabled");
  }
  for (const role of ["Both", "Deploy agents", "Provide runtime"]) expect(html).toContain(`<b>${role}</b>`);
  expect(html.match(/data-not-yet/g)).toHaveLength(1);
  expect(html.match(/class="btn go big"/g)).toHaveLength(1);
  expect(html).not.toContain('class="lights"');
});

test("welcome goes on to the quick wallet or to a restore", () => {
  const go = vi.fn<(screen: ScreenId) => void>();
  renderToStaticMarkup(<Welcome go={go} />);
  press("Create my key");
  press("I have a recovery kit");
  expect(go.mock.calls).toEqual([["quick"], ["restore"]]);
});
