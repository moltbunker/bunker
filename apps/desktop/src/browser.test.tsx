import { readFileSync } from "node:fs";
import { usePlatformLabel } from "@bunker/hooks";
import { desktopPlatform, parsePlanDraft } from "@bunker/schemas";
import { NodeConsole, PlanSummary } from "@bunker/ui";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";

function BrowserFixture({ platform }: { platform?: unknown }) {
  const parsed = desktopPlatform.safeParse(platform);
  const label = usePlatformLabel(parsed.data);
  return <NodeConsole platform={label} />;
}

test.each([
  [undefined, "Browser"],
  ["linux", "Linux"],
  ["darwin", "macOS"],
  ["unknown-platform", "Browser"],
])("renders without privileged access on %s", (platform, expected) => {
  const html = renderToStaticMarkup(<BrowserFixture platform={platform} />);
  expect(html).toContain(expected);
  expect(html).toContain("Disconnected");
  expect(html).not.toContain("unknown-platform");
  expect(html).not.toContain("Plan review");
});

test("the plan summary preserves exact limits and distinguishes omitted spend from zero", () => {
  const plan = parsePlanDraft(
    readFileSync(new URL("../../../tests/fixtures/plan.json", import.meta.url), "utf8"),
  );
  const plan_sha256 = "a".repeat(64);
  plan.service.limits.fuel_per_event = "9007199254740993";
  const render = () => renderToStaticMarkup(<PlanSummary value={{ plan, plan_sha256 }} />);
  const summary = render();
  for (const field of ["0 microunits", "0 per event", "28800 s", "9007199254740993", plan_sha256]) {
    expect(summary).toContain(field);
  }
  delete plan.placement.max_spend_microunits;
  expect(render()).toContain("Unspecified");
  expect(render()).not.toContain("0 microunits");
  const empty = renderToStaticMarkup(<PlanSummary />);
  expect(empty).not.toContain("Validated");
  expect(empty).not.toContain("data-plan-digest");
});

test("renders a live snapshot without rounding the generation", () => {
  const html = renderToStaticMarkup(
    <NodeConsole
      platform="Linux"
      connection={{
        state: "online",
        status: {
          profile: "lab",
          generation: "9007199254740993",
          cursor: "18",
          activeJobs: 2,
          connectedPeers: 3,
          state: "draining",
          capabilities: 15,
        },
      }}
    />,
  );
  expect(html).toContain("Draining jobs");
  expect(html).toContain("9007199254740993");
  expect(html).toContain("Desktop access");
  expect(html).not.toContain("Disconnected");
  expect(html).toContain("Jobs + reserved slots</dt><dd>2");
  expect(html).not.toContain("Active jobs</dt>");
});

test("renders idle lease capacity separately from active work", () => {
  const html = renderToStaticMarkup(
    <NodeConsole platform="macOS" connection={{
      state: "online",
      status: {
        profile: "lab", generation: "1", cursor: "19", state: "ready",
        activeJobs: 0, reservedSlots: 2, connectedPeers: 3, capabilities: 15,
      },
    }} />,
  );
  expect(html).toContain("Active jobs</dt><dd>0");
  expect(html).toContain("Reserved slots</dt><dd>2");
  expect(html).toContain("Peers</dt><dd>3");
  expect(html).not.toContain("Jobs + reserved slots");
});
