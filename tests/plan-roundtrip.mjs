// Run "make go-build" and install the locked UI dependencies first.
// Validate against a disposable local daemon shared by all cases.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { withDaemon } from "../apps/desktop/tests/daemon.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const read = (file) => readFileSync(resolve(root, file), "utf8");

async function bundleForm() {
  const built = await build({
    root,
    configFile: false,
    envDir: false,
    publicDir: false,
    build: {
      write: false,
      lib: { entry: "packages/schemas/src/plan.ts", formats: ["es"], fileName: "plan" },
    },
  });
  const chunks = [built]
    .flat()
    .flatMap(({ output }) => output.filter(({ type }) => type === "chunk"));
  assert.equal(chunks.length, 1);
  assert.deepEqual(chunks[0].imports, []);
  assert.deepEqual(chunks[0].dynamicImports, []);
  const source = Buffer.from(chunks[0].code).toString("base64");
  return import(`data:text/javascript;base64,${source}`);
}

const { parsePlanDraft, serializePlanDraft } = await bundleForm();
const yaml = read("paper-index.yaml");
const form = read("tests/fixtures/plan.json");
const hex = read("tests/fixtures/plan.cbor.hex").trim();
assert.match(hex, /^(?:[0-9a-f]{2})+$/);
const digest = createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");

await withDaemon(async ({ profile, start, stop }) => {
  await start();

  function validate(input, form = false, expectFailure = false) {
    const result = spawnSync(
      resolve(root, ".build/bin/bunker"),
      ["validate", "--node", profile, ...(form ? ["--form"] : []), "-"],
      { cwd: root, env: {}, input, encoding: "utf8", timeout: 5000, maxBuffer: 512 * 1024 },
    );
    if (result.error) throw result.error;
    assert.equal(result.status, expectFailure ? 1 : 0, "unexpected CLI exit status");
    if (expectFailure) {
      assert.equal(result.stdout, "");
      return;
    }
    return JSON.parse(result.stdout);
  }

  function compare(source, input) {
    const draft = parsePlanDraft(input);
    const encoded = serializePlanDraft(draft);
    assert.deepEqual(JSON.parse(encoded), JSON.parse(input));
    const preview = validate(source);
    assert.match(preview.plan_sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(validate(input, true), preview);
    assert.deepEqual(validate(encoded, true), preview);
    // A Go-normalized response should itself be a valid browser draft.
    const normalized = serializePlanDraft(parsePlanDraft(JSON.stringify(preview.plan)));
    assert.deepEqual(validate(normalized, true), preview);
    return preview;
  }

  const baseline = compare(yaml, form);
  assert.deepEqual(baseline, { plan_sha256: digest, plan: JSON.parse(form) });

  const omitted = parsePlanDraft(form);
  const { max_spend_microunits, ...placement } = omitted.placement;
  assert.equal(max_spend_microunits, "0");
  const noBudget = yaml.replace(/^ +max_spend_microunits: 0$/m, "");
  assert.notEqual(noBudget, yaml);
  assert.deepEqual(compare(noBudget, serializePlanDraft({ ...omitted, placement })), baseline);

  const precise = parsePlanDraft(form);
  const fuel = "9007199254740993";
  precise.service.limits.fuel_per_event = fuel;
  const precision = compare(
    yaml.replace("fuel_per_event: 10000000", `fuel_per_event: ${fuel}`),
    serializePlanDraft(precise),
  );
  assert.equal(precision.plan.service.limits.fuel_per_event, fuel);
  assert.notEqual(precision.plan_sha256, digest);

  const path = yaml.replace("./paper-index", "./🌱");
  const unicode = compare(path, form.replace("./paper-index", "./🌱"));
  assert.equal(unicode.plan.build.source, "./🌱");
  assert.notEqual(unicode.plan_sha256, digest);
  assert.deepEqual(compare(path, form.replace("./paper-index", "./\\uD83C\\uDF31")), unicode);
  for (const value of ["./\uFFFD", "./\\uFFFD", "./\\uD83C", "./\\uDF31"]) {
    const invalid = form.replace("./paper-index", value);
    assert.throws(() => parsePlanDraft(invalid), /Invalid plan draft/);
    validate(invalid, true, true);
  }
  await stop();
});
console.log(
  "Passed CLI and browser plan checks for the CBOR digest, omitted spending, exact fuel and Unicode.",
);
