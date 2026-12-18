// Test-only. The runner owns the output location. The temporary Electron
// fixture captures only its original, isolated renderer at a verified state.
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} = require("node:fs");
const { basename, dirname, join, resolve } = require("node:path");

const screens = {
  plan: ["approval.png", "ready", 0],
  close: ["ready.png", "ready", 0],
  control: ["draining.png", "draining", 0],
  peers: ["peer-connected.png", "ready", 1],
  provider: ["provider.png", "ready"],
  launch: ["launch.png", "ready"],
  reader: ["reader.png", "ready"],
  standby: ["standby.png", "ready"],
};
const maxPNGBytes = 8 << 20;

function directory(path, privateMode = true) {
  const info = lstatSync(path);
  assert(info.isDirectory() && info.uid === process.getuid() && realpathSync.native(path) === path);
  assert(privateMode ? (info.mode & 0o7777) === 0o700 : (info.mode & 0o022) === 0);
  return info;
}

// Only the Go placement fixture may supply an external profile. Check the
// private canonical path and reference installation without reading any files.
function providerProfile(path, requester = false, role = undefined) {
  const fixture =
    /^\/private\/(?:tmp|var\/folders\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\/T)\/TestDaemon(Placement|Launch|Handover)[0-9]+\/[0-9]+\/profile$/;
  try {
    if (role) {
      const match = /^\/private\/(?:tmp|var\/folders\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\/T)\/TestDaemonStandbyService[0-9]+\/[0-9]+\/(client|profile)$/.exec(path);
      const watcher = role === "reader" && /^\/private\/(?:tmp|var\/folders\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\/T)\/TestSignedApplicationRoutes[0-9]+\/[0-9]+\/client$/.test(path);
      assert(watcher || (match && (role === "reader" ? match[1] === "client" : role === "standby" && match[1] === "profile")));
    } else {
      assert(typeof path === "string" &&
        (requester ? ["Launch", "Handover"] : ["Placement"]).includes(fixture.exec(path)?.[1]));
    }
    directory(dirname(path));
    directory(path);
    if (role === "reader") {
      assert(readdirSync(dirname(path)).some(name => /^[0-9]+-activation\.hex$/.test(name)));
      return path;
    }
    directory(join(path, "paper"));
    for (const [file, mode, size] of [
      ["node.toml", 0o600],
      ["paper/bunker-worker", 0o500],
      ["paper/bunker-validator", 0o500],
      ["paper/paper-index.component.wasm", 0o400, 29083],
    ]) {
      const st = lstatSync(join(path, file));
      assert(st.isFile() && st.uid === process.getuid() && st.nlink === 1);
      assert((st.mode & 0o7777) === mode && st.size > 0 && (!size || st.size === size));
    }
    return path;
  } catch {
    throw new Error("Expected a matching disposable provider or requester profile");
  }
}
exports.providerProfile = providerProfile;

// Each successful run has its own directory. A previous screenshot can
// never satisfy the current test, and no existing output is overwritten.
exports.withReview = async (mode, run) => {
  assert(Object.hasOwn(screens, mode) && mode !== "control");
  const build = resolve(__dirname, "../../../.build");
  directory(build, false);
  const root = join(build, "desktop-review");
  try {
    mkdirSync(root, { mode: 0o700 });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
  directory(root);
  const stage = mkdtempSync(join(root, ".run-"));
  const before = directory(stage);
  const expected = (mode === "close" ? ["close", "control"] : [mode])
    .map((key) => screens[key][0])
    .sort();
  if (mode === "close") expected.push("review.png");
  try {
    await run(stage);
    const after = directory(stage);
    assert(before.dev === after.dev && before.ino === after.ino);
    assert.deepEqual(readdirSync(stage).sort(), expected);
    for (const name of expected) {
      const file = lstatSync(join(stage, name));
      assert(file.isFile() && file.nlink === 1 && file.uid === process.getuid());
      assert((file.mode & 0o7777) === 0o600 && file.size > 0 && file.size <= maxPNGBytes);
    }
    const name = basename(stage).slice(1);
    const destination = join(root, name);
    assert(!lstatSync(destination, { throwIfNoEntry: false }));
    renameSync(stage, destination);
    console.log(`Captured ${expected.join(", ")} in .build/desktop-review/${name}/`);
  } catch (error) {
    rmSync(stage, { recursive: true, force: true });
    throw error;
  }
};

exports.capture = async (window, status, until, plan = false, launchIDs = undefined) => {
  const { BUNKER_DESKTOP_CAPTURE_DIR: dir, BUNKER_DESKTOP_FIXTURE: mode, HOME } = process.env;
  assert(
    Object.hasOwn(screens, mode) && /\/\.build\/desktop-review\/\.run-[a-zA-Z0-9]{6}$/.test(dir),
  );
  directory(dir);
  const [name, state, fixedPeers] = screens[mode];
  const role = ["reader", "standby"].includes(mode) ? mode : undefined;
  const attached = mode === "provider" || mode === "launch" || role;
  const peers = attached ? status.connectedPeers : fixedPeers;
  const reserved = role ? status.reservedSlots : attached ? 2 : 0;
  assert(!plan || mode === "close" || mode === "plan");
  const file = plan && mode === "close" ? "review.png" : name;
  assert(/^\/private\/tmp\/bunker-desktop-[a-zA-Z0-9]{6}$/.test(HOME));
  assert(__dirname === join(HOME, "client"));
  const index = process.argv.indexOf("--profile");
  const profile = attached
    ? providerProfile(process.argv[index + 1], mode === "launch", role)
    : join(HOME, "test");
  assert(index > 0 && process.argv[index + 1] === profile);
  assert(status.profile === createHash("sha256").update(profile).digest("hex"));
  assert(status.state === state && status.connectedPeers === peers && status.activeJobs === 0);
  assert.equal(status.reservedSlots, reserved);
  assert(status.capabilities === 15);

  const page = window.webContents;
  const frame = page.mainFrame;
  async function settled() {
    assert(!page.isDestroyed() && !page.session.isPersistent() && !page.isDevToolsOpened());
    assert(frame === page.mainFrame && !frame.detached && frame.origin === "bunker-app://desktop");
    assert(frame.url === "bunker-app://desktop/index.html" && page.getURL() === frame.url);
    if (!window.isVisible() || page.isLoading()) return false;
    const current = await page.executeJavaScript("window.bunker.getStatus()");
    assert(current.state === "online" && current.status.profile === status.profile);
    assert(
      current.status.generation === status.generation && current.status.cursor === status.cursor,
    );
    assert(current.status.state === state && current.status.connectedPeers === peers);
    assert(current.status.activeJobs === 0 && current.status.reservedSlots === reserved);
    if (mode === "launch" || role) {
      if (role) {
        assert(launchIDs.length === 2 && launchIDs.every(id => /^[a-f0-9]{64}$/.test(id)));
      } else assert(
        Array.isArray(launchIDs) &&
          launchIDs.length === { pending: 2, prepared: 5, committed: 6 }[process.env.BUNKER_TEST_LAUNCH_STATE] &&
          /^dep-[0-9a-f]{32}$/.test(launchIDs[0]),
      );
      assert(launchIDs.slice(1).every((value) => /^[a-f0-9]{64}$/.test(value)));
      const visible = await page.executeJavaScript(`(() => {
        if(document.querySelector("iframe,webview,input,details[open]") ||
           ${role ? '!document.querySelector("#replica-result")' :
             'document.querySelector("#launch-state")?.textContent.toLowerCase() !== ' + JSON.stringify(process.env.BUNKER_TEST_LAUNCH_STATE)} ||
           document.querySelectorAll("#launch-identifiers code").length !== ${launchIDs.length} ||
           document.documentElement.scrollWidth>innerWidth ||
           [...document.querySelectorAll("textarea")].some(el=>!el.closest("[hidden]") || el.value)) return null;
        return document.body.innerText;
      })()`);
      assert(visible);
      let redacted = visible.replaceAll(status.profile, "");
      for (const id of launchIDs) {
        assert(visible.includes(id), "Missing public identifier");
        redacted = redacted.replaceAll(id, "");
      }
      assert(
        !/(?:file:|\/(?:Users|private|tmp|var|home)\/|[0-9a-f]{64}|PRIVATE KEY)/i.test(redacted),
      );
      return true;
    }
    if (plan) {
      const source = await page.executeJavaScript('document.querySelector("#plan-source").value');
      assert.equal(
        createHash("sha256").update(source).digest("hex"),
        "96a1b2e92b05d9b6753e8ddcb873d75063e2e27c96da1fa52a94655d1f5b2a7d",
      );
      if (mode === "plan") {
        const fields = await page.executeJavaScript(`["approval-arguments", "approval-form"].map(id => document.getElementById(id).value)`);
        assert(/^research a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f [1-9][0-9]{9}$/.test(fields[0]));
        // SHA-256 of the compact JSON for tests/fixtures/plan.json.
        assert(createHash("sha256").update(fields[1]).digest("hex") ===
          "7a1a26f7c120ec5e20dcdf94cdda800bb088ebdca16142c8296e8271008108df");
      }
      return page.executeJavaScript(String.raw`
        (() => {
          const digest = "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f";
          return document.querySelector("[data-plan-digest]")?.innerText === digest &&
            !document.querySelector("details[open],iframe,webview,input") &&
            !/(?:file:|\/(?:Users|private|tmp|var|home)\/|[0-9a-f]{64}|PRIVATE KEY)/i.test(
              document.body.innerText.replace(digest, "")
            );
        })()
      `);
    }
    // Poll the rendered counts too. The UI refreshes after the native menu.
    const rendered = await page.executeJavaScript(String.raw`
      (() => {
        const text = document.body.innerText;
        if (document.querySelector("details[open],iframe,webview,input") ||
            [...document.querySelectorAll("textarea")].some(el => !el.closest("[hidden]") || el.value) ||
            /(?:file:|\/(?:Users|private|tmp|var|home)\/|[0-9a-f]{64}|PRIVATE KEY)/i.test(text))
          return null;
        const count = key => [...document.querySelectorAll("dt")]
          .find(el => el.innerText === key)?.nextElementSibling?.innerText;
        return [document.querySelector("h2")?.innerText, count("Active jobs"), count("Reserved slots"), count("Peers")];
      })()
    `);
    assert(rendered, "Unsafe review surface");
    return (
      rendered[0] === (state === "ready" ? "Node ready" : "Draining jobs") &&
      rendered[1] === "0" &&
      rendered[2] === String(reserved) &&
      rendered[3] === String(peers)
    );
  }
  await until(settled, "Review screen did not settle");
  await page.executeJavaScript(
    "document.fonts.ready.then(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)))))",
  );
  assert(await settled());
  const image = await page.capturePage();
  assert(!image.isEmpty() && (await settled()));
  const png = image.toPNG();
  assert(png.length <= maxPNGBytes && png.subarray(0, 8).toString("hex") === "89504e470d0a1a0a");
  writeFileSync(join(dir, file), png, { mode: 0o600, flag: "wx" });
};
