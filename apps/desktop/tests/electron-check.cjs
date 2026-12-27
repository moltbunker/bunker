// Entry point of a temporary integration fixture, never part of a Forge bundle.
const { app, BrowserWindow, Menu, dialog, Notification } = require("electron");
const { createHash } = require("node:crypto");
const { existsSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");

function verify(ok, reason) {
  if (!ok) throw new Error(reason);
}

const mode = process.env.BUNKER_DESKTOP_FIXTURE;
const availability = mode === "reader" || mode === "standby";
const capture = process.env.BUNKER_DESKTOP_CAPTURE_DIR
  ? require("./review.cjs").capture
  : undefined;
const choices = [0, 1, 1];
const prompts = [];
const alerts = [];
// Simulate button selections and capture OS notification requests only in
// this temporary harness. Real native menus invoke the shipped main handlers.
dialog.showMessageBox = async (options) => {
  verify(!availability && mode !== "provider" && mode !== "launch", "Unexpected provider confirmation");
  verify(
    options.buttons[0] === "Cancel" && options.defaultId === 0 && options.cancelId === 0,
    "Unsafe confirmation default",
  );
  verify(
    options.detail.includes("Generation") && options.detail.includes("Profile ID"),
    "Unbound confirmation",
  );
  prompts.push(options.buttons[1]);
  return { response: choices.shift() };
};
dialog.showErrorBox = () => alerts.push("unconfirmed");
Notification.prototype.show = function captureNotice() {
  alerts.push(this.body);
};

function item(id) {
  const command = Menu.getApplicationMenu()?.getMenuItemById(id);
  verify(command, "Missing menu action");
  return command;
}

function choose(id) {
  const command = item(id);
  verify(command.enabled, "Disabled menu action");
  command.click();
}

async function until(predicate, reason, attempts = 200) {
  for (let i = 0; i < attempts; i++) {
    if (await predicate()) return;
    await sleep(30);
  }
  throw new Error(reason);
}

// The external runner checks the actual CLI before acknowledging a phase.
// Only this temporary main fixture receives the private handshake directory.
const phases = process.env.BUNKER_DESKTOP_STEPS;
async function step(signal, expected) {
  if (!phases) return;
  writeFileSync(join(phases, signal), "", { flag: "wx", mode: 0o600 });
  await until(() => existsSync(join(phases, expected)), "No runner acknowledgement", 500);
}

async function reopen(status) {
  choose("node-show");
  await until(() => BrowserWindow.getAllWindows().length === 1, "No new window");
  const window = BrowserWindow.getAllWindows()[0];
  await until(
    () =>
      window.webContents.getURL() === "bunker-app://desktop/index.html" &&
      !window.webContents.isLoading(),
    "Reload failed",
  );
  const state = await window.webContents.executeJavaScript("window.bunker.getStatus()");
  verify(
    state.status?.generation === status.generation && state.status.profile === status.profile,
    "Daemon changed",
  );
  return window;
}

async function checkPlan(js, window, status) {
  const click = async (selector) => js(`document.querySelector(${JSON.stringify(selector)}).click(); true`);
  const digest = () => js('document.querySelector("[data-plan-digest]")?.textContent');
  const sample = "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f";
  verify(await js('window.bunker.previewPlan("control.sock").then(r => !r.ok && r.error === "invalid")'), "Accepted path");
  await click("#settings-tab");
  await click("#review-tab");
  await until(() => js('document.querySelector("#sample-plan").offsetWidth > 0'), "Missing plan editor");
  verify(await js('document.querySelector("#review-plan").disabled'), "Empty plan allowed");
  await click("#sample-plan");
  await until(() => js('!document.querySelector("#review-plan").disabled'), "Example unavailable");
  await click("#review-plan");
  await until(async () => (await digest()) === sample, "Desktop preview disagreed with CLI digest");
  const plan = JSON.parse(await js('document.querySelector(".plan-summary pre").textContent'));
  verify(plan.name === "paper-index" && plan.placement.desired_instances === "3" &&
    plan.placement.remote_storage_copies === "2" && plan.placement.duration_seconds === "28800" &&
    plan.placement.max_spend_microunits === "0" && plan.service.limits.effects_per_event === "0",
    "Effective limits changed");
  const approval = async (expected, duration) => {
    await click("#prepare-approval");
    await until(() => js('!!document.querySelector("#approval-arguments")'), "No approval request");
    const [args, form] = await js(`["approval-arguments", "approval-form"].map(id => {
      const el = document.getElementById(id);
      return el.readOnly ? el.value : "";
    })`);
    const parts = args.split(" ");
    const left = Number(parts[2]) - Math.floor(Date.now() / 1000);
    verify(parts.length === 3 && parts[0] === "research" && parts[1] === expected &&
      /^[1-9][0-9]+$/.test(parts[2]) && left > 0 && left <= 300, "Incorrect signing arguments");
    const normalized = JSON.parse(form);
    verify(normalized.placement.duration_seconds === duration &&
      JSON.stringify(normalized) === JSON.stringify(JSON.parse(await js('document.querySelector(".plan-summary pre").textContent'))),
      "Owner received a different plan");
    return { parts, form };
  };
  const cli = mode === "plan" ? JSON.parse(process.env.BUNKER_TEST_PLAN_COMPARISON) : [sample];
  if (capture && mode !== "plan") await capture(window, status, until, true);
  await approval(cli[0], "28800");
  if (mode === "plan" && capture) {
    await js('document.querySelector(".approval-request").scrollIntoView({block:"center"});true');
    await capture(window, status, until, true);
  }
  const draft = await js('document.querySelector("#plan-source").value');
  await click("#overview-tab");
  choose("node-reconnect");
  await until(async () => {
    const live = await js("window.bunker.getStatus()");
    return live.status?.generation === status.generation && !(await digest()) &&
      (await js('!document.querySelector("#approval-arguments")'));
  }, "Hidden preview survived a same-boot reconnect");
  await click("#settings-tab");
  await click("#review-tab");
  verify(
    (await js('document.querySelector("#plan-source").value')) === draft,
    "Unsaved draft lost on reconnect",
  );
  await until(() => js('!document.querySelector("#review-plan").disabled'), "No preview after reconnect");
  await click("#review-plan");
  await until(async () => (await digest()) === sample, "Cannot revalidate after reconnect");
  const refreshed = await approval(cli[0], "28800");
  if (mode === "plan") process.stdout.write(`BUNKER_DESKTOP_REQUEST ${JSON.stringify(refreshed)}\n`);
  const change = async (value) => js(`
    (() => {
      const el = document.getElementById("plan-source");
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
      setter.call(el, el.value.replace(/duration_seconds: [0-9]+/, "duration_seconds: ${value}"));
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    })()
  `);
  await change(7200);
  await until(async () => !(await digest()) && (await js('!document.querySelector("#approval-arguments")')),
    "Edited plan retained old preview");
  await click("#review-plan");
  await until(async () => {
    const updated = await digest();
    return updated && updated !== sample;
  }, "Edited plan did not get a fresh digest");
  await approval(cli[1] ?? await digest(), "7200");
  // Only the disposable renderer observes this clock jump.
  await js(`(() => {
    const original = Date.now;
    try {
      Date.now = () => original() + 301000;
      window.dispatchEvent(new Event("focus"));
    } finally { Date.now = original; }
    return true;
  })()`);
  await until(() => js('!document.querySelector("#approval-arguments, [data-plan-digest]") && document.querySelector("#plan-error")?.innerText.includes("expired")'),
    "Expired request survived a clock jump");
  await change(0);
  await click("#review-plan");
  await until(() => js('document.querySelector(".plan-page [role=alert]")?.innerText.includes("invalid")'), "Invalid duration accepted");
  verify(!(await digest()), "Stale result survived rejection");
  await js(`(() => {
    const el = document.getElementById("plan-source");
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "é".repeat(65537));
    el.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`);
  await until(() => js('document.getElementById("plan-error")?.innerText.includes("128 KiB")'), "Oversized edit accepted");
  verify(await js('document.querySelector("#review-plan").disabled && document.querySelector("#plan-source").value.includes("paper-index")'), "Oversized edit persisted");
  await click("#sample-plan");
  await until(() => js('!document.querySelector("#plan-error") && !document.querySelector("#plan-source").value'), "Clear did not reset the editor");
  await click("#overview-tab");
}

async function checkDrainingPreview(js) {
  await js('document.querySelector("#settings-tab").click(); document.querySelector("#review-tab").click(); true');
  await until(
    () => js('document.querySelector("#plan-error")?.innerText.includes("ready local node")'),
    "No draining explanation",
  );
  await js('document.querySelector("#sample-plan").click(); true');
  await until(
    () => js('document.querySelector("#plan-source").value.includes("paper-index")'),
    "Could not edit a draft while draining",
  );
  verify(
    await js(`(() => {
      const source = document.querySelector("#plan-source");
      return source.getAttribute("aria-describedby").includes("plan-error") &&
        document.querySelector("#plan-error").getAttribute("role") === "alert" &&
        document.querySelector("#review-plan").disabled;
    })()`),
    "Preview allowed or explanation inaccessible during drain",
  );
  verify(
    await js(`(async () => {
      const field = document.querySelector("#plan-source");
      const draft = field.value;
      const result = await window.bunker.previewPlan(draft);
      return !result.ok && result.error === "unavailable" && field.value === draft &&
        !document.querySelector("[data-plan-digest]");
    })()`),
    "Draining node accepted a direct preview or changed the draft",
  );
}

async function check(window) {
  const page = window.webContents;
  const js = (script) => page.executeJavaScript(script);
  verify(page.mainFrame.origin === "bunker-app://desktop", "Unexpected origin");
  verify(!page.isDevToolsOpened(), "Unexpected developer tools");
  verify(!page.session.isPersistent(), "Renderer storage leaked to disk");
  verify(
    await js(
      'typeof require === "undefined" && typeof process === "undefined" && typeof Buffer === "undefined" && typeof ipcRenderer === "undefined"',
    ),
    "Node exposed",
  );
  verify(
    await js(
      'typeof window.bunker === "object" && Object.keys(window.bunker).sort().join() === "appStart,askAgent,creations,creationsLab,firstRun,getAvailability,getLaunch,getNodeReview,getProviderStatus,getStatus,localKitPurchase,localPurchase,localWallet,nodeAction,onReadInvalidated,onShowScreen,openDeveloperFile,platform,previewPlan,privateAction,queryLocalPaper,startNode,wasmFleet,wasmSetup"',
    ),
    "Unexpected bridge",
  );
  verify(
    await js('window.bunker.getStatus("control.sock").then(() => false, () => true)'),
    "Unexpected arguments allowed",
  );
  verify(
    await js('fetch("bunker-app://desktop/index.html").then(() => false, () => true)'),
    "Renderer fetch allowed",
  );
  for (let i = 0; i < 80; i++) {
    if (await js('document.querySelector("#daemon-state")?.dataset.tone === "live"')) break;
    await sleep(100);
  }
  verify(await js('document.querySelector("#daemon-state")?.dataset.tone === "live"'), "No rendered daemon status");
  const result = await js("window.bunker.getStatus()");
  verify(result.state === "online" && result.status.capabilities === 15, "Invalid role");
  verify(
    Object.keys(result.status).sort().join() ===
      "activeJobs,capabilities,connectedPeers,cursor,generation,profile,reservedSlots,state",
    "Unexpected IPC field",
  );
  verify(
    await js('window.bunker.getLaunch("cli").then(r=>!r.ok && r.error==="invalid")'),
    "Launch view accepted renderer arguments",
  );
  if (availability) {
    const view = await js(`window.bunker.getAvailability("${mode}")`);
    verify(view.ok && view.role === mode && view.generation === result.status.generation &&
      view.profile === result.status.profile, "Missing paired availability");
    const fields = [view.generation, view.release, view.activation, view.window, view.eligible,
      view.handoverMS, view.cutoffMS, view.expiresMS];
    if (mode === "standby") fields.push(view.stage, view.sources, view.verifiedMS, view.exhausted);
    else fields.push(view.seeds, view.eligibleSeeds, view.quarantined, view.deferred, view.last?.outcome, view.last?.responder,
      view.last?.directory, view.last?.lookups, view.last?.queries, view.last?.completedMS);
    verify(createHash("sha256").update(fields.join("\n")).digest("hex") ===
      process.env.BUNKER_TEST_AVAILABILITY_EXPECTED, "Desktop availability differs from CLI");
    await js('document.querySelector("#launch-tab").click(); true');
    await until(() => js('!!document.querySelector("#view-reader")'), "Missing launch views");
    await js(`document.querySelector("#view-${mode}").click(); true`);
    const label = mode === "standby" ? "Route published" : "Answered";
    const shown = () => js(`document.querySelector("#replica-result")?.textContent === "${label}" &&
      document.querySelector("#eligible-members")?.textContent === ${JSON.stringify(view.handoverMS ? "B · C · D" : "A · B · C")} &&
      ${view.quarantined === "B" ? 'document.querySelector(".reader-routes")?.textContent.includes("Quarantined B")' : "true"}`);
    await until(shown, "Missing availability state");
    if (capture) await capture(window, result.status, until, false, [view.release, view.activation]);
    const monitor = require("electron").powerMonitor;
    monitor.emit("suspend");
    await until(() => js('!document.querySelector("#replica-report")'), "Old evidence after suspend");
    monitor.emit("resume");
    await until(shown, "No availability after resume");
    window.setContentSize(520, 540);
    await until(() => js('innerWidth <= 520 && !!document.querySelector("#replica-result") && document.documentElement.scrollWidth <= innerWidth'),
      "Availability overflow at minimum width");
    verify(!prompts.length, "Unexpected lifecycle confirmation");
    return;
  }
  const reserved = mode === "provider" || mode === "launch" ? 2 : 0;
  verify(result.status.reservedSlots === reserved, "Unexpected provider slots");
  verify(
    (await js('[...document.querySelectorAll("dt")].find(label => label.innerText === "Reserved slots")?.nextElementSibling?.innerText')) === String(reserved) &&
      item("node-status").label.includes(`${reserved} reserved slots`),
    "Missing reservation count",
  );
  if (mode === "launch") {
    const view = await js("window.bunker.getLaunch()");
    const state = process.env.BUNKER_TEST_LAUNCH_STATE;
    verify(
      view.ok && view.state === state && view.profile === result.status.profile &&
        view.generation === result.status.generation && !phases,
      "No paired desktop launch",
    );
    const ids = [view.deployment, view.plan, view.release, view.selection, view.activation, view.approval];
    // Keep the six public identifiers separate for capture redaction.
    // Include all three handover fields in the independent CLI comparison.
    const schedule = view.schedule;
    const projection = schedule
      ? [...ids, schedule.handoverMS, schedule.scheduleExpiresMS, schedule.clockErrorMS]
      : ids;
    verify(
      createHash("sha256").update(projection.join("\n")).digest("hex") === process.env.BUNKER_TEST_LAUNCH_EXPECTED,
      "Desktop launch differs from CLI",
    );
    const deadline = Number(process.env.BUNKER_TEST_LAUNCH_DEADLINE);
    if (deadline) {
      verify(view.ready === 3 && view.retained === 2 && view.validUntilMS === deadline,
        "Launch counts or expiry differ from CLI");
    } else {
      verify(view.ready === 0 && view.retained === 0 && view.validUntilMS === undefined,
        "Stale counts after requester restart");
    }
    await js('document.querySelector("#launch-tab").click(); true');
    const shown = async () => (await js('document.querySelector("#launch-state")?.textContent.toLowerCase()')) === state;
    await until(shown, "Missing launch state");
    const checkSchedule = async () => {
      const actual = await js(`(() => {
        const group = document.querySelector("#launch-schedule");
        if (!group) return null;
        return [
          group.querySelector("h2")?.textContent,
          ...Array.from(group.querySelectorAll("time"), el => el.dateTime),
          group.querySelector("dl div:last-child dd")?.textContent,
          group.textContent.includes("no evidence of standby readiness"),
          document.querySelector("#launch-evidence h2")?.textContent,
        ];
      })()`);
      const expected = schedule
        ? [
            state === "committed" ? "Approved handover" : "Proposed handover",
            new Date(Number(schedule.handoverMS)).toISOString(),
            new Date(Number(schedule.scheduleExpiresMS)).toISOString(),
            `±${schedule.clockErrorMS} ms`,
            true,
            "Initial provider evidence",
          ]
        : null;
      verify(JSON.stringify(actual) === JSON.stringify(expected), "Desktop launch differs from CLI");
    };
    await checkSchedule();
    // The full check requires real foreground input. An explicitly
    // requested visual review does not interact with the keyboard.
    if (process.env.BUNKER_TEST_LAUNCH_VISUAL !== "1") {
      // Use real keyboard input and observe the busy transition. A click alone
      // wouldn't catch Chromium dropping focus from a disabled button.
      await until(() => window.isVisible(), "Launch window hidden");
      const { powerMonitor } = require("electron");
      verify(powerMonitor.getSystemIdleState(60) !== "locked", "Launch keyboard session locked");
      app.focus();
      window.focus();
      await until(() => window.isFocused(), "Launch window has no focus");
      page.focus();
      await until(() => page.isFocused(), "Launch content has no focus");
      await js(`(() => {
        const button = document.querySelector("#refresh-launch");
        button.focus();
        const observer = new MutationObserver(changes => {
          if (changes.some(change => change.oldValue === "false")) {
            button.dataset.pendingObserved = "yes";
            observer.disconnect();
          }
        });
        observer.observe(button, {
          attributes: true, attributeOldValue: true, attributeFilter: ["aria-busy"]
        });
        return true;
      })()`);
      await until(() => js('document.hasFocus() && document.activeElement === document.querySelector("#refresh-launch") && document.querySelector("#refresh-launch").getAttribute("aria-busy") === "false"'), "Refresh control has no focus");
      page.sendInputEvent({ type: "keyDown", keyCode: "Space" });
      page.sendInputEvent({ type: "keyUp", keyCode: "Space" });
      await until(() => js('document.querySelector("#refresh-launch")?.dataset.pendingObserved === "yes"'), "Keyboard refresh did not start");
      await until(async () => await shown() && await js(`(() => {
        const button = document.querySelector("#refresh-launch");
        return button.dataset.pendingObserved === "yes" && document.activeElement === button &&
          button.getAttribute("aria-busy") === "false";
      })()`), "Keyboard refresh failed");
    }
    if (deadline) {
      const counts = await js('[...document.querySelectorAll("#launch-evidence dd")].map(el=>parseInt(el.textContent))');
      verify(counts.length === 2 && counts[0] === 3 && counts[1] === 2, "Missing fresh rendered counts");
    }
    if (capture) await capture(window, result.status, until, false, ids.filter(Boolean));
    if (deadline) {
      await until(
        () => js('document.querySelector("#launch-evidence strong")?.textContent.includes("No current evidence")'),
        "Expired evidence persisted", 550,
      );
      verify(Date.now() >= deadline && await shown(), "Early expiry or lost decision");
      const expired = await js("window.bunker.getLaunch()");
      verify(
        expired.ok && expired.state === state && expired.ready === 0 && expired.retained === 0 &&
          expired.validUntilMS === undefined && expired.approval === view.approval &&
          JSON.stringify(expired.schedule) === JSON.stringify(schedule), "Expired claims returned",
      );
      await checkSchedule();
    }
    // A reconnect may complete before the renderer polls status. The prior
    // decision must still be discarded, then recovered via a new read.
    await js('document.querySelector("#launch-state").dataset.oldSession = "yes"; true');
    choose("node-reconnect");
    await until(async () => await shown() && await js('!document.querySelector("#launch-state")?.dataset.oldSession'),
      "Launch did not recover after reconnect");
    await checkSchedule();
    const fresh = await js("window.bunker.getStatus()");
    verify(fresh.status?.generation === view.generation, "Reconnect replaced daemon");
    window.setContentSize(520, 540);
    await until(() => js(`(() => {
      const el = document.querySelector("#launch-identifiers");
      return innerWidth <= 520 && el && document.documentElement.scrollWidth <= innerWidth &&
        Array.from(el.querySelectorAll("code")).every(node => node.getBoundingClientRect().right <= innerWidth);
    })()`), "Launch view overflow at minimum width");
    verify(!prompts.length, "Unexpected launch confirmation");
    return;
  }
  if (mode === "provider") {
    verify(!phases && result.status.state === "ready" && result.status.activeJobs === 0, "Provider busy");
    verify(
      (await js('[...document.querySelectorAll("dt")].find(label => label.innerText === "Active jobs")?.nextElementSibling?.innerText')) === "0" &&
        item("node-status").label === "Node ready · 0 jobs · 2 reserved slots",
      "Provider activity totals disagree",
    );
    if (capture) await capture(window, result.status, until);
    verify(!prompts.length, "Unexpected lifecycle confirmation");
    return;
  }
  if (mode === "peers") {
    const { profile, generation, cursor } = result.status;
    verify(phases && /^[a-f0-9]{64}$/.test(profile), "Invalid profile");
    verify(/^[1-9][0-9]*$/.test(generation) && /^[0-9]+$/.test(cursor), "Invalid generation");
    const rendered = () =>
      js(
        '[...document.querySelectorAll("dt")].find(label => label.innerText === "Peers")?.nextElementSibling?.innerText',
      );
    verify(result.status.connectedPeers === 0 && (await rendered()) === "0", "Initial peer count");
    await step(`attached-${profile}-${generation}-${cursor}`, "joined");
    await until(async () => (await rendered()) === "1", "No visible peer connection");
    const next = await js("window.bunker.getStatus()");
    verify(
      next.state === "online" &&
        next.status.profile === profile &&
        next.status.generation === generation &&
        next.status.state === "ready" &&
        next.status.activeJobs === 0 &&
        next.status.reservedSlots === 0 &&
        next.status.capabilities === 15 &&
        next.status.connectedPeers === 1 &&
        BigInt(next.status.cursor) > BigInt(cursor),
      "Desktop peer snapshot disagreed with the rendered connection",
    );
    if (capture) await capture(window, next.status, until);
    await step(`visible-${next.status.cursor}`, "quit");
    verify(!prompts.length, "Unexpected lifecycle confirmation");
    return;
  }
  if (mode === "plan") {
    await checkPlan(js, window, result.status);
    verify(!prompts.length, "Unexpected lifecycle confirmation");
    return;
  }
  if (mode === "paper") {
    const { profile, generation, state } = result.status;
    verify(phases && state === "ready" && result.status.activeJobs === 0, "Paper node unavailable");
    verify(/^[a-f0-9]{64}$/.test(profile) && /^[1-9][0-9]*$/.test(generation), "Invalid node identity");
    await step(`attached-${profile}-${generation}`, "query-finished");
    const after = await js("window.bunker.getStatus()");
    verify(
      after.state === "online" && after.status.profile === profile &&
        after.status.generation === generation && after.status.state === "ready",
      "Desktop lost its daemon during the CLI query",
    );
    verify(!prompts.length, "Unexpected lifecycle confirmation");
    return;
  }
  if (mode === "control") {
    verify(!item("node-stop").enabled, "Stop allowed before drain");
    choose("node-drain");
    await until(() => item("node-drain").enabled, "Confirmation cancel ignored");
    verify(
      (await js("window.bunker.getStatus()")).status.state === "ready",
      "Cancelled drain applied",
    );
    choose("node-drain");
    await until(() => item("node-stop").enabled, "Drain did not finish");
    const drained = await js("window.bunker.getStatus()");
    verify(drained.status.state === "draining", "Draining state unavailable");
    if (capture) await capture(window, drained.status, until);
    await checkDrainingPreview(js);
    choose("node-stop");
    await until(() => item("node-status").label === "Disconnected", "Stop did not disconnect");
    verify(prompts.join() === "Drain node,Drain node,Stop node", "Missing confirmations");
    verify(!alerts.includes("unconfirmed"), "Lifecycle action unconfirmed");
    if (Notification.isSupported())
      verify(
        alerts.some((text) => text.includes("draining")),
        "Missing notification",
      );
    return;
  }
  if (capture) await capture(window, result.status, until);
  if (mode === "close" && !phases) await checkPlan(js, window, result.status);
  if (mode === "close" && !phases) {
    await js('document.querySelector("#launch-tab").click(); true');
    await until(()=>js('document.querySelector("#launch-error")?.innerText.includes("--desktop-launch")'),"Missing launch consent guidance");
    await js('document.querySelector("#settings-tab").click(); document.querySelector("#overview-tab").click(); true');
  }
  verify(await js('window.open("bunker-app://desktop/index.html") === null'), "Unexpected popup");
  await js('location.href = "bunker-app://desktop/other.html"; true');
  await sleep(80);
  verify(
    page.getURL() === "bunker-app://desktop/index.html" &&
      BrowserWindow.getAllWindows().length === 1,
    "Navigation allowed",
  );
  await js('location.hash = "changed"; true');
  await sleep(80);
  verify(
    await js("window.bunker.getStatus().then(() => false, () => true)"),
    "Changed sender URL allowed",
  );
  verify(
    await js('window.bunker.previewPlan("api: moltbunker/v1alpha1").then(r => !r.ok && r.error !== "invalid", () => true)'),
    "Changed sender could preview a manifest",
  );
  verify(await js('window.bunker.getLaunch().then(r=>!r.ok && r.error==="denied",()=>true)'),"Changed sender could inspect a launch");
  await step("request-1", "allow-1");
  window.close();
  await until(() => !BrowserWindow.getAllWindows().length, "Window close failed");
  await step("observed-1", "complete-1");
  const opened = await reopen(result.status);
  await step("request-2", "allow-2");
  opened.webContents.forcefullyCrashRenderer();
  await until(() => !BrowserWindow.getAllWindows().length, "Crashed renderer did not close");
  await step("observed-2", "complete-2");
  const restored = await reopen(result.status);
  choose("node-reconnect");
  await until(() => item("node-drain").enabled, "Manual reconnect failed");
  verify(
    (await restored.webContents.executeJavaScript("window.bunker.getStatus()")).status
      .generation === result.status.generation,
    "Reconnect replaced daemon",
  );
  verify(!prompts.length, "Implicit lifecycle action");
  await step("request-3", "allow-3");
}

app.once("browser-window-created", (_event, window) => {
  window.webContents.once("did-finish-load", () => {
    check(window)
      .then(() => {
        process.stdout.write("BUNKER_DESKTOP_OK\n");
        choose("node-quit");
      })
      .catch((error) => {
        process.stderr.write(`DESKTOP_CHECK: ${error.message.slice(0, 100)}\n`);
        app.exit(1);
      });
  });
});
require("./.vite/build/main.cjs");
