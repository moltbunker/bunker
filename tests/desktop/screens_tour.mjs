// Opens the renderer screens and sheets of the packaged Mac app and checks each one
// the same way: its heading, no renderer error, no sample value from the
// drawings, a reason on every disabled control, at most one filled red
// button, Escape and focus for sheets, and that every enabled button does
// something a person can see. One picture per screen, 1280 by 800.
// See screens_tour.py, which prepares the folders and the agent and runs
// the three parts:
//
//   node screens_tour.mjs --main BUNDLE PROFILE AGENT NAME SHOTS
//   node screens_tour.mjs --first BUNDLE WORK SHOTS
//   Electron screens_tour.mjs --host        (the pinned Electron test host)
//
// --main and --first drive the packaged app over a private test pipe.
// --host loads the packaged code in the test host, which answers the folder
// chooser with a test build and reads the application menu. Only the exact
// public Shift message gets a test approval. Python checks the signer separately
// and can run the signed fleet fixture to capture the alive screen.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, openSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const SOON = "Not switched on yet";
const RED = "rgb(224, 30, 38)";
// Screen order for the desktop tour. Each picture is
// named after its place here. Ask and provider limits are extra checks.
const ORDER = [
  "splash", "welcome", "quick", "kit", "kitcheck", "restore", "home", "off", "agents", "deploy", "build", "site",
  "github", "reserve", "sign", "key", "born", "agent", "talk", "web", "name", "storage", "unlock", "connect",
  "models", "secret", "versions", "snapshots", "inbox", "rights", "helper", "extend", "network", "share", "port",
  "tor", "provide", "staking", "stake", "wallet", "receive", "settings", "webhook", "menubar",
];
const pictures = [...ORDER, "ask", "limits"];
const picture = (id, suffix = "") => `${String(pictures.indexOf(id) + 1).padStart(2, "0")}-${id}${suffix}.png`;

// Sample values must never reach the running app.
const KIT = ["raccoon", "midnight", "copper", "tunnel", "signal", "orbit", "lantern", "theorem", "harbor", "ember",
  "quartz", "willow"];
const SAMPLES = [
  "P=NP", "Fusion", "Prover agent", "Protein agent", "Prime Hunter", "Prime Gaps", "Dark Matter", "Alien Signal",
  "northlight", "harbor-mini", "attic-m2", "studio-mac", "moltbunker.eth", "8,412,500", "8412500", "437,500",
  "0x7a3f", "Safari on iPhone", "sample-only", "Paper archive key", "bunker://p-np", "open-theorems", "nw7q2k",
  "Escaped in 11 s", "Attacked 17:20", "31 ms", "112 ms", "84 ms", "212 MB", "98 MB", "94 MB", "Europe",
  "Americas", "Asia Pacific", "9 clones, 4 nodes", "Built by Claude Code", "6 minutes ago", "6 days left",
  "5 hours left",
];
const PATTERNS = [
  ["an .onion address", "[a-z2-7]{3,}(…|\\.\\.\\.)?[a-z2-7]*\\.onion\\b", "i"],
  ["a kit word", `\\b(${KIT.join("|")})\\b`, "i"],
  ["a large amount", "\\b\\d{1,3}(,\\d{3}){2,}\\b", ""],
];
// Buttons the tour never presses: each asks in a native window that only a
// person answers, or opens the folder chooser.
const PRIVATE = "[data-bunker-private], [data-bunker-purchase], [data-bunker-kit-purchase], [data-bunker-node]";
const NEVER = [
  [PRIVATE, "requires a private owner, node or payment decision"],
  ["[data-bunker-open], [data-bunker-setup=source]", "opens the file chooser"],
  ["#wasm-stop, #wasm-start, #wasm-remove, [id^=wasm-restart-], [data-bunker-fleet]", "asks in a native window"],
  ["#wasm-activate, #wasm-release, #wasm-new-owner, #wasm-open-owner", "asks in the owner window"],
  ["#wasm-inspect, #wasm-bring, [data-bunker-setup=inspect], [data-bunker-setup=site-pack]", "opens the folder chooser"],
  ["[data-bunker-ask]", "checked with a public message in the test host"],
  ["#agent-compile, #agent-open, #agent-test, #agent-review, #agent-cancel", "the editor's own run, see wasm_setup.py"],
  ["#wasm-refresh", "reads the agent list again"],
];

// Runs in the window. Everything the checks read comes from here.
function pageLib(soon, red, samples, patterns, never, privateControls) {
  if (window.__tour) return true;
  const norm = (s) => (s ?? "").replace(/\s+/g, " ").trim();
  const drawn = (el) => !!el && el.isConnected && el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
  const vis = (el) => drawn(el) && el.getClientRects().length > 0;
  const dialog = () => [...document.querySelectorAll("[role=dialog]")].filter(vis).at(-1);
  const cover = () => [...document.querySelectorAll(".v2.screen.full")].filter(vis).at(-1);
  const under = () => cover() ?? document.querySelector(".workspace") ?? document.body;
  const area = () => dialog() ?? under();
  const describe = (el) => {
    if (!el?.tagName) return "nothing";
    const cls = typeof el.className === "string" ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 3) : [];
    const text = norm(el.getAttribute("aria-label") || el.textContent).slice(0, 40);
    return `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""}${cls.map((c) => `.${c}`).join("")}${text ? ` "${text}"` : ""}`;
  };
  // What a person reads. spoken: what a screen reader says. Otherwise all
  // that is drawn, with values, placeholders and titles.
  function read(scope, spoken) {
    const out = [];
    const walk = (node) => {
      if (node.nodeType === 3) return void out.push(node.data);
      if (node.nodeType !== 1) return;
      if (getComputedStyle(node).display !== "contents" && !drawn(node)) return;
      if (spoken && node.getAttribute("aria-hidden") === "true") return;
      for (const name of spoken ? ["aria-label"] : ["aria-label", "title", "placeholder", "alt"]) {
        const value = node.getAttribute(name);
        if (value) out.push(` ${value} `);
      }
      if (!spoken && /^(INPUT|TEXTAREA)$/.test(node.tagName) && node.type !== "password" && node.value) {
        out.push(` ${node.value} `);
      }
      node.childNodes.forEach(walk);
    };
    walk(scope);
    return norm(out.join(" "));
  }
  const label = (el) => norm(el.getAttribute("aria-label") ||
    (/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)
      ? (el.labels?.[0] ? read(el.labels[0], true) : el.placeholder || el.name || "")
      : read(el, true)) || el.title || el.id || describe(el));
  const enabled = (el) => !el.disabled && el.getAttribute("aria-disabled") !== "true";
  const pressable = (scope) => [...scope.querySelectorAll("button, summary")].filter((el) => vis(el) && enabled(el));
  function find(key) {
    if (key.css) return [...document.querySelectorAll(key.css)].find((el) => vis(el) && enabled(el));
    const scope = key.scope ? document.querySelector(key.scope) : area();
    return scope && pressable(scope).filter((el) => label(el) === key.text)[key.nth ?? 0];
  }
  const tour = {
    heading() {
      const d = dialog();
      if (d) return read(d.querySelector("h2") ?? d, true);
      const h = [...under().querySelectorAll("h1")].find(vis);
      return h ? read(h, true) : "";
    },
    dialog: () => dialog()?.getAttribute("aria-label") ?? "",
    read: (css, spoken = true) => {
      const el = [...document.querySelectorAll(css)].find(vis);
      return el ? read(el, spoken) : "";
    },
    samples() {
      const text = read(document.body, false);
      const hits = samples.filter((s) => text.includes(s));
      for (const [name, source, flags] of patterns) {
        const m = text.match(new RegExp(source, flags));
        if (m) hits.push(`${name} "${m[0]}"`);
      }
      return hits;
    },
    // The controls in a scope: the open sheet (or the screen), or the screen under the sheet.
    controls(which) {
      const d = dialog();
      const scope = which === "under" ? under() : area();
      return [...scope.querySelectorAll("button, input, select, textarea")]
        .filter((el) => vis(el) && !(which === "under" && d && d.contains(el)))
        .map((el) => ({
          label: label(el), id: el.id, tag: el.tagName.toLowerCase(),
          disabled: !enabled(el), title: el.getAttribute("title") ?? "",
          go: el.matches(".btn.go, .primary"),
          red: el.tagName === "BUTTON" && getComputedStyle(el).backgroundColor === red,
          marked: el.hasAttribute("aria-pressed") || el.hasAttribute("aria-current"),
        }));
    },
    notes(which) {
      const d = dialog();
      const scope = which === "under" ? under() : area();
      return [...scope.querySelectorAll("[data-not-yet]")].filter((el) => vis(el) && !(which === "under" && d?.contains(el))).length;
    },
    // The buttons a person could press on this screen, outside the menu.
    buttons() {
      const seen = new Map();
      // The side menu is checked on its own; asides in a screen are pressed like the rest.
      return pressable(area()).filter((el) => !el.closest("aside.side")).map((el) => {
        const text = label(el);
        const nth = seen.get(text) ?? 0;
        seen.set(text, nth + 1);
        return {
          key: { text, nth }, label: text, id: el.id,
          never: never.find(([css]) => el.matches(css))?.[1] ?? "",
          tab: el.hasAttribute("data-tab"),
          selected: el.getAttribute("aria-pressed") === "true" || el.getAttribute("aria-current") === "page",
          events: !!el.closest(".events"),
        };
      });
    },
    // Where a real click lands on a control, and whether the control is on top there.
    aim(key, focus) {
      const el = find(key);
      if (!el) return { found: false };
      if (el.matches(privateControls)) throw new Error("Cannot drive a private owner or payment decision");
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
      const r = el.getBoundingClientRect();
      const x = Math.round(Math.min(Math.max(r.x + r.width / 2, 1), innerWidth - 2));
      const y = Math.round(Math.min(Math.max(r.y + r.height / 2, 1), innerHeight - 2));
      const top = document.elementFromPoint(x, y);
      tour.target = el;
      if (focus) {
        el.focus();
        tour.opener = el;
      }
      return { found: true, x, y, hit: el === top || el.contains(top), top: describe(top), label: label(el) };
    },
    // A click from the script, for the way between screens.
    tap(key) {
      const el = find(key);
      if (!el || el.matches(privateControls)) return false;
      el.click();
      return true;
    },
    // Whether focus went back to the control that opened the last sheet.
    returned() {
      const now = document.activeElement;
      if (tour.opener && now === tour.opener) return "";
      return `focus went to ${describe(now)}, not back to ${describe(tour.opener)}${tour.opener?.isConnected ? "" : " (no longer there)"}`;
    },
    inside: () => !!dialog() && dialog().contains(document.activeElement),
    blur: () => (document.activeElement?.blur?.(), true),
    fingerprint() {
      const pick = (css, f) => [...document.querySelectorAll(css)].filter(vis).map(f);
      return JSON.stringify({
        screens: pick("[data-screen]", (e) => e.dataset.screen),
        heading: tour.heading(),
        dialog: tour.dialog(),
        page: document.querySelector("aside [aria-current=page]")?.dataset.page ?? "",
        current: pick("[aria-current]", (e) => `${norm(e.textContent)}:${e.getAttribute("aria-current")}`),
        pressed: pick("[aria-pressed]", (e) => e.getAttribute("aria-pressed")),
        status: pick("[role=status], [role=alert]", (e) => norm(e.textContent)),
        checks: [...document.querySelectorAll("input[type=checkbox], input[type=radio]")].map((e) => e.checked),
        open: [...document.querySelectorAll("details")].map((e) => e.open),
        copied: window.__tourCopied.length,
      });
    },
    copied: () => window.__tourCopied.at(-1) ?? "",
    // The text right around a button, such as a "Checked 18:58:07" beside Refresh.
    near(key) {
      const el = find(key);
      return el?.parentElement ? norm(el.parentElement.innerText) : "";
    },
    layout() {
      const s = document.scrollingElement;
      const scrollers = [];
      const clipped = [];
      for (const el of document.querySelectorAll("body *")) {
        if (!vis(el)) continue;
        const cs = getComputedStyle(el);
        if (/(auto|scroll)/.test(cs.overflowY) && el.scrollHeight > el.clientHeight + 2) {
          scrollers.push(`${describe(el).slice(0, 50)} ${el.scrollHeight}/${el.clientHeight}`);
        }
        if (/(auto|scroll)/.test(cs.overflowX) && el.scrollWidth > el.clientWidth + 2) {
          scrollers.push(`sideways ${describe(el).slice(0, 50)} ${el.scrollWidth}/${el.clientWidth}`);
        }
        // Text kept for screen readers only is cut off on purpose.
        const spoken = el.clientWidth <= 1 || el.clientHeight <= 1 || /rect\(0/.test(cs.clip) || cs.clipPath === "inset(50%)";
        if (!el.children.length && norm(el.textContent) && el.clientWidth > 0 && !spoken &&
            el.scrollWidth > el.clientWidth + 1 && cs.overflowX !== "visible") {
          clipped.push(describe(el).slice(0, 70));
        }
      }
      return { width: s.scrollWidth, height: s.scrollHeight, innerWidth, innerHeight, scrollers, clipped };
    },
    // Where the agents page is, so the tour can get back to its list.
    agents() {
      if (dialog()) return "sheet";
      if (vis(document.querySelector("#wasm-back"))) return "agent";
      if (vis(document.querySelector("#wasm-way"))) return "way";
      // The editor's heading is the name being typed, and the two steps
      // after it carry the agent's name.
      if (vis(document.querySelector("#wasm-builder"))) return "editor";
      const title = norm(document.querySelector("#wasm-title")?.textContent);
      if (/^Reserve runtime for \S/.test(title)) return "reserve";
      if (/^Bring \S.* to life\?$/.test(title)) return "sign";
      return { "Your agents": "list", "Deploy your agent": "ways" }[title] ?? `other "${title}"`;
    },
  };
  // Copy buttons use the copy command. Record what they copy instead, so the
  // tour never writes the Mac's pasteboard.
  window.__tourCopied = [];
  const command = document.execCommand.bind(document);
  document.execCommand = (name, ...rest) => {
    if (name !== "copy") return command(name, ...rest);
    window.__tourCopied.push(document.activeElement?.value ?? String(getSelection()));
    return true;
  };
  window.__tour = tour;
  return true;
}
const LIB = `(${pageLib})(${[SOON, RED, SAMPLES, PATTERNS, NEVER, PRIVATE].map((v) => JSON.stringify(v)).join(", ")})`;

// The checks, with whatever drives the window: { js, click, key, shot }.
function tourOf(drive, shots) {
  const results = [];
  const errors = [];
  let current = { id: "start", defects: [], notes: [], disabled: [], pressed: [] };
  results.push(current);
  const begin = (id) => {
    current = { id, file: "", opened: false, heading: "", defects: [], notes: [], disabled: [], pressed: [] };
    results.push(current);
    return current;
  };
  const say = (kind, text) => {
    const list = current[kind];
    if (!list.includes(text)) list.push(text);
  };
  const js = (expression) => drive.js(expression);
  async function until(label, check, timeout = 12000) {
    for (const end = Date.now() + timeout; ;) {
      if (await check()) return;
      if (Date.now() > end) throw new Error(`never saw ${label}`);
      await sleep(100);
    }
  }
  async function heading(want, timeout = 12000) {
    let got = "";
    try {
      await until(want, async () => {
        got = await js("__tour.heading()");
        return want instanceof RegExp ? want.test(got) : got === want;
      }, timeout);
    } catch {
      throw new Error(`heading "${got}" where "${want}" was expected`);
    }
    return got;
  }
  const key = (k) => (typeof k === "string" ? { css: k } : k);
  // A real click where a person would click. A control under something
  // else is a defect, and the tour clicks it from the script to go on.
  async function press(k, { focus = false } = {}) {
    // The host queues mouse-up. Wait for the next control to be rendered
    // and enabled without sending a second click or bypassing hit testing.
    let at;
    await until(`an enabled control ${JSON.stringify(k)}`, async () => {
      at = await js(`__tour.aim(${JSON.stringify(key(k))}, ${focus})`);
      return at.found;
    }, 3500);
    if (!at.hit) {
      say("defects", `"${at.label}" can't be clicked: ${at.top} is on top of it`);
      await js("__tour.target.click(), true");
    } else {
      await drive.click(at.x, at.y);
    }
    return at;
  }
  // A click from the script, for the way between screens.
  async function tap(k) {
    if (!(await js(`__tour.tap(${JSON.stringify(key(k))})`))) throw new Error(`no ${JSON.stringify(k)}`);
  }
  const text = (label, scope) => ({ text: label, nth: 0, scope });

  async function inspect(sheet) {
    for (const which of sheet ? ["area", "under"] : ["area"]) {
      const where = which === "under" ? " under the sheet" : sheet ? " in the sheet" : "";
      const controls = await js(`__tour.controls(${JSON.stringify(which)})`);
      const go = controls.filter((c) => c.go);
      if (go.length > 1) say("defects", `${go.length} filled red buttons${where}: ${go.map((c) => c.label).join(", ")}`);
      const red = controls.filter((c) => c.red && !c.go && !c.marked);
      if (red.length) say("notes", `drawn red without .btn.go or .primary${where}: ${red.map((c) => c.label).join(", ")}`);
      for (const c of controls.filter((c) => c.disabled && c.title !== SOON)) {
        say("disabled", `${c.tag}${c.id ? `#${c.id}` : ""} "${c.label}"${c.title ? ` (title "${c.title}")` : ""}${where}`);
      }
      const notes = await js(`__tour.notes(${JSON.stringify(which)})`);
      if (notes > 1) say("defects", `${notes} "not switched on yet" notes${where}`);
    }
    const samples = await js("__tour.samples()");
    if (samples.length) say("defects", `sample values from the drawings: ${samples.join(", ")}`);
    const layout = await js("__tour.layout()");
    if (layout.width > layout.innerWidth) say("defects", `wider than the window: ${layout.width} > ${layout.innerWidth}`);
    // Every drawing fits the 1280x800 window. The window itself scrolls when a page doesn't.
    // The sign step's list may scroll, but only while both of its footer buttons
    // are whole and on top inside the window at the top of the page.
    if (layout.height > layout.innerHeight + 2) {
      const foot = current.id === "sign" ? await js(`(() => {
        window.scrollTo(0, 0);
        return ["#wasm-not-now", "#wasm-release"].map((css) => {
          const el = document.querySelector(css);
          if (!el) return \`\${css} missing\`;
          const r = el.getBoundingClientRect();
          if (r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth || !r.width || !r.height) {
            return \`\${css} at \${Math.round(r.left)},\${Math.round(r.top)}-\${Math.round(r.right)},\${Math.round(r.bottom)}\`;
          }
          const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          return el.contains(top) ? "" : \`\${css} is under something else\`;
        }).filter(Boolean);
      })()`) : null;
      if (foot && !foot.length) {
        say("pressed", `${layout.height} px tall, and both footer buttons are in view at the top of the page`);
      } else {
        say("defects", `taller than the window, so the page scrolls: ${layout.height} of ${layout.innerHeight} px` +
          (foot ? `, and the footer is not in view: ${foot.join("; ")}` : ""));
      }
    }
    if (layout.innerWidth !== 1280 || layout.innerHeight !== 800) {
      say("notes", `window ${layout.innerWidth}x${layout.innerHeight}`);
    }
    if (layout.scrollers.length) say("notes", `scrolls: ${layout.scrollers.join("; ")}`);
    if (layout.clipped.length) say("notes", `text cut off: ${layout.clipped.join("; ")}`);
  }

  // A sheet takes focus, closes with Escape and gives focus back to what opened it.
  async function escape(open, want) {
    if (!(await js("__tour.inside()"))) say("defects", "focus did not move into the sheet");
    await drive.key("Escape");
    try {
      await until("the sheet closed", async () => !(await js("__tour.dialog()")), 3000);
    } catch {
      say("defects", "Escape did not close the sheet");
      return;
    }
    const lost = await js("__tour.returned()");
    if (lost) say("defects", `after Escape the ${lost}`);
    else say("pressed", "Escape: closes, focus back on its button");
    await open();
    await heading(want);
  }

  function change(before, after, copied) {
    const a = JSON.parse(before);
    const b = JSON.parse(after);
    if (a.dialog !== b.dialog) return b.dialog ? `opens "${b.dialog}"` : "closes the sheet";
    if (a.heading !== b.heading) return `goes to "${b.heading}"`;
    if (a.copied !== b.copied) return `copies "${copied}"`;
    return `changes ${Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).join(", ")}`;
  }

  // Presses each enabled button, then comes back for the next one.
  async function pressAll(open, want, only) {
    let events = 0;
    for (const b of await js("__tour.buttons()")) {
      if (b.tab || (only && !only(b)) || (b.events && ++events > 2)) continue;
      if (b.never) {
        say("pressed", `not pressed "${b.label}": ${b.never}`);
        continue;
      }
      if (b.selected) {
        say("pressed", `not pressed "${b.label}": already selected`);
        continue;
      }
      const before = await js("__tour.fingerprint()");
      const beside = await js(`__tour.near(${JSON.stringify(b.key)})`);
      const at = await js(`__tour.aim(${JSON.stringify(b.key)}, false)`);
      if (!at.found) {
        say("notes", `"${b.label}" went away before it was pressed`);
        continue;
      }
      if (!at.hit) {
        say("defects", `"${at.label}" can't be clicked: ${at.top} is on top of it`);
        await js("__tour.target.click(), true");
      } else {
        await drive.click(at.x, at.y);
      }
      await sleep(600);
      const after = await js("__tour.fingerprint()");
      if (after === before) {
        // Only the words beside the button changed, such as when something was last checked.
        const besideNow = await js(`__tour.near(${JSON.stringify(b.key)})`);
        // Words that keep changing by themselves, like a clock, don't count.
        const steady = beside && besideNow && besideNow !== beside &&
          await sleep(1100).then(() => js(`__tour.near(${JSON.stringify(b.key)})`)) === besideNow;
        if (steady) {
          say("pressed", `"${b.label}" changes the words beside it to "${besideNow.slice(0, 80)}"`);
          continue;
        }
        // A hidden or unfocused window may skip work a person would see.
        const seen = await js("`${document.visibilityState}, ${document.hasFocus() ? 'focused' : 'not focused'}`");
        say("defects", `enabled button "${b.label}" does nothing a person can see (window ${seen})`);
        continue;
      }
      say("pressed", `"${b.label}" ${change(before, after, await js("__tour.copied()"))}`);
      const [was, now] = [JSON.parse(before), JSON.parse(after)];
      const same = was.dialog === now.dialog && JSON.stringify(was.screens) === JSON.stringify(now.screens) &&
        was.page === now.page;
      // Still on the same screen: nothing to come back to.
      if (same && was.heading === now.heading) continue;
      // A switch on the screen that changes its heading: pressed again, it goes back.
      if (same && at.hit) {
        await drive.click(at.x, at.y);
        await sleep(600);
        if ((await js("__tour.fingerprint()")) === before) {
          say("pressed", `pressing "${b.label}" again goes back to "${was.heading}"`);
          continue;
        }
      }
      try {
        await open();
        await heading(want);
        await sleep(300);
      } catch (error) {
        say("defects", `couldn't come back after "${b.label}": ${error.message}`);
        return;
      }
    }
  }

  // Opens a screen, checks it, takes its picture and presses its buttons.
  async function visit(id, { open, want, sheet = false, suffix = "", exercise = true, only, then }) {
    const result = begin(id);
    const started = errors.length;
    try {
      await open();
      result.heading = await heading(want);
      result.opened = true;
      await sleep(950);
      await inspect(sheet);
      if (!sheet) await js("__tour.blur()");
      await drive.click(1279, 2, false);
      result.file = picture(id, suffix);
      await drive.shot(join(shots, result.file));
      if (sheet) await escape(open, want);
      if (exercise) await pressAll(open, want, only);
      if (then) await then();
    } catch (error) {
      say("defects", `stopped: ${error.message.split("\n")[0]}`);
    }
    for (const e of errors.slice(started)) say("defects", `renderer: ${e}`);
    return result;
  }

  // The splash covers the window until the daemon's first answer. suffix
  // null measures it without keeping a picture.
  async function splash(suffix, next) {
    const result = begin("splash");
    const started = errors.length;
    let shot;
    let label = "";
    for (const end = Date.now() + 15000; Date.now() < end;) {
      const state = await js(`(() => { const s = document.querySelector(".splash");
        if (s) return "splash " + (s.getAttribute("aria-label") ?? "") + " " + s.textContent;
        return document.querySelector("#home-title, [data-screen=welcome], #wasm-title") ? "past" : "wait"; })()`)
        .catch(() => "wait");
      if (state === "past") break;
      if (state.startsWith("splash ")) {
        result.opened = true;
        label = state.slice(7);
        if (suffix !== null) {
          shot = await drive.picture();
          // Kept only if the splash was still there once the picture was taken.
          if (!(await js('!!document.querySelector(".splash")'))) shot = undefined;
        }
        break;
      }
      await sleep(15);
    }
    try {
      await until("the splash leave", async () => !(await js('!!document.querySelector(".splash")')), 15000);
    } catch {
      say("defects", "the splash stayed after 15 s");
    }
    const timing = await js("window.__splash ?? null");
    if (timing?.seen && timing.gone) {
      const ms = Math.round(timing.gone - timing.seen);
      // Its head wakes at 1.5 s, the name rises by 2.8 s and the tagline by 3.1 s.
      if (ms < 2800) say("defects", `the splash shows for ${ms} ms: its head, name and tagline come at 1.5–3.1 s, so a person sees a dark flash`);
      else say("notes", `the splash shows for ${ms} ms`);
    }
    if (!result.opened && !timing?.seen) say("notes", "the splash had gone before the tour could look");
    if (result.opened) {
      if (!label.includes("MoltBunker")) say("defects", `the splash reads "${label}"`);
      if (!label.includes("Where AI agents live forever")) say("defects", `the splash says "${label}"`);
      if (shot) {
        result.file = picture("splash", suffix);
        writeFileSync(join(shots, result.file), shot, { flag: "wx", mode: 0o600 });
      } else if (suffix !== null) say("notes", "the splash left before its picture was taken");
    }
    await js(LIB);
    try {
      await heading(next, 15000);
      say("pressed", `went on to "${next}" by itself`);
    } catch (error) {
      say("defects", error.message);
    }
    for (const e of errors.slice(started)) say("defects", `renderer: ${e}`);
  }

  return { results, errors, begin, say, js, until, heading, press, tap, text, visit, splash, inspect };
}

// Main names a brought build after its folder, as the command line does.
const folderName = (folder) => basename(folder).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "")
  .slice(0, 63).replace(/-+$/, "") || "agent";

// What each screen's heading says. The editor opens on its starter's name,
// and brought is the name of the build that was brought.
function headings(name, brought = "your agent") {
  return {
    welcome: "Autonomous infrastructure for AI agents", quick: "Your built-in wallet. Local tests only.",
    kit: "Back up your keys", kitcheck: "Let’s check it", restore: "Welcome back",
    home: "Encrypted messaging channel", off: "Your daemon is off", agents: "Your agents",
    deploy: "Deploy your agent", ask: "Ask Claude Code or Codex", build: "Uppercase", site: "Deploy a website",
    github: "Deploy from GitHub", reserve: `Reserve runtime for ${brought}`, sign: `Bring ${brought} to life?`,
    agent: `${name} is alive`, extend: `Give ${name} more time`, name: "Choose a name",
    unlock: `Let ${name} open its own data?`, models: `AI models for ${name}`, secret: "Add a secret",
    helper: `Let someone update ${name}`, network: "A single point of failure",
    share: "Share a website from this Mac", port: "What do you want to share?", tor: "Go dark",
    provide: "Lend runtime power. Earn BUNKER.", staking: "No stake yet. Starter is first.", stake: "Go Starter",
    wallet: "Wallet, balance not known", receive: "Add money", settings: "Settings",
    webhook: "Send alerts to a web address", limits: "Provider capacity",
  };
}

// Gets back to the agent list from wherever the agents page is.
async function toList(t, drive) {
  await t.tap('aside [data-page="agents"]');
  for (let i = 0; i < 12; i++) {
    const at = await t.js("__tour.agents()");
    if (at === "list") return;
    if (at === "sheet") await drive.key("Escape");
    else if (at === "agent") await t.tap("#wasm-back");
    else if (at === "way") await t.tap(t.text("Other ways"));
    else if (at === "ways") await t.tap(t.text("Your agents", ".fleet-page .head"));
    else if (at === "editor") await t.tap("#agent-close");
    else if (at === "reserve") await t.tap(t.text("Cancel"));
    else if (at === "sign") await t.tap("#wasm-not-now");
    await sleep(250);
  }
  throw new Error(`stuck on the agents page at ${await t.js("__tour.agents()")}`);
}

// The way to every screen the main window reaches with an agent alive.
function routes(t, drive, agent) {
  const H = headings("");
  const tab = (id) => async () => {
    await t.press(`.fleet-page nav.tabs [data-tab="${id}"]`);
    await t.until(`the ${id} tab`, () => t.js(
      `document.querySelector('.fleet-page nav.tabs [data-tab="${id}"]')?.getAttribute("aria-current") === "page"`), 6000);
  };
  const v2tab = (id) => () => t.press(`.v2.screen nav.tabs [data-tab="${id}"]`);
  const opener = (k) => () => t.press(k, { focus: true });
  const chain = (...steps) => async () => {
    for (const step of steps) await step();
  };
  const nav = (page) => async () => {
    await t.tap(`aside [data-page="${page}"]`);
    if (page === "settings") {
      // An older page of Settings may still be open: its top row leads back.
      await t.js(`(() => { document.querySelector('.workspace nav.tabs #settings-part-tab')?.click(); return true; })()`);
    }
  };
  const list = () => toList(t, drive);
  const deploy = chain(list, () => t.press("#wasm-create"), () => t.heading(H.deploy));
  const agentPage = chain(list, () => t.until("the agent row", () => t.js(
    `!!document.querySelector('.agent[data-agent="${agent}"]')`)), () => t.press(`.agent[data-agent="${agent}"]`),
    // sendInputEvent returns before React commits the selected agent's page.
    () => t.until("the selected agent and its tabs", () => t.js(
      `!!document.querySelector('#wasm-record[data-agent="${agent}"]') &&
        !!document.querySelector('.fleet-page nav.tabs [data-tab="agent"]:enabled')`)));
  const R = {
    home: nav("home"),
    agents: list,
    deploy,
    ask: chain(deploy, opener("#wasm-ask")),
    build: chain(deploy, () => t.press("#wasm-write")),
    site: chain(deploy, () => t.press("#wasm-site")),
    github: chain(deploy, () => t.press("#wasm-github")),
    agent: chain(agentPage, tab("agent")),
  };
  for (const id of ["talk", "web", "storage", "connect", "versions", "snapshots", "inbox", "rights"]) {
    R[id] = chain(agentPage, tab(id));
  }
  Object.assign(R, {
    extend: chain(R.agent, opener("#wasm-extend")),
    name: chain(R.web, opener(t.text("Choose a name"))),
    unlock: chain(R.storage, opener(t.text("Let the agent open it"))),
    models: chain(R.connect, opener(t.text("Change"))),
    secret: chain(R.connect, opener(t.text("Add a secret"))),
    helper: chain(R.rights, opener(t.text("Let someone update it"))),
    network: nav("network"),
  });
  Object.assign(R, {
    share: chain(R.network, v2tab("share")),
    tor: chain(R.network, v2tab("tor")),
    provide: nav("provide"),
    wallet: nav("wallet"),
    settings: nav("settings"),
  });
  Object.assign(R, {
    port: chain(R.share, opener(t.text("Share something else"))),
    staking: chain(R.provide, v2tab("staking")),
    receive: chain(R.wallet, opener(t.text("Add money"))),
    webhook: chain(R.settings, opener(t.text("Set up"))),
    kit: chain(R.settings, () => t.press(t.text("Make a new one"))),
    limits: chain(R.settings, () => t.press("#limits-tab")),
  });
  Object.assign(R, {
    stake: chain(R.staking, opener(t.text("Go Starter"))),
    kitcheck: chain(R.kit, () => t.press(t.text("I saved it"))),
  });
  return R;
}

// ---- The packaged app over a private test pipe ----

function connect(child) {
  let seq = 0;
  let buffer = "";
  const pending = new Map();
  const listeners = [];
  const close = () => {
    for (const entry of pending.values()) entry.reject(new Error("the app closed its pipe"));
    pending.clear();
  };
  child.on("exit", close);
  child.stdio[3].on("error", close);
  child.stdio[4].on("error", close);
  child.stdio[4].setEncoding("utf8").on("data", (data) => {
    buffer += data;
    for (let end = buffer.indexOf("\0"); end >= 0; end = buffer.indexOf("\0")) {
      const message = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      const entry = message.id === undefined ? undefined : pending.get(message.id);
      if (entry) {
        pending.delete(message.id);
        if (message.error) entry.reject(new Error(message.error.message));
        else entry.resolve(message.result);
      } else if (message.method) {
        for (const listen of listeners) listen(message);
      }
    }
  });
  const send = (method, params = {}, sessionId) => {
    const id = ++seq;
    const answer = new Promise((ok, fail) => pending.set(id, { resolve: ok, reject: fail }));
    child.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    return Promise.race([answer, sleep(20000, null, { ref: false }).then(() => {
      throw new Error(`no answer to ${method}`);
    })]);
  };
  return { send, on: (listen) => listeners.push(listen) };
}

const base = realpathSync(new URL("../../.build/mac-app/", import.meta.url));

function checkBundle(bundle) {
  assert.equal(realpathSync(bundle), resolve(bundle));
  assert(bundle === join(dirname(dirname(base)), "local/Bunker.app") ||
    (bundle.startsWith(`${base}/`) && bundle.endsWith("/out/Bunker-darwin-arm64/Bunker.app")));
}

// Starts the packaged app on a throwaway folder and attaches before its
// first script runs, so the splash can be seen.
async function launch(bundle, work, shots, label) {
  const log = openSync(join(work, `app-${label}.log`), "a", 0o600);
  const child = spawn(
    join(bundle, "Contents/MacOS/bunker-desktop"),
    [`--user-data-dir=${join(work, "electron")}`, "--disable-background-networking",
     "--disable-component-update", "--disable-sync", "--remote-debugging-pipe"],
    { cwd: work, env: { HOME: work, TMPDIR: work }, stdio: ["ignore", "ignore", log, "pipe", "pipe"] },
  );
  await once(child, "spawn");
  const exit = once(child, "exit");
  try {
    return await attach(child, exit, work, shots, label);
  } catch (error) {
    child.kill("SIGKILL");
    await exit;
    throw error;
  }
}

// When the splash came and went, by the page's own clock.
const WATCH = `(() => {
  const t = window.__splash = { seen: 0, gone: 0 };
  const look = () => {
    const there = !!document.querySelector(".splash");
    if (there && !t.seen) t.seen = performance.now();
    if (!there && t.seen && !t.gone) t.gone = performance.now();
  };
  new MutationObserver(look).observe(document, { childList: true, subtree: true });
})()`;

async function attach(child, exit, work, shots, label) {
  const cdp = connect(child);
  let tour;
  let session;
  const attached = new Promise((done) => cdp.on((m) => {
    if (m.method === "Target.attachedToTarget" && m.params.targetInfo.type === "page" && !session) {
      session = m.params.sessionId;
      done();
    }
    if (m.sessionId !== session || !tour) return;
    const p = m.params;
    if (m.method === "Runtime.exceptionThrown") {
      tour.errors.push(`exception ${(p.exceptionDetails.exception?.description ?? p.exceptionDetails.text).split("\n")[0]}`);
    } else if (m.method === "Runtime.consoleAPICalled" && (p.type === "error" || p.type === "assert")) {
      tour.errors.push(`console.${p.type} ${p.args.map((a) => a.value ?? a.description ?? "").join(" ").slice(0, 200)}`);
    } else if (m.method === "Log.entryAdded" && p.entry.level === "error") {
      const url = (p.entry.url ?? "").replace(/^file:\/\/\/.*\/(?=[^/]+$)/, "file:///…/");
      tour.errors.push(`log ${p.entry.source} ${p.entry.text.slice(0, 160)}${url ? ` (${url.slice(0, 120)})` : ""}`);
    }
  }));
  await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  await Promise.race([attached, sleep(15000).then(() => {
    throw new Error("No packaged renderer");
  })]);
  const call = (method, params) => cdp.send(method, params, session);
  const drive = {
    async js(expression) {
      const { result, exceptionDetails } = await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (exceptionDetails) throw new Error(`page: ${(exceptionDetails.exception?.description ?? exceptionDetails.text).split("\n")[0]}`);
      return result.value;
    },
    async click(x, y, press = true) {
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
      if (!press) return;
      await call("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 });
    },
    async key(name) {
      const codes = { Escape: 27, Tab: 9 };
      for (const type of ["keyDown", "keyUp"]) {
        await call("Input.dispatchKeyEvent", { type, key: name, code: name, windowsVirtualKeyCode: codes[name] });
      }
    },
    async picture() {
      const { data } = await call("Page.captureScreenshot", { format: "png" });
      return Buffer.from(data, "base64");
    },
    async shot(file) {
      writeFileSync(file, await drive.picture(), { flag: "wx", mode: 0o600 });
    },
  };
  tour = tourOf(drive, shots);
  // A renderer that waits for the debugger answers some of these only once it runs.
  await Promise.all([
    call("Runtime.enable"), call("Log.enable"), call("Page.enable"),
    call("Page.addScriptToEvaluateOnNewDocument", { source: WATCH }),
    call("Emulation.setFocusEmulationEnabled", { enabled: true }),
    call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false }),
    call("Runtime.runIfWaitingForDebugger"),
  ]);
  for (const end = Date.now() + 12000; ;) {
    const url = await drive.js("location.href").catch(() => "");
    if (url === "bunker-app://desktop/index.html") break;
    assert(Date.now() < end, "The packaged renderer never loaded");
    await sleep(15);
  }
  return {
    tour, drive, call,
    // The window's own size, without the 1280 by 800 the pictures use.
    async natural() {
      await call("Emulation.clearDeviceMetricsOverride");
      await sleep(300);
      const size = await drive.js("[innerWidth, innerHeight]");
      await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      return size;
    },
    // Main process lines that name an error.
    log: () => readFileSync(join(work, `app-${label}.log`), "utf8").split("\n")
      .filter((line) => /Error occurred in handler|Uncaught|TypeError|ReferenceError/.test(line))
      .map((line) => line.replaceAll(work, "WORK").slice(0, 200)),
    async close() {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGTERM");
        const stopped = await Promise.race([exit.then(() => true), sleep(5000).then(() => false)]);
        if (!stopped) {
          child.kill("SIGKILL");
          await exit;
          throw new Error("Packaged app did not stop");
        }
      }
    },
  };
}

function report(part, tour, extra = {}) {
  console.log(`TOUR_PART ${JSON.stringify({ part, results: tour.results, ...extra })}`);
}

// Every screen the window reaches with one agent alive.
async function mainPart(bundle, profile, agent, name, shots) {
  const work = dirname(dirname(profile));
  assert.equal(profile, join(work, "electron/local-node"));
  assert.match(agent, /^[0-9a-f]{64}$/);
  const app = await launch(bundle, work, shots, "main");
  const t = app.tour;
  const H = headings(name);
  try {
    await t.splash(null, H.home);
    await t.until("the story of the agent", () => t.js(
      `document.querySelector("#home-title")?.textContent === "Encrypted messaging channel"`), 30000);
    const R = routes(t, app.drive, agent);
    const hero = (b) => !["Your agents", "Extend runtime", "Review signed digests and provider keys"].includes(b.label);
    const sheets = new Set(["ask", "extend", "name", "unlock", "models", "secret", "helper", "port", "stake",
      "receive", "webhook"]);
    const order = ["home", "agents", "deploy", "ask", "build", "site", "github", "agent", "talk", "web", "name",
      "storage", "unlock", "connect", "models", "secret", "versions", "snapshots", "inbox", "rights", "helper",
      "extend", "network", "share", "port", "tor", "provide", "staking", "stake", "wallet", "receive", "settings",
      "webhook", "limits", "kit", "kitcheck"];
    const tabs = new Set(["talk", "web", "storage", "connect", "versions", "snapshots", "inbox", "rights"]);
    for (const id of order) {
      const want = tabs.has(id) ? H.agent : H[id];
      const result = await t.visit(id, {
        open: R[id], want, sheet: sheets.has(id), only: tabs.has(id) ? hero : undefined,
        then: id === "build" ? () => unbuilt(t) : undefined,
      });
      console.error(`TOUR ${id} ${result.opened ? "opened" : "NOT OPENED"} ${result.defects.length} defects`);
    }
    // The menu and the foot, with real clicks from Home.
    const menu = t.begin("menu");
    for (const [page, want] of [["agents", H.agents], ["network", H.network], ["provide", H.provide],
      ["wallet", H.wallet], ["settings", H.settings], ["home", H.home]]) {
      try {
        if (page === "agents") await toList(t, app.drive);
        await R.home();
        await t.heading(H.home);
        await t.press(`aside [data-page="${page}"]`);
        await t.heading(want);
        t.say("pressed", `menu "${page}" goes to "${want}"`);
      } catch (error) {
        t.say("defects", `menu "${page}": ${error.message}`);
      }
    }
    try {
      await t.press("#daemon-state");
      await t.heading(H.settings);
      t.say("pressed", `the foot "${await t.js('__tour.read("#daemon-state")')}" goes to Settings`);
    } catch (error) {
      t.say("defects", `the foot: ${error.message}`);
    }
    const [width, height] = await app.natural();
    if (width !== 1280 || height !== 800) t.say("defects", `the window opens at ${width}x${height}, not 1280x800`);
    else t.say("pressed", "the window opens at 1280x800");
    for (const line of app.log()) t.say("defects", `main process: ${line}`);
    void menu;
  } finally {
    report("main", t, { expectedScreens: ORDER });
    await app.close();
  }
}

// The editor before any build: no tick, no reply and nothing to reserve.
async function unbuilt(t) {
  const told = await t.js(`(() => {
    const aside = document.querySelector("#wasm-builder aside");
    const review = document.getElementById("agent-review");
    return { heading: aside?.querySelector("h2")?.textContent ?? "",
      checks: [...(aside?.querySelectorAll("ul.done li") ?? [])].map((li) => li.dataset.state).join(" "),
      says: aside?.querySelector(".says")?.textContent ?? "", reply: !!document.getElementById("agent-reply"),
      reserve: review ? (review.disabled ? "disabled" : "enabled") : "missing", send: document.getElementById("agent-test")?.disabled };
  })()`);
  if (told.heading === "It works" || told.checks !== "wait wait wait") {
    t.say("defects", `before a build the checks read "${told.heading}" (${told.checks})`);
  }
  if (told.says !== "—" || told.reply) t.say("defects", `before a build "It says" shows "${told.says}"`);
  if (told.reserve !== "disabled") t.say("defects", `before a build Reserve runtime is ${told.reserve}`);
  if (told.send !== true) t.say("defects", "before a build Send can be pressed");
  t.say("pressed", `before a build: "${told.heading}", checks ${told.checks}, "It says" ${told.says}, Reserve runtime ${told.reserve}`);
}

// A Mac with no daemon profile: the splash, Welcome and its two ways on.
async function firstPart(bundle, work, shots) {
  const profile = join(work, "electron/local-node");
  assert(!existsSync(profile));
  const H = headings("");
  const results = [];
  let app = await launch(bundle, work, shots, "first");
  let t = app.tour;
  try {
    await t.splash("-first-run", H.welcome);
    await t.visit("welcome", { open: async () => {}, want: H.welcome, exercise: false });
    const back = async () => {
      await t.press(t.text("I don’t have a kit"));
      await t.heading(H.welcome);
      t.say("pressed", `"I don’t have a kit" goes to "${H.welcome}"`);
    };
    await t.visit("restore", {
      open: () => t.press(t.text("I have a recovery kit")), want: H.restore,
      only: (b) => b.label === "Copy", then: back,
    });
    await t.visit("quick", {
      open: () => t.press(t.text("Explore wallet")), want: H.quick, exercise: false,
      then: async () => {
        await t.press(t.text("Look around first"));
        await t.heading(H.off);
        t.say("pressed", `"Look around first" goes to "${H.off}"`);
      },
    });
    await t.visit("off", { open: async () => {}, want: H.off });
    const foot = await t.js('__tour.read("#daemon-state")');
    if (!/^Daemon off/.test(foot)) t.say("defects", `the foot says "${foot}" with no daemon`);
    if (existsSync(profile)) t.say("defects", "looking around made a daemon profile");
    for (const line of app.log()) t.say("defects", `main process: ${line}`);
  } finally {
    results.push(...t.results);
    await app.close();
  }
  // Still no profile, so Welcome comes again: the quick wallet's other way.
  app = await launch(bundle, work, shots, "again");
  t = app.tour;
  let since = 0;
  try {
    await t.splash(null, H.welcome);
    since = t.errors.length;
    const quick = t.begin("quick");
    await t.press(t.text("Explore wallet"));
    await t.heading(H.quick);
    Object.assign(quick, { opened: true, heading: H.quick });
    await t.press(t.text("Make a recovery kit"));
    await t.heading(H.kit);
    t.say("pressed", `"Make a recovery kit" goes to "${H.kit}"`);
    await t.press(t.text("Not now"));
    await t.heading(H.off);
    t.say("pressed", `then "Not now" goes to "${H.off}"`);
    if (existsSync(profile)) t.say("defects", "the quick wallet made a daemon profile");
  } catch (error) {
    t.say("defects", `stopped: ${error.message}`);
  } finally {
    for (const e of t.errors.slice(since)) t.say("defects", `renderer: ${e}`);
    results.push(...t.results.filter((r) => r.id !== "splash" || r.defects.length));
    console.log(`TOUR_PART ${JSON.stringify({ part: "first", results })}`);
    await app.close();
  }
}

// ---- The packaged code in the Electron test host ----

async function hostPart() {
  const electron = createRequire(import.meta.url)("electron");
  const { Menu, Notification, app, dialog } = electron;
  // biome-ignore lint/suspicious/noUndeclaredEnvVars: The Python fixture launches Electron directly outside Turbo.
  const { BUNKER_TEST_ARCHIVE: archive, BUNKER_TEST_BUILD: build, BUNKER_TOUR_SHOTS: shots, BUNKER_TOUR_AGENT: publicAgent, HOME: work } = process.env;
  assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
  assert.equal(app.getPath("userData"), join(work, "electron"));
  assert(existsSync(join(build, "agent.wasm")) && existsSync(join(build, "receipt.json")));
  const agent = JSON.parse(publicAgent);
  assert.equal(agent.providers.length, 3);
  for (const pin of [agent.id, agent.release, agent.owner, ...agent.providers]) assert.match(pin, /^[a-f0-9]{64}$/);
  const H = headings("tour", folderName(build));
  const asked = [];
  let review;
  let inspectResult;
  let chosen = 0;
  app.getAppPath = () => archive;
  Notification.prototype.show = () => {};
  dialog.showOpenDialog = async (_parent, options) => {
    chosen++;
    assert(options.properties.includes("openDirectory"));
    return { canceled: false, filePaths: [build] };
  };
  dialog.showMessageBox = async (_parent, options) => {
    const request = review;
    review = undefined;
    if (request && request.parent === _parent && options?.cancelId === 0 && options.defaultId === 0 &&
      options.buttons?.length === 2 && options.buttons[0] === "Cancel" && !options.signal?.aborted) {
      if (request.discover && options.buttons[1] === "Continue in Terminal" &&
        options.message === "Find the stored agents and this device ID" &&
        options.detail === [
          `Owner  ${agent.owner}`,
          "The signed Bunker tools will open in Terminal. Enter private information only in the signer.",
        ].join("\n\n")) {
        request.matched = true;
        return { response: 0 };
      }
      if (!request.discover && options.buttons[1] === "Send public message" &&
        options.message === "Send to tour on route shift?" && options.detail === [
          "Hosts can read the message and the reply. Never include a password, key or other secret.",
          `Agent\n${agent.id}`, `Release SHA-256\n${agent.release}`, 'Public message\n"xyz"',
        ].join("\n\n")) {
        request.matched = true;
        return { response: request.send ? 1 : 0 };
      }
    }
    asked.push("unrecognized dialog");
    return { response: 0 };
  };
  dialog.showErrorBox = (title) => asked.push(`error box: ${title}`);
  const errors = [];
  app.once("browser-window-created", (_, window) => {
    const page = window.webContents;
    page.on("console-message", (event, level, message) => {
      const e = typeof event === "object" && "level" in event ? event : { level, message };
      if (e.level === "error" || e.level === 3) errors.push(`console ${String(e.message).slice(0, 200)}`);
    });
    page.once("did-finish-load", () => run(window).catch((error) => {
      console.error("TOUR_HOST", error.message.slice(0, 200));
      app.exit(1);
    }));
  });

  async function run(window) {
    const page = window.webContents;
    const drive = {
      js: (expression) => page.executeJavaScript(expression),
      async click(x, y, press = true) {
        if (press && (!window.isFocused() || !page.isFocused())) {
          // On macOS a window cannot regain key status while its app is inactive.
          await t.until("the test host to own focus", () => {
            if (window.isVisible() && window.isFocused() && page.isFocused()) return true;
            app.focus({ steal: true });
            window.show();
            window.focus();
            page.focus();
            return false;
          }, 5000);
        }
        page.sendInputEvent({ type: "mouseMove", x, y });
        if (!press) return;
        for (const type of ["mouseDown", "mouseUp"]) page.sendInputEvent({ type, x, y, button: "left", clickCount: 1 });
      },
      async key(name) {
        for (const type of ["keyDown", "keyUp"]) page.sendInputEvent({ type, keyCode: name });
      },
      async picture() {
        const image = await page.capturePage();
        const { width } = image.getSize();
        return (width === 1280 ? image : image.resize({ width: 1280, height: 800, quality: "best" })).toPNG();
      },
      async shot(file) {
        writeFileSync(file, await drive.picture(), { flag: "wx", mode: 0o600 });
      },
    };
    const t = tourOf(drive, shots);
    app.focus({ steal: true });
    window.focus();
    page.focus();
    // The first status answer is held back, so the splash plays as drawn.
    const opening = t.begin("splash");
    try {
      await t.until("the splash", () => drive.js('!!document.querySelector(".splash")'), 5000);
      await t.until("the splash to play", () => drive.js("performance.now() > 3400"), 6000);
      await drive.js(LIB);
      opening.opened = true;
      opening.heading = await drive.js('document.querySelector(".splash")?.getAttribute("aria-label") ?? ""');
      await t.inspect(false);
      opening.file = picture("splash", "");
      await drive.shot(join(shots, opening.file));
    } catch (error) {
      t.say("defects", error.message);
    }
    await t.until("the splash leave", async () => !(await drive.js('!!document.querySelector(".splash")')), 20000);
    await drive.js(LIB);
    const list = () => toList(t, drive);
    const reserve = async () => {
      await list();
      await t.press("#wasm-create");
      await t.heading(H.deploy);
      const before = chosen;
      inspectResult = "no IPC";
      await drive.js(`(() => {
        window.__bringClick = false;
        document.querySelector("#wasm-bring").addEventListener("click", e => {
          window.__bringClick = e.isTrusted;
        }, { once: true });
      })()`);
      const at = await t.press("#wasm-bring", { focus: true });
      try {
        await t.until("the folder chooser", async () => chosen > before, 5000);
      } catch (error) {
        // Say where the press went, so a lost click can be told from one the screen ignored.
        const state = await drive.js(`(() => {
          const el = document.querySelector("#wasm-bring");
          return { trusted: window.__bringClick, focused: document.hasFocus(),
            alert: document.querySelector(".wasm-notice[role=alert]")?.textContent?.slice(0, 100),
            disabled: !!el?.disabled, busy: el?.getAttribute("aria-busy"), heading: __tour.heading(),
            daemon: document.querySelector("#daemon-state")?.textContent ?? "" };
        })()`);
        throw new Error(`${error.message} (pressed at ${Math.round(at.x)},${Math.round(at.y)}, ` +
          `${at.hit ? "on the button" : `under ${at.top}`}; ${inspectResult}; then ${JSON.stringify(state)})`);
      }
    };
    const sign = async () => {
      await reserve();
      await t.heading(H.reserve, 20000);
      await t.press("#wasm-continue");
    };
    const pull = () => {
      for (const e of errors.splice(0)) t.errors.push(e);
    };
    const timer = setInterval(pull, 100);
    await t.visit("reserve", {
      open: reserve, want: H.reserve,
      then: async () => {
        const step = await drive.js('document.querySelector(".trail [aria-current=step]")?.textContent ?? ""');
        if (step !== "Reserve runtime") t.say("defects", `the steps mark "${step}", not "Reserve runtime"`);
        if (chosen) t.say("pressed", `"Drop a WASM file" opens the folder chooser, then this screen`);
      },
    });
    await t.visit("sign", {
      open: sign, want: H.sign,
      then: async () => {
        await sign();
        await t.heading(H.sign, 20000);
        const parts = await drive.js(`["#wasm-probe", "#wasm-new-owner", "#wasm-open-owner", "#wasm-release"]
          .map((css) => [css, !!document.querySelector(css), document.querySelector(css)?.disabled ?? null])`);
        for (const [css, there] of parts) if (!there) t.say("defects", `no ${css} on the sign screen`);
        t.say("pressed", `owner step stops here: ${parts.map(([css, , off]) => `${css}${off ? " disabled" : ""}`).join(", ")}`);
        const step = await drive.js('document.querySelector(".trail [aria-current=step]")?.textContent ?? ""');
        if (step !== "Sign") t.say("defects", `the steps mark "${step}", not "Sign"`);
        await t.press("#wasm-not-now");
        await t.heading(H.reserve);
        await t.press(t.text("Cancel"));
        await t.heading(H.agents);
        t.say("pressed", `"Not now" goes to the reservation and "Cancel" to "${H.agents}"`);
      },
    });
    // Send trusted clicks through the production preload and main process.
    // The dialog double cancels discovery and every unexpected question.
    const request = async (action) => {
      const current = { parent: window, discover: action === "discover", send: action === "send", matched: false };
      review = current;
      try {
        if (current.discover) {
          // The general tour never presses private controls. Only this
          // specific, cancel-only path can request storage discovery.
          const point = await drive.js(`(() => {
            const el = document.querySelector('[data-screen=settings] .private-storage details[open] [data-bunker-private=discover]:enabled');
            if (!el || el.dataset.bunkerOwner !== "${agent.owner}") return;
            el.scrollIntoView({block:"center"});
            const rect = el.getBoundingClientRect();
            const x = Math.floor(rect.x + rect.width / 2), y = Math.floor(rect.y + rect.height / 2);
            if (el.contains(document.elementFromPoint(x, y))) return {x, y};
          })()`);
          assert(point, "Expected the discovery button bound to the disposable owner");
          await drive.click(point.x, point.y);
        } else {
          await t.press("#agent-talk-send");
        }
        await t.until(`${action} review`, () => current.matched, 5000);
      } finally {
        review = undefined;
      }
    };
    const screens = routes(t, drive, agent.id);
    await t.visit("talk", {
      open: screens.talk, want: H.agent, suffix: "-host", exercise: false,
      then: async () => {
        assert(await drive.js(`document.querySelector("#agent-talk-route")?.value === "shift" &&
          document.querySelector("#agent-talk-input")?.value === "" && !document.querySelector("#agent-talk-reply")`));
        await t.press("#agent-talk-input", { focus: true });
        await page.insertText("xyz");
        await t.until("a public message ready to send", () => drive.js('!!document.querySelector("#agent-talk-send:enabled")'));
        await request("cancel");
        await t.until("the cancelled message", () => drive.js(`document.querySelector('.talk [role=status]')?.textContent.includes("Message cancelled.") &&
          !document.querySelector("#agent-talk-reply") && document.querySelector("#agent-talk-input")?.value === "xyz"`));
        await request("send");
        await t.until("the Shift reply", () => drive.js('document.querySelector("#agent-talk-reply")?.textContent === "abc"'), 20000);
        const answer = await drive.js(`(() => {
          const row = document.querySelector("#agent-talk-reply").parentElement;
          return { input: row.querySelector(".you")?.textContent, host: row.querySelector("code")?.title,
            clone: Number(row.querySelector("small")?.textContent.match(/Route shift · Clone ([123]) · Host/)?.[1]) };
        })()`);
        assert.equal(answer.input, "xyz");
        assert([1, 2, 3].includes(answer.clone) && agent.providers[answer.clone - 1] === answer.host,
          "Reply did not identify a serving Shift provider");
        await drive.shot(join(shots, picture("talk", "-reply")));
        t.say("pressed", `cancel preserved xyz, then clone ${answer.clone} on route shift answered abc`);
      },
    });
    await t.visit("settings", {
      open: screens.settings, want: H.settings, suffix: "-host", exercise: false,
      then: async () => {
        const section = "[data-screen=settings] .private-storage > details";
        const owner = `${section} input[placeholder="64 lowercase hexadecimal characters"]`;
        const agentID = `${section} input[placeholder="Select above or paste a 64-character ID"]`;
        const ready = (action) => drive.js(`!!document.querySelector("${section} [data-bunker-private=${action}]:enabled")`);
        await t.press(`${section} > summary`);
        await t.until("expanded storage controls", () => drive.js(
          `document.querySelector("${section}")?.open && !!document.querySelector('${owner}:enabled')`));
        await t.press(owner, { focus: true });
        await page.insertText(agent.owner.slice(0, -1));
        assert(!(await ready("discover")), "An incomplete owner key enabled discovery");
        await page.insertText(agent.owner.slice(-1));
        await t.until("the stored-agent entry", () => ready("discover"));
        await request("discover");
        await t.until("discovery cancellation", () => drive.js(
          `document.querySelector("${section} [role=status]")?.textContent.includes("Review cancelled.")`));
        await t.press(agentID, { focus: true });
        await page.insertText(agent.id);
        await t.until("storage controls", () => ready("list"));
        const switcher = 'fieldset[aria-label="Agent data"]';
        await t.press(t.text("Secrets", switcher));
        await t.until("local secrets controls", () => ready("secret-list"));
        await t.press(t.text("Storage", switcher));
        await t.until("return to storage", () => ready("list"));
        await drive.js('document.querySelector("[data-screen=settings] .private-storage").scrollIntoView({block:"start"})');
        await drive.shot(join(shots, picture("settings", "-stored")));
        t.say("pressed", "cancelled native discovery, opened Storage and Secrets using disposable public IDs");
        await t.press(`${section} > summary`);
        await t.until("collapsed storage controls", () => drive.js(`document.querySelector("${section}")?.open === false`));
        await t.press(t.text("Check kit"));
        await t.heading(H.kitcheck);
        assert(await drive.js('!!document.querySelector("[data-bunker-private=kit-check]")'));
        await t.press(t.text("Not now"));
        await t.heading(H.home);
        await screens.settings();
        await t.heading(H.settings);
        await t.press(t.text("Restore keys"));
        await t.heading(H.restore);
        assert(await drive.js('!!document.querySelector("[data-bunker-private=kit-restore]")'));
        t.say("pressed", "Check kit and Restore keys opened without starting a signer");
      },
    });
    // The menu bar rows open their screens.
    const bar = t.begin("menubar");
    const item = (id) => Menu.getApplicationMenu()?.getMenuItemById(id);
    const status = item("node-status");
    if (!status || status.enabled) t.say("defects", "the status row is missing or can be clicked");
    else t.say("pressed", `status row "${status.label}"`);
    // The rows of the Node menu, as the menu bar and the tray show them.
    const node = Menu.getApplicationMenu()?.items.find((entry) => entry.label === "Node")?.submenu?.items ?? [];
    t.say("notes", `Node menu: ${node.filter((row) => row.type !== "separator")
      .map((row) => `${row.label}${row.enabled ? "" : " (off)"}`).join(" | ")}`);
    if (!item("node-show")) t.say("defects", "no row to open the window");
    bar.opened = true;
    clearInterval(timer);
    pull();
    for (const question of asked) t.say("defects", `unexpected native question: ${question}`);
    console.log(`TOUR_PART ${JSON.stringify({ part: "host", results: t.results })}`);
    item("node-quit").click();
  }

  const { ipcMain } = electron;
  const handle = ipcMain.handle.bind(ipcMain);
  let held = false;
  ipcMain.handle = (channel, listener) => handle(channel, async (...args) => {
    if (channel === "bunker:local-status" && !held) {
      held = true;
      await sleep(4500);
    }
    const inspect = channel === "bunker:wasm-setup" && args[1] === "inspect";
    if (inspect) inspectResult = "IPC pending";
    const result = await listener(...args);
    if (inspect) inspectResult = result.ok ? "IPC accepted" : `IPC refused (${result.error})`;
    return result;
  });
  createRequire(import.meta.url)(join(archive, ".vite/build/main.cjs"));
}

const mode = process.argv.find((arg) => /^--(main|first|host)$/.test(arg));
if (mode === "--host") {
  await hostPart();
} else {
  assert.equal(process.platform, "darwin");
  const [bundle, ...rest] = process.argv.slice(process.argv.indexOf(mode) + 1);
  checkBundle(bundle);
  if (mode === "--main") {
    const [profile, agent, name, shots] = rest;
    assert.match(dirname(dirname(profile)), /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
    assert(shots.startsWith(`${base}/tour-`));
    await mainPart(bundle, profile, agent, name, shots);
  } else {
    const [work, shots] = rest;
    assert.equal(realpathSync(work), work);
    assert.match(work, /^\/private\/tmp\/bunker-package-[a-zA-Z0-9_-]+$/);
    assert(shots.startsWith(`${base}/tour-`));
    await firstPart(bundle, work, shots);
  }
}
