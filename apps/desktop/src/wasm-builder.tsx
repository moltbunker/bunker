import { ArrowLeft, Hammer } from "@bunker/ui/icons";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Ic, Part, Sheet, unknown } from "./v2/kit";
import { agentLanguages, validLanguage } from "./wasm-setup";
import type { AgentDraft, AgentLanguage, SetupError, WasmBuild, WasmSetup, WasmSetupResult } from "./wasm-setup";
import "./v2/build.css";

const example = {
  name: "Uppercase",
  route: "upper",
  input: "Bunker 2.0",
  expected: "BUNKER 2.0",
};
// Raw renderer imports are limited to the public plan. Keep these public
// starter strings in sync with the local-agent SDK examples.
const starters: Record<AgentLanguage, AgentDraft> = {
  c: {
    ...example,
    language: "c",
    source: `#include "bunker.h"

// Uppercase ASCII letters on the configured route.
int handle(const byte *route, size32 route_len,
           const byte *input, size32 len,
           byte reply[BUNKER_REPLY_MAX]) {
    (void)route;
    (void)route_len;
    if (len > BUNKER_REPLY_MAX) return BUNKER_MALFORMED;
    for (size32 i = 0; i < len; ++i) {
        byte c = input[i];
        reply[i] = c >= 'a' && c <= 'z' ? c - 32 : c;
    }
    return (int)len;
}
`,
  },
  rust: {
    ...example,
    language: "rust",
    source: `// Uppercase ASCII letters. Leave all other bytes intact.
pub fn handle(
    _route: &[u8],
    input: &[u8],
    reply: &mut [u8],
) -> usize {
    assert!(input.len() <= reply.len());
    for (out, byte) in reply.iter_mut().zip(input) {
        *out = byte.to_ascii_uppercase();
    }
    input.len()
}
`,
  },
  typescript: {
    ...example,
    language: "typescript",
    source: `// Uppercase ASCII letters. Leave all other bytes intact.
export function handle(
  route: Uint8Array,
  input: Uint8Array,
  reply: Uint8Array,
): number {
  if (route.length === 0 || input.length > reply.length) return -1;
  for (let i = 0; i < input.length; i++) {
    const c = input[i]!;
    reply[i] = c >= 97 && c <= 122 ? c - 32 : c;
  }
  return input.length;
}
`,
  },
  javascript: {
    ...example,
    language: "javascript",
    source: `// Uppercase ASCII letters. Leave all other bytes intact.
export function handle(route, input, reply) {
  if (route.length === 0 || input.length > reply.length) return -1;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    reply[i] = c >= 97 && c <= 122 ? c - 32 : c;
  }
  return input.length;
}
`,
  },
  python: {
    ...example,
    language: "python",
    source: `def handle(route, data, reply):
    if len(data) > len(reply):
        return -1
    for i in range(len(data)):
        c = data[i]
        reply[i] = c - 32 if 97 <= c <= 122 else c
    return len(data)
`,
  },
  go: {
    ...example,
    language: "go",
    source: `package main

func handle(route, input, reply []byte) int {
	if len(input) > len(reply) {
		return -1
	}
	for i, b := range input {
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		reply[i] = b
	}
	return len(input)
}
`,
  },
};

const guidance = {
  c: {
    hint: "Freestanding C · bunker.h · No libc",
    help: "Check the C11 syntax, handle signature and use of bunker.h.",
  },
  rust: {
    hint: "Rust · no_std · No crates",
    help: "Keep the pub fn handle signature and use only core APIs.",
  },
  typescript: {
    hint: "Strict TypeScript · Byte operations · No imports",
    help: "Keep the handle signature. Use numbers, booleans, loops and indexed bytes. Imports and calls are unavailable.",
  },
  javascript: {
    hint: "JavaScript subset · Byte operations · No imports",
    help: "Export handle(route, input, reply). Use integer loops and indexed bytes without imports or function calls.",
  },
  python: {
    hint: "Python subset · 32-bit integers · No imports",
    help: "Define only handle(route, data, reply). Use len, range and indexed bytes. Return the number of bytes written.",
  },
  go: {
    hint: "TinyGo · Only math/bits · No heap allocation",
    help: "Keep package main and the handle signature. Only math/bits may be imported. Remove init, main and compiler directives.",
  },
};

export const builderErrors = {
  source: "Choose a file you own in a private local folder, up to 64 KiB of UTF-8 text.",
  compile: "Compilation failed.",
  capacity: "This Mac lacks resources for the offline builder. Free memory and disk space, then retry.",
  mismatch: "The test reply differed from the expected text. Check the code, spaces and line breaks.",
  validation: "The WASM build could not be verified. Check the handler and build again.",
  timeout: "The operation timed out. Check for slow loops in the handler before retrying.",
  test: "The handler failed in the sandbox. Check the route, input and reply length.",
  output: "The reply must be valid UTF-8 text up to 64 KiB without null characters.",
};

const messages: Partial<Record<SetupError, string>> = {
  ...builderErrors,
  denied: "Return to the Bunker window and try again.",
  node: "Start the daemon from the Bunker screen. If builds are unavailable, update the app and daemon together.",
  unavailable: "The builder is unavailable. Check that the packaged Mac app has its offline tools.",
  busy: "The runtime is busy. Wait a moment and try again.",
  destination: "Choose a new folder name in a private local directory.",
  stale: "The selected build changed. Rebuild before continuing.",
};

const textOptions = {
  autoCapitalize: "off",
  autoComplete: "off",
  autoCorrect: "off",
  spellCheck: false,
} as const;

const bytes = (value: string) => new TextEncoder().encode(value).length;
const invalid = (value: string, limit: number) => /[\0\p{Cs}]/u.test(value) || bytes(value) > limit;

// One line of the checks. A tick only ever comes from a build's own answer.
export type BuildCheck = { state: "wait" | "ok" | "fail"; text: string };

const passed = ["Built once, offline", "Built again, same result", "Gave the right answer"] as const;
// Where a failed build stopped, when its answer says so. The builder reports
// both offline builds as one stage, and reaches the test only after they
// matched. Other failures name no step.
const stopped: Partial<Record<SetupError, readonly [row: number, text: string]>> = {
  compile: [0, "Didn’t build"],
  test: [2, "Failed in the sandbox"],
  mismatch: [2, "Gave a different answer"],
  output: [2, "Gave a reply that isn’t text"],
};

export function buildChecks(built: boolean, failed?: SetupError): BuildCheck[] {
  const stop = built ? undefined : failed && stopped[failed];
  return passed.map((text, row) => {
    if (built || (stop && row < stop[0])) return { state: "ok", text };
    if (stop && row === stop[0]) return { state: "fail", text: stop[1] };
    return { state: "wait", text };
  });
}

const marks = { wait: "circle-dashed", ok: "circle-check", fail: "triangle-alert" } as const;
const sides = { wait: "Not yet", ok: "", fail: "" } as const;

function Checks({ rows }: { rows: readonly BuildCheck[] }) {
  return (
    <ul className="done" style={{ marginTop: 8 }}>
      {rows.map(({ state, text }, row) => (
        <li key={passed[row]} data-state={state}>
          <Ic name={marks[state]} />
          <span>{state === "ok" && <span className="sr-only">Passed: </span>}{text}</span>
          <span>{sides[state]}</span>
        </li>
      ))}
    </ul>
  );
}

function TestField({
  label,
  id,
  value,
  limit,
  busy,
  hint,
  onChange,
}: {
  label: string;
  id: string;
  value: string;
  limit: number;
  busy: boolean;
  hint?: string;
  onChange: (value: string) => void;
}) {
  const error = invalid(value, limit);
  return (
    <div className="field">
      <span className="between">
        <label htmlFor={id}>{label}</label>
        <span id={`${id}-size`} className="faint small">{bytes(value).toLocaleString()} / {limit.toLocaleString()} B</span>
      </span>
      <textarea
        {...textOptions}
        id={id}
        className="input"
        value={value}
        readOnly={busy}
        rows={value.split("\n", 6).length}
        maxLength={limit}
        aria-invalid={error}
        aria-describedby={hint ? `${id}-hint ${id}-size` : `${id}-size`}
        onChange={(event) => onChange(event.currentTarget.value)}
      />
      {hint && <p id={`${id}-hint`} className="soft small">{hint}</p>}
      {error && <p role="alert">Use UTF-8 text within the byte limit, without nulls.</p>}
    </div>
  );
}

type Job = ["source", AgentLanguage] | ["compile", AgentDraft] | ["test", string];

// Native dialogs can return "cancelled" before submission. After Stop waiting,
// the same reply only confirms that the client stopped waiting for the result.
export function buildProgress(stopping: boolean, result?: WasmSetupResult) {
  if (!result) return {
    action: "Stop waiting",
    stopping,
    message: stopping ? "Closing the build request…" :
      "Waiting for the build and test results. Stopping here won’t cancel a build the daemon has accepted.",
  };
  if (result.ok || result.error !== "cancelled") return undefined;
  return {
    message: stopping ?
      "Stopped waiting. If the daemon accepted the build, it keeps running. Reopen the same build folder to see the result." :
      "Build request cancelled. Your draft is still here.",
  };
}

// What the last build of this draft answered: the build, the name it will
// carry, and the test it passed.
type Built = { build: WasmBuild; name: string; input: string; reply: string };

export function WasmBuilder({
  visible,
  setup,
  onReview,
  onClose,
}: {
  visible: boolean;
  setup: WasmSetup;
  onReview: (build: WasmBuild, input: string, name: string) => void;
  onClose: () => void;
}) {
  const [language, setLanguage] = useState<AgentLanguage>("c");
  const [drafts, setDrafts] = useState(starters);
  const draft = drafts[language];
  const { label, extension } = agentLanguages[language];
  const { hint, help } = guidance[language];
  const [built, setBuilt] = useState<Built>();
  const [sent, setSent] = useState<{ input: string; reply: string }>();
  const [operation, setOperation] = useState<Job[0]>();
  const [failure, setFailure] = useState<{ job: Job[0]; error?: SetupError; text: string }>();
  const [progress, setProgress] = useState<ReturnType<typeof buildProgress>>();
  const [confirm, setConfirm] = useState<"close" | "replace">();
  const pending = useRef<{ stopping: boolean } | null>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const works = useRef<HTMLHeadingElement>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLPreElement>(null);

  useEffect(() => {
    if (visible) title.current?.focus();
  }, [visible]);

  useEffect(() => {
    if (built) works.current?.focus();
  }, [built]);
  const keepEditing = useCallback(() => setConfirm(undefined), []);

  const busy = !!operation;
  const badName = !/^[a-zA-Z][a-zA-Z0-9-]{0,47}$/.test(draft.name);
  const badRoute = !/^[a-z][a-z0-9-]{0,62}$/.test(draft.route);
  const badSource = !draft.source.trim() || invalid(draft.source, 65536);
  const badTest = invalid(draft.input, 1024) || invalid(draft.expected, 65536);
  const lines = useMemo(() => {
    const length = draft.source.split("\n", 4097).length;
    // Keep the decorative gutter bounded even for a file made entirely of newlines.
    return length > 4096 ? "" : Array.from({ length }, (_, i) => i + 1).join("\n");
  }, [draft.source]);

  const unsaved = Object.values(drafts).some((item) =>
    item !== starters[item.language] && (item !== draft || !built));

  function invalidate() {
    setBuilt(undefined);
    setSent(undefined);
    setFailure(undefined);
    setProgress(undefined);
    setConfirm(undefined);
  }

  function edit(field: Exclude<keyof AgentDraft, "language">, value: string) {
    setDrafts({ ...drafts, [language]: { ...draft, [field]: value } });
    // Something else to say doesn't change what was built. The build keeps
    // the test it passed, and that test is what goes on with it.
    if (field === "input" && built) {
      setFailure(undefined);
      return;
    }
    invalidate();
  }

  function switchLanguage(next: string) {
    if (pending.current || next === language) return;
    if (!validLanguage(next)) return;
    setLanguage(next);
    // Main pins a single component for both retesting and signing. Keep
    // drafts across switches but never revive a previous authorization.
    invalidate();
  }

  async function run(...args: Job) {
    if (pending.current) return;
    const [job] = args;
    const request = { stopping: false };
    pending.current = request;
    setOperation(job);
    setConfirm(undefined);
    setFailure(undefined);
    setProgress(job === "compile" ? buildProgress(false) : undefined);
    let response: WasmSetupResult;
    try {
      response = await setup(...args);
    } catch {
      response = { ok: false, error: "unavailable" };
    }
    pending.current = null;
    setOperation(undefined);
    if (job === "compile") setProgress(buildProgress(request.stopping, response));
    if (!response.ok) {
      const { error } = response;
      if (error === "cancelled") return;
      if (["stale", "build", "validation"].includes(error)) setBuilt(undefined);
      const text = error === "compile" ? `${builderErrors.compile} ${help}` :
        error === "source" ? `Open a .${extension} source file. ${builderErrors.source}` :
        messages[error] ?? "Check the source, route and test, then try again.";
      setFailure({ job, error, text });
    } else if (job === "source" && "source" in response) {
      edit("source", response.source.replace(/\r\n?/g, "\n"));
      editor.current?.focus();
      editor.current?.setSelectionRange(0, 0);
    } else if (job === "compile" && "build" in response && "name" in response) {
      if (response.reply !== draft.expected) {
        setFailure({ job, error: "mismatch", text: builderErrors.mismatch });
      } else if ((response.build.language ?? "c") !== language || response.build.route !== draft.route) {
        setFailure({ job, text: builderErrors.mismatch });
      } else {
        setBuilt({ build: response.build, name: response.name, input: draft.input, reply: response.reply });
        setSent(undefined);
      }
    } else if (job === "test" && "reply" in response && typeof response.reply === "string") {
      setSent({ input: args[1], reply: response.reply });
    } else {
      setFailure({ job, text: "Cannot verify the result. Check the build and try again." });
    }
  }

  async function stopWaiting() {
    const request = pending.current;
    if (operation !== "compile" || !request || request.stopping) return;
    request.stopping = true;
    setProgress(buildProgress(true));
    const response = await setup("cancel-build").catch(() => undefined);
    // The compile reply can arrive first. Never overwrite it or a later job.
    if (!response?.ok && pending.current === request) {
      request.stopping = false;
      setProgress(buildProgress(false));
    }
  }

  if (!visible) return null;
  const failedBuild = failure?.job === "compile";
  const problem = failure && (
    <p id="agent-error" role="alert" className="note stop">
      <Ic name="triangle-alert" />
      <span>{failure.text}</span>
    </p>
  );
  // The reply to exactly what the field holds now, if anything gave one.
  const said = sent?.input === draft.input ? sent.reply : built?.input === draft.input ? built.reply : undefined;
  return (
    <Part>
      <article id="wasm-builder" className="build" aria-label="Build a public WASM agent">
        <header className="head">
          <div>
            <h1 id="wasm-title" tabIndex={-1} ref={title}>{draft.name || "New agent"}</h1>
            <p>{label}, one file. It builds offline in a sealed box on this Mac.</p>
          </div>
          <div className="row">
            <button
              type="button"
              id="agent-close"
              className="btn"
              disabled={busy}
              onClick={() => unsaved ? setConfirm("close") : onClose()}
            >
              <ArrowLeft className="ic" aria-hidden="true" />
              Your agents
            </button>
            <button
              type="button"
              id="agent-open"
              className="btn"
              data-bunker-setup="source"
              title={`Open a .${extension} file`}
              disabled={busy}
              onClick={() => draft.source === starters[language].source ? void run("source", language) : setConfirm("replace")}
            >
              <Ic name="file-code" />
              Open file
            </button>
            {progress?.action ? (
              <button
                type="button"
                id="agent-cancel"
                className="btn"
                data-bunker-setup="cancel-build"
                disabled={progress.stopping}
                onClick={() => void stopWaiting()}
              >
                <Ic name="x" />
                {progress.action}
              </button>
            ) : (
              <button
                type="button"
                id="agent-compile"
                className="btn"
                data-bunker-setup="compile"
                disabled={busy || badName || badRoute || badSource || badTest}
                onClick={() => void run("compile", draft)}
              >
                {built || failedBuild ? <Ic name="rotate-ccw" /> : <Hammer className="ic" aria-hidden="true" />}
                {built || failedBuild ? "Build again" : "Build"}
              </button>
            )}
            <button
              type="button"
              id="agent-review"
              className="btn go"
              disabled={busy || !built}
              title={built ? undefined : "Build it first"}
              onClick={() => built && onReview(built.build, built.input, built.name)}
            >
              Reserve runtime
            </button>
          </div>
        </header>
        <div className="build-fields">
          <div className="field">
            <span><label htmlFor="agent-language">Language</label></span>
            <select
              id="agent-language"
              className="input"
              value={language}
              disabled={busy}
              onChange={(event) => switchLanguage(event.currentTarget.value)}
            >
              {Object.entries(agentLanguages).map(([id, choice]) => (
                <option key={id} value={id}>{choice.label}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <span><label htmlFor="agent-name">Agent name</label></span>
            <input
              {...textOptions}
              id="agent-name"
              className="input"
              value={draft.name}
              readOnly={busy}
              maxLength={48}
              aria-invalid={badName}
              onChange={(event) => edit("name", event.currentTarget.value)}
            />
            {badName && <p role="alert">Start with a letter. Use A–Z, a–z, digits or hyphens.</p>}
          </div>
          <div className="field">
            <span><label htmlFor="agent-route">Public route</label></span>
            <input
              {...textOptions}
              id="agent-route"
              className="input"
              value={draft.route}
              readOnly={busy}
              maxLength={63}
              aria-invalid={badRoute}
              onChange={(event) => edit("route", event.currentTarget.value)}
            />
            {badRoute && <p role="alert">Start with a–z. Use lowercase letters, digits or hyphens.</p>}
          </div>
        </div>
        <div className="ide">
          <div className="source">
            <div className="editor" key={language}>
              {lines && <pre aria-hidden="true" ref={gutter}>{lines}</pre>}
              <textarea
                {...textOptions}
                id="agent-source"
                ref={editor}
                readOnly={busy}
                maxLength={65536}
                value={draft.source}
                wrap="off"
                aria-label={`${label} source`}
                aria-invalid={badSource}
                aria-describedby="agent-source-info"
                onScroll={(event) => {
                  if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop;
                }}
                onChange={(event) => edit("source", event.currentTarget.value)}
              />
            </div>
            <p className="between faint small" id="agent-source-info">
              <span>{hint}</span>
              <span>{bytes(draft.source).toLocaleString()} / 65,536 B</span>
            </p>
            {badSource && <p role="alert">Enter {label} source up to 64 KiB without null characters.</p>}
          </div>
          <aside>
            <h2 ref={works} tabIndex={-1}>
              {progress ? (built ? "Previous build passed" : "Build checks") :
                built ? "It works" : failedBuild ? "It doesn’t work yet" : "Not built yet"}
            </h2>
            <Checks rows={buildChecks(!!built, failedBuild ? failure.error : undefined)} />
            <p role="status" className="soft small">{progress?.message}</p>
            {failure?.job !== "test" && problem}
            <h2 style={{ margin: "30px 0 10px" }}>Talk to it</h2>
            <TestField
              label="You say"
              id="agent-input"
              limit={1024}
              busy={busy}
              value={draft.input}
              onChange={(value) => edit("input", value)}
            />
            <TestField
              label="It should say"
              id="agent-expected"
              limit={65536}
              busy={busy}
              value={draft.expected}
              onChange={(value) => edit("expected", value)}
            />
            <div role="status">
              <p className="between soft" style={{ margin: "14px 0 3px" }}>
                <span>It says</span>
                {said !== undefined && <span className="faint small">{bytes(said).toLocaleString()} B</span>}
              </p>
              {said === undefined ?
                <p className="wide says">{unknown}</p> :
                <p className="wide says" id="agent-reply">{said}</p>}
              {said === "" && <p className="soft small">An empty reply.</p>}
            </div>
            <div className="row" style={{ marginTop: 14 }}>
              <button
                type="button"
                id="agent-test"
                className="btn"
                data-bunker-setup="test"
                disabled={busy || !built || invalid(draft.input, 1024)}
                title={built ? undefined : "Build it first"}
                onClick={() => void run("test", draft.input)}
              >
                <Ic name="play" />
                {operation === "test" ? "Sending…" : "Send"}
              </button>
            </div>
            {failure?.job === "test" && problem}
            <p className="soft small" style={{ marginTop: 18 }}>
              Peers can read all of this. Keep secrets out.
            </p>
          </aside>
        </div>
        {confirm && (
          <Sheet
            label={confirm === "close" ? "Discard drafts" : "Replace the source"}
            title={confirm === "close" ? "Discard all unsaved drafts?" : "Replace the editor contents?"}
            close={keepEditing}
            actions={
              <>
                <button type="button" className="btn" onClick={keepEditing}>
                  <Ic name="pen-line" />
                  Keep editing
                </button>
                {confirm === "close" ? (
                  <button type="button" className="btn stop" onClick={onClose}>
                    <Ic name="x" />
                    Discard
                  </button>
                ) : (
                  <button type="button" className="btn" data-bunker-setup="source" onClick={() => void run("source", language)}>
                    <Ic name="folder-open" />
                    Choose file…
                  </button>
                )}
              </>
            }
          />
        )}
      </article>
    </Part>
  );
}
