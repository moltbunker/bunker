import { useEffect, useRef, useState } from "react";
import { Done, Ic, Kv, Part, St } from "./v2/kit";
import { type WasmBuild, agentLanguages, trialSeconds } from "./wasm-setup";
import "./v2/sign.css";

type ProbeStatus = "checking" | "match" | "mismatch" | "invalid" | "unavailable";

// Give immediate feedback without sending intermediate keystrokes to main.
// The deployment command checks the exact bytes again before signing.
function useProbe(input: string, expected: string): ProbeStatus {
  const [check, setCheck] = useState<{ input: string; expected: string; status: ProbeStatus }>();
  useEffect(() => {
    let active = true;
    const verify = async (): Promise<ProbeStatus> => {
      const bytes = new TextEncoder().encode(input);
      if (bytes.length > 1024 || /[\0\p{Cs}]/u.test(input)) return "invalid";
      const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const hex = Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");
      return hex === expected ? "match" : "mismatch";
    };
    void verify()
      .catch(() => "unavailable" as const)
      .then((status) => {
        if (active) setCheck({ input, expected, status });
      });
    return () => {
      active = false;
    };
  }, [input, expected]);
  return check?.input === input && check.expected === expected ? check.status : "checking";
}

function compact(id: string) {
  return `${id.slice(0, 10)}…${id.slice(-6)}`;
}

const waiting = "Wait for this step to finish first";

// Why the owner can't sign yet, in the words of what is missing.
export function missing(busy: boolean, owner: string | undefined, probe: ProbeStatus, input: string) {
  if (busy) return waiting;
  const steps = [
    {
      checking: "wait for the test input to be checked",
      match: "",
      mismatch: input ? "correct the test input" : "enter the test input",
      invalid: "correct the test input",
      unavailable: "reopen this build",
    }[probe],
    owner ? "" : "create or open your vault",
  ].filter(Boolean).join(" and ");
  return steps ? `${steps.charAt(0).toUpperCase()}${steps.slice(1)} first` : undefined;
}

export function WasmDraft({
  build,
  name,
  initialInput,
  owner,
  busy,
  onSetup,
  leave,
}: {
  build: WasmBuild;
  // What the agent will be called.
  name?: string | undefined;
  initialInput?: string | undefined;
  owner: string | undefined;
  busy: boolean;
  onSetup: (...args: ["inspect" | "new-owner" | "open-owner"] | ["release", string]) => void;
  // Goes back without signing.
  leave?: (() => void) | undefined;
}) {
  const [input, setInput] = useState(initialInput ?? "");
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    title.current?.focus();
  }, []);
  const probe = useProbe(input, build.input);
  const language = build.website ? "Website" : agentLanguages[build.language ?? "c"].label;
  const status = {
    checking: "Checking input…",
    match: input ? "Matches the build receipt" : "The build used an empty input",
    mismatch: input
      ? "Input differs from the build test. Check spaces and line breaks."
      : "Enter the exact text used in the build test.",
    invalid: "Use valid text up to 1,024 UTF-8 bytes without null characters.",
    unavailable: "The input could not be verified. Reopen this build.",
  }[probe];
  const wrong = probe === "invalid" || (probe === "mismatch" && !!input);
  const why = missing(busy, owner, probe, input);
  const held = busy ? waiting : undefined;
  return (
    <Part>
      <article id="wasm-draft" className="sign" aria-label="Review and sign your agent">
        <div className="body half">
          <div>
            <section className="sec">
              <h2 ref={title} tabIndex={-1} style={{ marginBottom: 8 }}>You’re signing</h2>
              <Kv rows={[
                ...(name ? [["Agent", name] as const] : []),
                ["Built as", <span key="built" className="wasm-caption">{language} · Public WASM · This Mac</span>],
                ["Lifetime", `${trialSeconds / 60} minutes`],
                ["Clones", "Three, each with a spare, on this Mac"],
                ["Visibility", build.website ? "Clones can read every file" : "Only computers you invited"],
                ["Payment", "Nothing is charged in this version"],
                ["Fingerprint", <span key="print" className="code">{compact(build.component)}</span>],
              ]} />
              <p className="soft" style={{ marginTop: 8 }}>
                Route <code>{build.route}</code> · Compare these hashes with your trusted build records.
              </p>
              <details id="wasm-build-evidence">
                <summary>
                  Review SHA-256 digests
                  <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
                    <path d="m3 6 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="1.5" />
                  </svg>
                </summary>
                <Kv rows={([
                  ["Component", build.component],
                  ["Receipt", build.receipt],
                  ["Source", build.source],
                  ["Test input", build.input],
                  ["Expected reply", build.expected],
                ] as const).map(([label, digest]) => [label, <span key={label} className="code">{digest}</span>] as const)} />
              </details>
            </section>
            <section className="sec">
              <div className="between" style={{ marginBottom: 10 }}>
                <h2>Before you sign</h2>
                <button
                  type="button"
                  id="wasm-inspect"
                  className="btn quiet"
                  data-bunker-setup="inspect"
                  disabled={busy}
                  title={held}
                  onClick={() => onSetup("inspect")}
                >
                  <Ic name="package" />
                  Change build…
                </button>
              </div>
              <div className="field">
                <span>
                  <label htmlFor="wasm-probe">Public test input</label>
                </span>
                <p id="wasm-probe-note" className="soft">
                  {build.website ? "Each clone must return the same website manifest. All files in the package are public."
                    : "Peers can read this text. Never enter a secret or passphrase here."}
                </p>
                <textarea
                  id="wasm-probe"
                  className="input"
                  rows={2}
                  maxLength={1024}
                  value={input}
                  readOnly={busy || build.website}
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                  aria-describedby="wasm-probe-note wasm-probe-status"
                  aria-invalid={wrong}
                  onChange={(event) => setInput(event.currentTarget.value)}
                />
                <p role="status" id="wasm-probe-status" data-status={probe}>
                  {probe === "match" || wrong || probe === "unavailable" ? (
                    <St kind={probe === "match" ? "live" : "stop"} icon={probe === "match" ? "check" : "triangle-alert"} label={status} />
                  ) : (
                    <span className="soft">{status}</span>
                  )}
                </p>
              </div>
              <div className="between" style={{ margin: "22px 0 6px" }}>
                <b>Owner vault</b>
                <span className="row">
                  <button
                    type="button"
                    id="wasm-new-owner"
                    className="btn"
                    data-bunker-setup="new-owner"
                    disabled={busy}
                    title={held}
                    onClick={() => onSetup("new-owner")}
                  >
                    <Ic name="plus" />
                    Create vault…
                  </button>
                  <button
                    type="button"
                    id="wasm-open-owner"
                    className="btn"
                    data-bunker-setup="open-owner"
                    disabled={busy}
                    title={held}
                    onClick={() => onSetup("open-owner")}
                  >
                    <Ic name="lock" />
                    Open vault…
                  </button>
                </span>
              </div>
              {owner ? (
                <dl className="kv" id="wasm-owner" aria-live="polite">
                  <dt>Public key</dt>
                  <dd className="code">{owner}</dd>
                </dl>
              ) : (
                <p className="soft">
                  Keep the encrypted vault separate from your builds. Enter your passphrase only in
                  the native signing window.
                </p>
              )}
            </section>
          </div>
          <section>
            <h2 style={{ marginBottom: 8 }}>What it can do</h2>
            <Done icon="check" items={["Answer anyone who talks to it", "Clone itself when a clone fails"]} />
            <h2 style={{ margin: "26px 0 8px" }}>What it can’t do</h2>
            <Done icon="x" items={["Open files on any node", "Reach the internet by itself", "Spend anything"]} />
          </section>
        </div>
        <footer className="foot">
          <span className="grow soft">
            Sign the release to start three clones. They answer nobody until you sign activation, once
            all three are ready.
          </span>
          {leave && (
            <button type="button" id="wasm-not-now" className="btn" disabled={busy} title={held} onClick={leave}>
              Not now
            </button>
          )}
          <button
            type="button"
            id="wasm-release"
            className="btn go"
            data-bunker-setup="release"
            disabled={!!why}
            title={why}
            onClick={() => onSetup("release", input)}
          >
            <Ic name="key-round" />
            Sign and reserve
          </button>
        </footer>
      </article>
    </Part>
  );
}
