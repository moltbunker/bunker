import { FileCode, FileText, X } from "@bunker/ui/icons";
import { useEffect, useRef, useState } from "react";
import type { DesktopBridge, DeveloperFile, DeveloperKind } from "./bridge";
import { sanitizeOutput } from "./developer-output";
import "./developer.css";

type FileView = Extract<DeveloperFile, { state: "opened" }>;
const names = {
  rs: "Rust",
  ts: "TypeScript",
  wit: "WebAssembly interfaces",
  yaml: "YAML",
  log: "Build log",
};
const errors = {
  source:
    "Select a local, readable source file you own, up to 128 KiB. Linked, hidden or shared writable files cannot be opened.",
  output:
    "Select a private local .log file you own, up to 64 KiB. Check the file permissions and try again.",
  busy: "Finish the current selection or wait a minute before opening more files.",
};

function blockInput(event: Event) {
  event.preventDefault();
  event.stopImmediatePropagation();
}

function Viewer({ file }: { file: FileView }) {
  const box = useRef<HTMLDivElement>(null);
  const [state, report] = useState<"opening" | "ready" | "failed">("opening");

  useEffect(() => {
    const host = box.current;
    if (!host) return;
    let active = true;
    let cleanup: (() => void) | undefined;
    const prohibited = ["paste", "cut", "drop", "dragover", "contextmenu", "auxclick"];
    for (const name of prohibited) host.addEventListener(name, blockInput, true);
    async function show(container: HTMLElement) {
      const library =
        file.kind === "source"
          ? await import("./developer-source")
          : await import("./developer-terminal");
      if (!active) return;
      cleanup = library.display(container, file.text, file.extension);
      report("ready");
    }
    void show(host).catch(() => {
      if (active) report("failed");
    });
    return () => {
      active = false;
      for (const name of prohibited) host.removeEventListener(name, blockInput, true);
      cleanup?.();
      host.replaceChildren();
    };
  }, [file]);

  return (
    <>
      <div
        ref={box}
        className="developer-view"
        aria-busy={state === "opening"}
        hidden={state === "failed"}
      />
      {state === "opening" && (
        <p className="developer-message" role="status">
          Opening local viewer…
        </p>
      )}
      {state === "failed" && (
        <p className="developer-message" role="alert">
          Couldn’t load the viewer. Close this file and reopen it.
        </p>
      )}
    </>
  );
}

export function Developer({ client }: { client: Pick<DesktopBridge, "openDeveloperFile"> }) {
  const [selection, select] = useState<FileView & { id: number }>();
  const [choosing, setChoosing] = useState(false);
  const [message, showMessage] = useState("");
  const first = useRef<HTMLButtonElement>(null);
  const sequence = useRef(0);
  useEffect(
    () => () => {
      sequence.current++;
    },
    [],
  );

  async function open(kind: DeveloperKind) {
    if (choosing) return;
    const token = ++sequence.current;
    setChoosing(true);
    showMessage("");
    try {
      const reply = await client.openDeveloperFile(kind);
      if (token !== sequence.current || reply.state === "cancelled") return;
      if (reply.state !== "opened" || reply.kind !== kind) {
        showMessage(reply.state === "busy" ? errors.busy : errors[kind]);
        return;
      }
      const text = kind === "output" ? sanitizeOutput(reply.text) : reply.text;
      select({ ...reply, text, id: token });
    } catch {
      if (token === sequence.current) showMessage(errors[kind]);
    } finally {
      if (token === sequence.current) setChoosing(false);
    }
  }

  return (
    <section className="developer-page" aria-labelledby="developer-title">
      <div className="developer-top">
        <div>
          <h1 id="developer-title">Developer console</h1>
          <p>Inspect a local file without running it.</p>
        </div>
        <div className="developer-actions">
          <button
            type="button"
            ref={first}
            id="open-source"
            data-bunker-open="source"
            disabled={choosing}
            onClick={() => void open("source")}
          >
            <FileCode aria-hidden="true" />
            Open source
          </button>
          <button
            type="button"
            id="open-output"
            data-bunker-open="output"
            disabled={choosing}
            onClick={() => void open("output")}
          >
            <FileText aria-hidden="true" />
            Open log
          </button>
        </div>
      </div>
      {message && (
        <p className="developer-error" role="alert">
          {message}
        </p>
      )}
      <article className="developer-pane">
        <div className="developer-bar">
          <span>{selection ? names[selection.extension] : "Local files"}</span>
          <span className="developer-mode">
            {selection?.kind === "output" ? "Filtered output" : "Read only"}
          </span>
          {selection && (
            <button
              type="button"
              id="close-file"
              disabled={choosing}
              onClick={() => {
                select(undefined);
                showMessage("");
                first.current?.focus();
              }}
            >
              <X aria-hidden="true" />
              Close file
            </button>
          )}
        </div>
        {selection ? (
          selection.text ? (
            <Viewer key={selection.id} file={selection} />
          ) : (
            <p className="developer-message" role="status">
              No displayable text in this file.
            </p>
          )
        ) : (
          <div className="developer-empty">
            <svg
              viewBox="0 0 96 76"
              width="96"
              height="76"
              fill="none"
              stroke="currentColor"
              aria-hidden="true"
            >
              <rect x="7" y="8" width="82" height="60" rx="8" strokeWidth="2" />
              <path d="M7 25h82M16 17h4m4 0h4m4 0h4" strokeWidth="2" />
              <path
                d="m25 36 10 9-10 9m18-1h18"
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <h2>Choose a file to inspect</h2>
            <p>
              Open Rust, TypeScript, WIT or YAML up to 128 KiB,
              <br />
              or a private .log file up to 64 KiB.
            </p>
          </div>
        )}
      </article>
      <div className="developer-foot" role="status">
        <span>
          {selection?.kind === "output"
            ? "Up to 256 lines · 160 columns per line"
            : selection
              ? "Source stays in this window"
              : "Select only files you’re comfortable displaying."}
        </span>
        <span>{selection ? "Leaving Console closes the file" : "No shell access"}</span>
      </div>
    </section>
  );
}
