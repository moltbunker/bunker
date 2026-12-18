import { FileText, Search } from "@bunker/ui/icons";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import {
  type DesktopBridge,
  type LocalPaperResult,
  type LocalPaperRoute as Route,
  validLocalPaperInput,
} from "./bridge";
import "./local-paper.css";

type Client = Pick<DesktopBridge, "queryLocalPaper" | "onReadInvalidated">;
type Session = Pick<NodeStatus, "profile" | "generation">;
type Failure = Extract<LocalPaperResult, { ok: false }>["error"];

const problems: Record<Failure, string> = {
  invalid: "Enter a search term of up to 256 UTF-8 bytes without control characters.",
  busy: "The local worker is busy. Wait a moment and try again.",
  unavailable: "The paper index is unavailable. Check your node status and try again.",
  timeout: "The request timed out. Try again when the node is ready.",
  denied: "This node has not granted desktop access to the paper index.",
  incompatible: "The paper index returned an unexpected response. Check your installation.",
  native: "The local connector is unavailable. Check your installation.",
  stale: "The node session changed. Run a new search.",
  missing: "This paper is no longer available. Run a new search.",
};

type Result = { error: Failure } | { ids: string[] } | { title: string };

// Accept plain public text for this exact boot and route. Search results
// become arguments to a second operation, so validate the entire ordered list.
export function paperResult(session: Session, route: Route, reply: LocalPaperResult): Result {
  if (!reply.ok)
    return { error: Object.hasOwn(problems, reply.error) ? reply.error : "incompatible" };
  if (reply.profile !== session.profile || reply.generation !== session.generation)
    return { error: "stale" };
  if (reply.route !== route || typeof reply.reply !== "string") return { error: "incompatible" };
  const text = reply.reply;
  if (route === "search") {
    if (text.length > 4999) return { error: "incompatible" };
    const ids = text === "" ? [] : text.split("\n");
    if (ids.some((id, i) => !/^p[0-9]{3}$/.test(id) || id <= (ids[i - 1] ?? "")))
      return { error: "incompatible" };
    return { ids };
  }
  if (
    !text ||
    text.length > 65536 ||
    /[\uFFFD\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(text) ||
    new TextEncoder().encode(text).length > 65536
  )
    return { error: "incompatible" };
  return { title: text };
}

export function LocalPaper({ connection, client }: { connection: Connection; client: Client }) {
  if (connection.state !== "online" || connection.status.localPaper !== true) return null;
  const session = connection.status;
  if (session.state !== "ready") {
    return (
      <article className="local-paper">
        <h2>Paper index</h2>
        <p role="status">Search is paused until the local node is ready.</p>
      </article>
    );
  }
  return (
    <PaperSearch
      key={`${session.profile}/${session.generation}`}
      session={session}
      client={client}
    />
  );
}

function PaperSearch({ session, client }: { session: Session; client: Client }) {
  const [query, setQuery] = useState("");
  const [ids, setIDs] = useState<string[]>();
  const [paper, setPaper] = useState<{ id: string; title: string }>();
  const [failure, setFailure] = useState<Failure>();
  const [pending, setPending] = useState<Route>();
  const flight = useRef<{ invalidated: boolean } | undefined>(undefined);

  const edit = useCallback((value: string) => {
    if (flight.current) flight.current.invalidated = true;
    setQuery(value);
    setIDs(undefined);
    setPaper(undefined);
    setFailure(undefined);
  }, []);

  useLayoutEffect(() => {
    const release = client.onReadInvalidated(() => edit(""));
    return () => {
      release();
      flight.current = undefined;
    };
  }, [client, edit]);

  async function read(route: Route, value: string) {
    if (flight.current || !validLocalPaperInput(route, value)) return;
    if (route === "document" && !ids?.includes(value)) return;
    const request = { invalidated: false };
    flight.current = request;
    setPending(route);
    setFailure(undefined);
    setPaper(undefined);
    if (route === "search") setIDs(undefined);
    try {
      const response = await client.queryLocalPaper(route, value);
      if (flight.current !== request || request.invalidated) return;
      const result = paperResult(session, route, response);
      if ("error" in result) {
        setFailure(result.error);
        if (result.error === "stale" || result.error === "denied") setIDs(undefined);
      } else if ("ids" in result) setIDs(result.ids);
      else setPaper({ id: value, title: result.title });
    } catch {
      if (flight.current === request && !request.invalidated) setFailure("unavailable");
    } finally {
      if (flight.current === request) {
        flight.current = undefined;
        setPending(undefined);
      }
    }
  }

  const valid = validLocalPaperInput("search", query) && !!query.trim();
  const invalid = query !== "" && !valid;
  const error = invalid ? "invalid" : failure;
  return (
    <article aria-labelledby="local-paper-heading" className="local-paper">
      <h2 id="local-paper-heading">Paper index</h2>
      <search aria-labelledby="local-paper-heading">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (valid) void read("search", query);
          }}
        >
          <label htmlFor="local-paper-query">Search public titles on this Mac</label>
          <div className="paper-controls">
            <input
              type="search"
              id="local-paper-query"
              value={query}
              maxLength={257}
              autoComplete="off"
              spellCheck={false}
              placeholder="Try “search”"
              aria-invalid={invalid}
              aria-describedby={invalid ? "local-paper-feedback" : undefined}
              onPaste={(event) => {
                // Single-line inputs silently strip pasted newlines.
                if (/\p{Cc}/u.test(event.clipboardData.getData("text"))) {
                  event.preventDefault();
                  edit("");
                  setFailure("invalid");
                }
              }}
              onChange={(event) => edit(event.currentTarget.value)}
            />
            <button
              type="submit"
              id="local-paper-search"
              disabled={!valid}
              aria-disabled={!!pending || !valid}
            >
              <Search aria-hidden="true" />
              Search
            </button>
          </div>
        </form>
      </search>
      <p role="status" id="local-paper-feedback" className={error ? "paper-problem" : undefined}>
        {error
          ? problems[error]
          : pending === "search"
            ? "Searching…"
            : pending === "document"
              ? "Opening paper…"
              : ids?.length === 0
                ? "No papers found. Try a different term."
                : ids
                  ? `${ids.length} ${ids.length === 1 ? "match" : "matches"}`
                  : null}
      </p>
      {ids && ids.length > 0 && (
        <ul aria-label="Matching papers">
          {ids.map((id) => (
            <li key={id}>
              <button
                type="button"
                data-paper-id={id}
                aria-label={`Open paper ${id}`}
                aria-disabled={!!pending}
                aria-pressed={paper?.id === id}
                onClick={() => void read("document", id)}
              >
                <FileText aria-hidden="true" />
                {id}
              </button>
            </li>
          ))}
        </ul>
      )}
      <div id="local-paper-document" aria-live="polite" aria-atomic="true">
        {paper && (
          <>
            <strong>{paper.id}</strong> {paper.title}
          </>
        )}
      </div>
    </article>
  );
}
