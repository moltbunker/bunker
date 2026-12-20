import { useRef, useState } from "react";
import { type AskAnswer, type AskCall, type AskError, askReply, maxAskBytes, validAsk } from "../ask-bridge";
import type { WasmFleet } from "../wasm-bridge";
import { Btn, Ic, St, Warn } from "./kit";

const failures: Record<AskError, string> = {
  busy: "The agent or this window is busy. Try again in a moment.",
  cancelled: "Message cancelled.",
  denied: "The node refused this request. Check the desktop permissions.",
  unavailable: "The node didn’t answer. Check the connection.",
  failed: "The reply couldn’t be verified.",
  stale: "The agent or node changed. Check the current release.",
  timeout: "The request timed out. The hosts may have received it.",
  invalid: "Check the selected route and public message.",
};
const body = {
  whiteSpace: "pre-wrap", overflowWrap: "anywhere", userSelect: "text", maxHeight: "24vh", overflowY: "auto",
} as const;

export function TalkAnswer({ answer, input }: { answer: AskAnswer; input: string }) {
  return (
    <div className="stack" style={{ minWidth: 0 }}>
      <p className="you" style={body} dir="auto">{input}</p>
      <p className="it" id="agent-talk-reply" style={body} dir="auto">
        {answer.reply === undefined ? `Binary or non-printable reply · ${answer.bytes} bytes` : answer.reply || "Empty reply"}
      </p>
      <small>Route {answer.route} · Clone {answer.slot} · Host <code title={answer.provider}>{answer.provider.slice(0, 12)}…</code></small>
    </div>
  );
}

export function AgentTalk({ fleet, fresh, ask }: { fleet: WasmFleet; fresh: boolean; ask: AskCall }) {
  const [route, setRoute] = useState(fleet.routes[0] ?? "");
  const [input, setInput] = useState("");
  const [last, setLast] = useState<{ answer: AskAnswer; input: string }>();
  const [error, setError] = useState<AskError>();
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const request = { agent: fleet.agent, release: fleet.release, route, input };
  const enabled = fresh && fleet.active && fleet.running && fleet.routes.includes(route);
  const valid = validAsk(request);
  const reason = pending ? "Wait for the current request." : !fresh ? "Waiting for a fresh agent list."
    : !enabled ? "This agent must be running and activated." : undefined;
  const hint = reason ?? (!valid ? "Use printable text up to 256 KiB." : !input ? "Enter a public message to send." : undefined);

  async function send() {
    if (hint || busy.current) return;
    busy.current = true;
    setPending(true);
    setError(undefined);
    try {
      const result = askReply(await ask(request));
      if (!result.ok) return setError(result.error);
      const slot = fleet.slots[result.slot - 1];
      if (result.agent !== fleet.agent || result.release !== fleet.release || result.route !== route ||
          !slot || (slot.provider !== result.provider && slot.spare !== result.provider)) return setError("stale");
      setLast({ answer: result, input });
      setInput("");
    } catch {
      setError("unavailable");
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return (
    <div className="talk" style={{ gap: 12 }}>
      <Warn>Hosts can read your message and the reply. Never include a key, password or other secret.</Warn>
      <div role="status" style={{ minWidth: 0 }}>
        {pending ? <St kind="wait" label="Waiting for approval or a reply…" />
          : error ? <St kind={error === "cancelled" ? "off" : "stop"} label={failures[error]} />
          : last ? <TalkAnswer {...last} /> : <p className="soft">Nothing said yet.</p>}
      </div>
      <label className="row">
        <span>Route</span>
        <select id="agent-talk-route" className="input grow" disabled={!!reason} title={reason}
          value={route} onChange={event => setRoute(event.target.value)}>
          {fleet.routes.map(name => <option key={name} value={name}>{name}</option>)}
        </select>
      </label>
      <label className="field">
        <span>Public message</span>
        <textarea id="agent-talk-input" className="input" rows={2} value={input} disabled={!!reason} title={reason}
          placeholder={`Say something to ${fleet.name}`} aria-invalid={!valid} autoComplete="off" autoCorrect="off"
          autoCapitalize="off" spellCheck={false} onChange={event => setInput(event.target.value)} />
      </label>
      <div className="between">
        <small>{hint ?? `${new TextEncoder().encode(input).length} of ${maxAskBytes} bytes`}</small>
        <div className="row">
          {(last || error) && <Btn label="Clear" disabled={pending}
            onClick={() => { setLast(undefined); setError(undefined); setInput(""); }} />}
          <button type="button" className="btn" disabled={!!hint} title={hint} id="agent-talk-send"
            data-bunker-ask="send" data-bunker-agent={fleet.agent} data-bunker-release={fleet.release}
            data-bunker-route={route} onClick={send}><Ic name="play" />Send</button>
        </div>
      </div>
    </div>
  );
}
