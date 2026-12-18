import { useEffect, useState } from "react";
import { Ic } from "./kit";
import "./menubar.css";

// The window under the menu bar icon. It has no bridge to the daemon: the
// main process tells it what to show, and a press asks the main process by
// trying to go to a fixed address, which that process stops and reads.
type MenuState = { title: string; sub: string; canStop: boolean };

function read(detail: unknown): MenuState | undefined {
  if (!detail || typeof detail !== "object") return undefined;
  const { title, sub, canStop } = detail as Record<string, unknown>;
  if (typeof title !== "string" || typeof sub !== "string" || typeof canStop !== "boolean") return undefined;
  if (title.length > 80 || sub.length > 120) return undefined;
  return { title, sub, canStop };
}

let latest: MenuState = { title: "MoltBunker", sub: "Checking your daemon", canStop: false };
const hearers = new Set<(state: MenuState) => void>();
// Listen from the first moment, so a state that arrives before the first
// paint is not lost.
if (typeof window !== "undefined") {
  window.addEventListener("bunker-menu", (event) => {
    const next = read((event as CustomEvent<unknown>).detail);
    if (!next) return;
    latest = next;
    for (const hear of hearers) hear(next);
  });
}

function ask(name: "home" | "wallet" | "provide" | "tor" | "stop-work") {
  window.location.href = `bunker-app://desktop/menu/${name}`;
}

export function MenuBar() {
  const [state, setState] = useState(latest);
  useEffect(() => {
    setState(latest);
    hearers.add(setState);
    return () => void hearers.delete(setState);
  }, []);
  return (
    <div className="v2 screen full" data-screen="menubar">
      <section className="pop" aria-label="MoltBunker menu">
        <div className="sky" aria-live="polite">
          <h2>{state.title}</h2>
          <p className="soft" style={{ marginTop: 4 }}>{state.sub}</p>
        </div>
        <ul>
          <li><button type="button" onClick={() => ask("wallet")}><Ic name="wallet" />Wallet<span>None yet</span></button></li>
          <li><button type="button" onClick={() => ask("provide")}><Ic name="cpu" />Earned today<span>Nothing yet</span></button></li>
          <li><button type="button" onClick={() => ask("tor")}><Ic name="eye-off" />Tor<span>Off</span></button></li>
          <li style={{ marginTop: 8 }}><button type="button" onClick={() => ask("home")}><Ic name="shield" />Open MoltBunker</button></li>
          <li>
            <button type="button" disabled={!state.canStop} onClick={() => ask("stop-work")}
              title={state.canStop ? undefined : "The daemon isn’t taking work right now"}>
              <Ic name="moon" />Stop taking work
            </button>
          </li>
        </ul>
      </section>
    </div>
  );
}
