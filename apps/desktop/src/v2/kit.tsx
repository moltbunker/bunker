import { type ScreenIcon, screenIcons } from "@bunker/ui/screen-icons";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import "./kit.css";

// The building blocks of the version 2 screens. Each one draws what the
// locked drawings draw, with the same class names, so a screen reads like
// its drawing.

export type Go = (screen: string) => void;

export function Ic({ name }: { name: ScreenIcon }) {
  const Icon = screenIcons[name];
  return <Icon className="ic" aria-hidden="true" />;
}

// Wraps one screen. Every rule of the screens' style sheet hangs on it.
export function Screen({ id, full, children }: { id: string; full?: boolean; children: ReactNode }) {
  return (
    <div className={full ? "v2 screen full" : "v2 screen"} data-screen={id}>
      {full ? children : <div className="main">{children}</div>}
    </div>
  );
}

type BtnProps = {
  label: string;
  icon?: ScreenIcon;
  kind?: "" | "go" | "big" | "go big" | "stop";
  onClick?: (() => void) | undefined;
  // The feature behind this button is not switched on in this version.
  soon?: boolean;
  disabled?: boolean;
  title?: string;
  id?: string;
};

export const soonTitle = "Not switched on yet";

export function Btn({ label, icon, kind = "", onClick, soon, disabled, title, id }: BtnProps) {
  return (
    <button type="button" id={id} className={`btn ${kind}`.trim()} onClick={onClick}
      disabled={disabled || soon || !onClick} title={soon || (!onClick && !title) ? soonTitle : title}
      aria-label={title && !soon ? title : undefined}>
      {icon && <Ic name={icon} />}{label}
    </button>
  );
}

const marks = { live: "circle-check", move: "pen-line", stop: "octagon-x", off: "moon", wait: "clock" } as const;

// A state always pairs its colour with an icon and words.
export function St({ kind, label, icon }: { kind: keyof typeof marks; label: string; icon?: ScreenIcon }) {
  return <span className={`st ${kind === "wait" ? "off" : kind}`}><Ic name={icon ?? marks[kind]} />{label}</span>;
}

export function Head({ title, text, actions, children }: {
  title: ReactNode; text?: ReactNode; actions?: ReactNode; children?: ReactNode;
}) {
  return (
    <header className="head">
      <div><h1>{title}</h1>{text && <p>{text}</p>}{children}</div>
      <div className="row">{actions}</div>
    </header>
  );
}

export function Tabs({ items, on, go }: { items: readonly (readonly [string, string])[]; on: string; go: Go }) {
  return (
    <nav className="tabs" aria-label="Sections">
      {items.map(([id, label]) => (
        <button type="button" key={id} data-tab={id} aria-current={id === on ? "page" : undefined} onClick={() => go(id)}>
          {label}
        </button>
      ))}
    </nav>
  );
}

export function Seg<T extends string>({ label, options, value, set, soon }: {
  label: string; options: readonly T[]; value: T | undefined; set?: ((value: T) => void) | undefined; soon?: boolean;
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button type="button" key={o} aria-pressed={value === o} disabled={soon || !set}
          title={soon ? soonTitle : undefined} onClick={() => set?.(o)}>{o}</button>
      ))}
    </div>
  );
}

export function Line({ title, text, children }: { title: ReactNode; text?: ReactNode; children?: ReactNode }) {
  return <div className="line"><span><b>{title}</b>{text && <span className="soft">{text}</span>}</span>{children}</div>;
}

export function Toggle({ title, text, on, set, soon }: {
  title: string; text?: ReactNode; on: boolean; set?: ((on: boolean) => void) | undefined; soon?: boolean;
}) {
  return (
    <label className="line">
      <span><b>{title}</b>{text && <span className="soft">{text}</span>}</span>
      <input type="checkbox" className="switch" checked={on} disabled={soon || !set}
        title={soon ? soonTitle : undefined} onChange={(e) => set?.(e.target.checked)} />
    </label>
  );
}

export function Warn({ children }: { children: ReactNode }) {
  return <p className="note stop" style={{ marginTop: 16 }}><Ic name="triangle-alert" /><span>{children}</span></p>;
}

// Says in words why a screen is still: the feature behind it is drawn and
// built into the app, but nothing answers it yet. Every screen that has
// such a feature shows exactly one of these, near its top.
export function NotYet({ children }: { children: ReactNode }) {
  return <p className="note" data-not-yet="true" role="note"><Ic name="clock" /><span>{children}</span></p>;
}

export function Done({ icon, items }: { icon: ScreenIcon; items: readonly (ReactNode | readonly [ReactNode, ReactNode])[] }) {
  return (
    <ul className="done">
      {items.map((item, i) => {
        const [text, side] = Array.isArray(item) ? item : [item, ""];
        // biome-ignore lint/suspicious/noArrayIndexKey: a fixed list
        return <li key={i}><Ic name={icon} /><span>{text}</span><span>{side}</span></li>;
      })}
    </ul>
  );
}

export function Kv({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  return <dl className="kv">{rows.map(([k, v]) => [<dt key={`${k}-k`}>{k}</dt>, <dd key={`${k}-v`}>{v}</dd>])}</dl>;
}

// A table keeps its headings when it has nothing to list, and says so in
// one row. It never shows a made-up row.
export function Table({ head, rows, empty }: {
  head: readonly ReactNode[]; rows: readonly (readonly ReactNode[])[]; empty: string;
}) {
  return (
    <table>
      <thead><tr>{head.map((h, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: fixed columns
        <th scope="col" key={i}>{h}</th>
      ))}</tr></thead>
      <tbody>
        {rows.length === 0 && <tr><td colSpan={head.length} className="soft">{empty}</td></tr>}
        {rows.map((cells, r) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: rows have no identity of their own
          <tr key={r}>{cells.map((c, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: fixed columns
            <td key={i}>{c}</td>
          ))}</tr>
        ))}
      </tbody>
    </table>
  );
}

// A meter of something measured. Without a measurement it stays empty and
// the text says that nothing is known.
export function Cap({ name, mine = 0, held = 0, text }: { name: string; mine?: number; held?: number; text: string }) {
  return (
    <div className="cap">
      <b>{name}</b>
      <div className="meter" role="img" aria-label={`${name}: ${text}`}>
        <i className="mine" style={{ width: `${mine}%` }} /><i className="held" style={{ width: `${held}%` }} />
      </div>
      <span className="soft">{text}</span>
    </div>
  );
}

// A sheet over the screen. Escape and the first button close it, and the
// keyboard stays inside while it is open.
export function Sheet({ label, title, text, children, actions, close, wide }: {
  label: string; title: ReactNode; text?: ReactNode; children?: ReactNode; actions: ReactNode; close: () => void; wide?: boolean;
}) {
  const box = useRef<HTMLElement>(null);
  const heading = useId();
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    box.current?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); close(); }
      if (e.key !== "Tab" || !box.current) return;
      const stops = [...box.current.querySelectorAll<HTMLElement>("button:not(:disabled), input:not(:disabled), [tabindex='0']")];
      const first = stops[0], last = stops[stops.length - 1];
      if (!first || !last) { e.preventDefault(); return; }
      if (e.shiftKey && (document.activeElement === first || document.activeElement === box.current)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", key, true);
    return () => { document.removeEventListener("keydown", key, true); before?.focus?.(); };
  }, [close]);
  return (
    <div className="veil">
      <section ref={box} className={`modal owner ${wide ? "wide-owner" : ""}`.trim()} role="dialog" aria-modal="true"
        aria-label={label} aria-describedby={heading} tabIndex={-1}>
        <h2 id={heading} style={{ fontSize: 17, lineHeight: "23px" }}>{title}</h2>
        {text && <p className="soft" style={{ margin: "3px 0 18px" }}>{text}</p>}
        {children}
        <div className="row" style={{ justifyContent: "flex-end", marginTop: 22 }}>{actions}</div>
      </section>
    </div>
  );
}

// Copies a line the reader was shown. The window may not use the clipboard
// permission, so this is the copy command on a selection, which needs none.
export function copyText(text: string) {
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  area.remove();
  return ok;
}

export function CopyBtn({ text, label = "Copy" }: { text: string; label?: string }) {
  const [said, setSaid] = useState("");
  useEffect(() => {
    if (!said) return;
    const timer = window.setTimeout(() => setSaid(""), 2000);
    return () => window.clearTimeout(timer);
  }, [said]);
  return (
    <>
      <Btn label={label} icon="copy" onClick={() => setSaid(copyText(text) ? "Copied" : "Couldn’t copy. Select the text instead.")} />
      <span className="soft" role="status">{said}</span>
    </>
  );
}

// Version 2 content inside one of the older pages.
export function Part({ children }: { children: ReactNode }) {
  return <div className="v2 screen part">{children}</div>;
}

// What a number reads as when nothing has measured it.
export const unknown = "—";
