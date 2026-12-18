import { useEffect, useRef, useState } from "react";
import { type Lane, type Span, clock } from "./agent-history";

// How long, in the words used beside a line.
export function span(secondsLong: number) {
  const s = Math.max(0, Math.round(secondsLong));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 129600) return `${Math.round(s / 3600)} hours`;
  return `${Math.round(s / 86400)} days`;
}

function label(at: number, range: number) {
  if (range <= 129600) return clock(at);
  return new Date(at * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
}

// The page is as wide as the window allows, and the text keeps its size.
function useWidth(start: number) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(start);
  useEffect(() => {
    const element = box.current;
    if (!element) return;
    const watch = new ResizeObserver(() => setWidth(Math.max(360, Math.round(element.clientWidth))));
    watch.observe(element);
    return () => watch.disconnect();
  }, []);
  return [box, width] as const;
}

export type LifeView = {
  lanes: Lane[];
  from: number;
  // The end of the reserved runtime.
  to: number;
  // The time of the last list that the daemon answered.
  seen: number;
  // False when that list is old, or the agent isn't running in it.
  fresh: boolean;
};

// A line is drawn to the last moment the daemon confirmed, never to the
// clock on the wall.
function drawn(view: LifeView, piece: Span) {
  return Math.min(piece.to ?? view.seen, view.seen);
}

export function sentence(view: LifeView) {
  return view.lanes.map(({ slot, spans }) => {
    const last = spans[spans.length - 1];
    if (!last) return `Clone ${slot} hasn't answered yet.`;
    if (last.to === undefined) {
      return view.fresh
        ? `Clone ${slot} alive since ${clock(last.from)}.`
        : `Clone ${slot} last seen alive at ${clock(view.seen)}.`;
    }
    return last.ended === "dark"
      ? `Clone ${slot} went dark at ${clock(last.to)}.`
      : `Clone ${slot} rested at ${clock(last.to)}.`;
  }).join(" ");
}

export function Lifelines({ view, names }: { view: LifeView; names: (slot: number) => string }) {
  const [box, W] = useWidth(772);
  const narrow = W < 560;
  const left = narrow ? 76 : 168;
  const right = narrow ? 8 : 132;
  const lane = 52;
  const { from, seen, fresh } = view;
  const to = Math.max(view.to, seen + 1, from + 1);
  const x = (at: number) => left + ((Math.min(Math.max(at, from), to) - from) / (to - from)) * (W - left - right);
  const y = (slot: number) => 30 + (slot - 1) * lane;
  const H = y(3) + 50;
  const now = x(seen);
  const ticks = [0.1, 0.3, 0.5, 0.7, 0.9].map((part) => from + part * (to - from));
  return (
    <div ref={box} className="lives-box">
      <svg className="lives" viewBox={`0 -14 ${W} ${H + 14}`} width={W} height={H + 14} role="img" aria-label={sentence(view)}>
        <path className="now" d={`M${now} 8V${H - 26}`} />
        <text className={fresh ? "red" : "warn"} x={now} y={0} textAnchor={now > W - 90 ? "end" : "middle"}>
          {fresh ? `Now ${clock(seen)}` : `Last checked ${clock(seen)}`}
        </text>
        {view.lanes.map(({ slot, spans }) => {
          const Y = y(slot);
          const last = spans[spans.length - 1];
          const open = last && last.to === undefined ? last : undefined;
          const state = !last ? "No answer yet"
            : open ? (fresh ? `Alive ${span(seen - open.from)}` : `Seen ${clock(seen)}`)
            : last.ended === "dark" ? `Dark since ${clock(last.to ?? seen)}` : `Resting since ${clock(last.to ?? seen)}`;
          return (
            <g key={slot}>
              <text className="b" x={0} y={Y - 1}>{names(slot)}</text>
              <text className="t2" x={0} y={Y + 15}>Clone {slot}</text>
              {!narrow && <text className={!open && last?.ended === "dark" ? "warn" : "t2"} x={W} y={Y + 4} textAnchor="end">{state}</text>}
              {spans.map((piece) => {
                const a = x(piece.from);
                const b = x(drawn(view, piece));
                const P = piece.grewFrom ? y(piece.grewFrom) : Y;
                const ended = piece.to !== undefined;
                const start = piece.grewFrom && b - a > 48
                  ? `M${a} ${P}C${a + 26} ${P} ${a + 14} ${Y} ${a + 44} ${Y}H${b}`
                  : `M${a} ${Y}H${Math.max(b, a + 1)}`;
                return (
                  <g key={piece.from}>
                    <path className={ended ? "on past" : piece.grewFrom ? "born" : "on"}
                      d={ended && piece.ended === "dark" ? `${start.replace(/H[\d.]+$/, "")}H${Math.max(b - 9, a + 1)}` : start} />
                    {ended && piece.ended === "dark" && <path className="x" d={`M${b - 5} ${Y - 5}l10 10m0 -10l-10 10`} />}
                    {piece.after !== undefined && b - a > 150 &&
                      <text className="t2" x={a + 54} y={Y - 9}>New clone in {span(piece.after)}</text>}
                  </g>
                );
              })}
              {open && fresh && <circle className="dot" cx={now} cy={Y} r={5} />}
              {open && fresh && x(to) - now > 28 && <path className="next" d={`M${now + 14} ${Y}H${x(to)}`} />}
            </g>
          );
        })}
        {ticks.map((at) => (
          <text key={at} className="t2" x={x(at)} y={H - 6} textAnchor="middle">{label(at, to - from)}</text>
        ))}
      </svg>
    </div>
  );
}

// The small version for the list: three lines, no labels.
export function SmallLife({ view }: { view: LifeView }) {
  const { from, seen } = view;
  const end = Math.max(seen, from + 1);
  const x = (at: number) => 2 + ((Math.min(Math.max(at, from), end) - from) / (end - from)) * 396;
  const y = (slot: number) => 8 + (slot - 1) * 14;
  const empty = view.lanes.every((lane) => lane.spans.length === 0);
  return (
    <svg className="life" viewBox="0 0 400 44" preserveAspectRatio="none" aria-hidden="true">
      {empty && <path className="none" d="M2 22H398" />}
      {view.lanes.flatMap(({ slot, spans }) => spans.map((piece) => {
        const Y = y(slot);
        const a = x(piece.from);
        const b = x(drawn(view, piece));
        if (piece.to !== undefined && piece.ended === "dark") {
          return <path key={`${slot}-${piece.from}`} className="gone"
            d={`M${a} ${Y}H${Math.max(b - 10, a)}M${b - 5} ${Y - 5}l10 10m0-10l-10 10`} />;
        }
        const P = piece.grewFrom ? y(piece.grewFrom) : Y;
        return <path key={`${slot}-${piece.from}`} className={piece.to === undefined && view.fresh ? undefined : "past"}
          d={piece.grewFrom && b - a > 40 ? `M${a} ${P}C${a + 20} ${P} ${a + 10} ${Y} ${a + 34} ${Y}H${b}` : `M${a} ${Y}H${Math.max(b, a + 1)}`} />;
      }))}
    </svg>
  );
}
