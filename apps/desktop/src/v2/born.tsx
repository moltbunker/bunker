import molt from "../../../../docs/brand/moltbot.svg?no-inline";
import { useEffect, useState } from "react";
import { Btn, Screen, copyText } from "./kit";

// Where the three branches end, in the picture's own units.
const ends = [190, 550, 910] as const;

// The moment an agent comes alive. It covers the window once, when all
// three clones have answered, and leads on to the agent's page.
export function Born({ name, where, open }: { name: string; where: string; open: () => void }) {
  const command = `bunker ask ${name}`;
  const [said, setSaid] = useState("");
  useEffect(() => {
    if (!said) return;
    const timer = window.setTimeout(() => setSaid(""), 2000);
    return () => window.clearTimeout(timer);
  }, [said]);
  return (
    <Screen id="born" full>
      <div className="dusk">
        <div className="born-stage">
          <div>
            <h1 id="wasm-title">{name} is alive</h1>
            <p>Three clones, each with a signed spare. It keeps running after you quit MoltBunker.</p>
          </div>
          <svg className="lives" viewBox="0 0 1100 420" aria-hidden="true">
            {ends.map((x, i) => (
              <g key={x}>
                <path className="born grow" pathLength={1} d={`M550 208C550 290 ${x} 240 ${x} 338`} />
                <g className="late">
                  <circle className="dot" cx={x} cy={338} r={7} />
                  <text className="b" style={{ fontSize: 16 }} x={x} y={374} textAnchor="middle">Clone {i + 1}</text>
                  <text className="t2" style={{ fontSize: 14 }} x={x} y={396} textAnchor="middle">{where}</text>
                </g>
              </g>
            ))}
            <image href={molt} x={425} y={20} width={250} height={200} />
          </svg>
          <div>
            <div className="row" style={{ justifyContent: "center", gap: 14 }}>
              <Btn label="Copy its command" icon="copy" kind="big"
                onClick={() => setSaid(copyText(command) ? "Copied" : `Couldn’t copy. Type: ${command}`)} />
              <Btn id="wasm-meet" label={`Open ${name}`} kind="go big" onClick={open} />
            </div>
            <p className="small" role="status" style={{ minHeight: 20, marginTop: 8 }}>{said}</p>
          </div>
        </div>
      </div>
      <div className="window-drag" />
    </Screen>
  );
}
