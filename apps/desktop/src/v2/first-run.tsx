import { useState } from "react";
import molt from "../../../../docs/brand/moltbot.svg?no-inline";
import { Btn, Ic, NotYet, Screen } from "./kit";
import { OwnerButton, OwnerStatus, ownerNodeStart, useOwnerAction } from "./owner-actions";
import { StartDaemon } from "./settings";
import type { PageProps } from "./view";
import "./first-run.css";

// The eyes open in the dark, then the head, the name and the tagline. The
// whole screen is one button that goes on.
export function Splash({ open }: { open: () => void }) {
  return (
    <Screen id="splash" full>
      <button type="button" className="splash" aria-label="Open MoltBunker" onClick={open}>
        <span className="face"><img src={molt} alt="" draggable={false} /><i className="eye" /><i className="eye right" /></span>
        <span className="title">MoltBunker</span>
        <span className="tag">Where AI agents live forever</span>
      </button>
      <div className="window-drag" />
    </Screen>
  );
}

const roles = [
  ["Both", "Set up your wallet, then explore hosting."],
  ["Deploy agents", "Build, sign and launch your own agents."],
  ["Provide runtime", "Review hosting options for this Mac."],
] as const;

export function Welcome({ go, view }: Pick<PageProps, "go"> & Partial<Pick<PageProps, "view">>) {
  const [role, setRole] = useState(0);
  const call = view?.bridge?.privateAction;
  const start = ownerNodeStart(view);
  const create = useOwnerAction(call, { action: "owner-create" });
  return (
    <Screen id="welcome" full>
      <div className="dusk">
        <div className="say">
          <h1>Autonomous infrastructure<br />for AI agents</h1>
          <p>Self-replicating runtime that lets AI agents clone and migrate without human intervention.</p>
          <img className="molt" src={molt} alt="" draggable={false} />
        </div>
        <div className="floor">
          <h2 id="welcome-role" style={{ fontSize: 17 }}>What will this Mac do?</h2>
          {call ? <>
            <p className="soft">{start ? "Start the local daemon to create or restore your key. You’ll choose a vault separately."
              : "Choose where to start. Creating a key opens the private signer. Hosting stays off until you enable it."}</p>
            <OwnerStatus decision={create} success="Owner key created." failure="Your new key wasn’t confirmed. Check the destination before trying again." />
          </> : <NotYet>Key creation needs the installed signer. You can still look around or open the recovery instructions.</NotYet>}
          <div className="roles" role="radiogroup" aria-labelledby="welcome-role">
            {roles.map(([name, text], index) => (
              <label key={name}><b>{name}</b><input type="radio" name="role" checked={role === index}
                disabled={create.pending} onChange={() => setRole(index)} /><span>{text}</span></label>
            ))}
          </div>
          <div className="between">
            <span className="soft">No signup. No gatekeepers. Just your key.</span>
            <span className="row">
              {call && <Btn label="Explore wallet" disabled={create.pending} onClick={() => go("quick")} />}
              <Btn label="I have a recovery kit" icon="history" kind="big" disabled={create.pending} onClick={() => go("restore")} />
              {start ? <StartDaemon start={start} /> : call ? <OwnerButton decision={create} kind="go big" done={() => go(role === 2 ? "provide" : "quick")}>
                <Ic name="key-round" />Create my key
              </OwnerButton> : <Btn label="Explore wallet" icon="wallet" kind="go big" onClick={() => go("quick")} />}
            </span>
          </div>
        </div>
      </div>
      <div className="window-drag" />
    </Screen>
  );
}
