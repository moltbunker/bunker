import molt from "../../../../docs/brand/moltbot.svg?no-inline";
import { Btn, NotYet, Screen } from "./kit";
import type { ScreenId } from "./view";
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
  ["Both", "Deploy your agents and earn by hosting others."],
  ["Deploy agents", "Build, sign and launch. From $1 a month."],
  ["Provide runtime", "Stake BUNKER, host agents and get paid."],
] as const;

export function Welcome({ go }: { go: (screen: ScreenId) => void }) {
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
          <NotYet>Your choice isn’t stored yet, and no key is made from this window. The buttons only open the next screens.</NotYet>
          <div className="roles" role="radiogroup" aria-labelledby="welcome-role">
            {roles.map(([name, text], index) => (
              <label key={name}><b>{name}</b><input type="radio" name="role" defaultChecked={index === 0} /><span>{text}</span></label>
            ))}
          </div>
          <div className="between">
            <span className="soft">No signup. No gatekeepers. Just your key.</span>
            <span className="row">
              <Btn label="I have a recovery kit" icon="history" kind="big" onClick={() => go("restore")} />
              <Btn label="Create my key" icon="key-round" kind="go big" onClick={() => go("quick")} />
            </span>
          </div>
        </div>
      </div>
      <div className="window-drag" />
    </Screen>
  );
}
