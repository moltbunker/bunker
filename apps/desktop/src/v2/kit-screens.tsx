import type { ReactNode } from "react";
import { Btn, CopyBtn, Done, NotYet, Screen, Warn } from "./kit";
import type { PageProps } from "./view";
import "./first-run.css";

type Nav = Pick<PageProps, "go">;

// The twelve words are shown and typed only in a terminal, by the signer.
// This window never holds them. Where a screen would show or ask for words
// it names the command instead, and copying that command is all it does.
function Command({ run, children }: { run: string; children: ReactNode }) {
  return (
    <div>
      <p className="soft">{children}</p>
      <div className="term"><span>{run}</span></div>
      <div className="row" style={{ marginTop: 10 }}><CopyBtn text={run} /></div>
    </div>
  );
}

function Make({ go }: Nav) {
  return (
    <div className="first-cols">
      <div>
        <h1>One kit brings everything back</h1>
        <p className="lead">Write these words down and keep them away from this Mac.</p>
        <NotYet>Today the kit brings back your owner key only. The rest of the list, Print and Hide words aren’t switched on yet.</NotYet>
        <Command run="bunker kit make">Your twelve words show only in a terminal, never in this window. Run this to see them and check them:</Command>
        <div className="row" style={{ marginTop: 28 }}>
          <Btn label="I saved it" kind="go big" onClick={() => go("kitcheck")} />
          <Btn label="Print" kind="big" soon />
          <Btn label="Hide words" icon="eye-off" kind="big" soon />
          <Btn label="Not now" kind="big" onClick={() => go("home")} />
        </div>
      </div>
      <div>
        <h2>It brings back</h2>
        <Done icon="check" items={["Your owner key", "Your wallet", "Your private data", "Your names"]} />
        <Warn>We can’t reset it for you. Lose this Mac and the kit, and your wallet and private data are gone for good. Anyone with these words has everything.</Warn>
      </div>
    </div>
  );
}

function Check({ go }: Nav) {
  return (
    <div className="first-cols">
      <div>
        <h1>Let’s check it</h1>
        <p className="lead">Type three of the words from your kit.</p>
        <NotYet>Checking a kit from this window and adding a second device aren’t switched on yet. The check works today in a terminal.</NotYet>
        <Command run="bunker kit check">
          You type them in a terminal, never in this window. Making a kit already asks for three of its words. To check it again later, run this. It asks for all twelve:
        </Command>
        <div className="row" style={{ marginTop: 28 }}>
          <Btn label="Check my kit" kind="go big" soon />
          <Btn label="Show the words again" kind="big" onClick={() => go("kit")} />
        </div>
      </div>
      <div>
        <h2>Want a second way back?</h2>
        <p className="soft" style={{ margin: "6px 0 14px" }}>Add another Mac or Linux computer you own. It can unlock your data too.</p>
        <Btn label="Add a device" icon="laptop" soon />
      </div>
    </div>
  );
}

function Restore({ go }: Nav) {
  return (
    <div className="first-cols">
      <div>
        <h1>Welcome back</h1>
        <p className="lead">Type the words from your recovery kit, in order.</p>
        <NotYet>Bringing a kit back from this window isn’t switched on yet. Today the terminal command brings back your owner key only, and nothing else in the list is live.</NotYet>
        <Command run="bunker kit restore">
          You type them in a terminal, never in this window. It works on a Mac that has no owner key yet. Run this:
        </Command>
        <div className="row" style={{ marginTop: 28 }}>
          <Btn label="Bring it all back" icon="history" kind="go big" soon />
          <Btn label="I don’t have a kit" kind="big" onClick={() => go("welcome")} />
        </div>
      </div>
      <div>
        <h2>What comes back</h2>
        <Done icon="check" items={["Your keys and wallet", "Your agents and their names", "Private data that’s still kept"]} />
        <p className="soft" style={{ marginTop: 16 }}>An old Mac with the same key should be switched off first.</p>
      </div>
    </div>
  );
}

export function KitPage({ screen, go }: PageProps) {
  const Step = screen === "kitcheck" ? Check : screen === "restore" ? Restore : Make;
  return (
    <Screen id={Step === Make ? "kit" : screen} full>
      <div className="first recovery"><Step go={go} /></div>
      <div className="window-drag" />
    </Screen>
  );
}
