import type { PrivateCall } from "../private-bridge";
import { Btn, CopyBtn, Done, Ic, Screen, Warn } from "./kit";
import { OwnerButton, OwnerStatus, ownerNodeStart, useOwnerAction } from "./owner-actions";
import { StartDaemon } from "./settings";
import type { PageProps } from "./view";
import "./first-run.css";

const steps = {
  kit: {
    action: "kit-make", title: "Back up your keys", button: "Make a recovery kit",
    lead: "Write down all twelve words. The signer will ask you to check three of them.",
    detail: "Choose your owner vault. Keep your written copy offline and away from this Mac.",
    success: "Recovery kit confirmed.", failure: "The kit wasn’t confirmed. Choose your existing owner vault and check the words.",
  },
  kitcheck: {
    action: "kit-check", title: "Let’s check it", button: "Check my kit",
    lead: "Check your twelve words against the owner vault you choose.",
    detail: "Enter all twelve in order. Checking the kit leaves your keys unchanged.",
    success: "The kit matches this owner.", failure: "The check didn’t finish. Verify your vault, passphrase and word order.",
  },
  restore: {
    action: "kit-restore", title: "Welcome back", button: "Restore my keys",
    lead: "Enter the twelve words from your kit in order. Choose a new passphrase.",
    detail: "Choose a new private folder. The signer won’t overwrite an existing vault.",
    success: "Owner vault restored. Compare the public key with your records.",
    failure: "Restore wasn’t confirmed. Check the destination before trying again.",
  },
} as const;

export function FindStorage({ call, owner }: { call: PrivateCall; owner: string }) {
  const find = useOwnerAction(call, { action: "discover", owner });
  const { device, agents = [] } = find.report ?? {};
  return (
    <div className="kit-discover">
      <h2>Find your stored data</h2>
      <p className="soft">Connect this Mac to the same storage group first. Finding your data leaves the current writer in place.</p>
      <div className="row">
        <OwnerButton decision={find}><Ic name="laptop" />{device ? "Refresh storage" : "Find data and device ID"}</OwnerButton>
      </div>
      <OwnerStatus decision={find} waiting="Checking the storage group…"
        failure="Check that this device is enrolled and that the storage group can answer."
        success={agents.length ? `Found stored data for ${agents.length} ${agents.length === 1 ? "agent" : "agents"}.` : "No stored agents found for this owner."} />
      {device && <>
        <p>This Mac’s storage device ID</p>
        <code className="public-pin">{device}</code>
        <div className="row"><CopyBtn text={device} label="Copy device ID" /></div>
        {agents.length > 0 && <details>
          <summary>Stored agent IDs</summary>
          <ul>{agents.map(id => <li key={id}><code className="public-pin">{id}</code></li>)}</ul>
          <p className="soft">Use the agent ID with <code>bunker data list</code> to check its revision before handing off or recovering write access.</p>
        </details>}
      </>}
    </div>
  );
}

function KitStep({ screen, view, go }: PageProps) {
  const step = screen === "kitcheck" || screen === "restore" ? steps[screen] : steps.kit;
  const call = view.bridge?.privateAction;
  const start = ownerNodeStart(view);
  const decision = useOwnerAction(call, { action: step.action });
  const owner = decision.report?.owner;
  const run = `bunker kit ${step.action.slice(4)}`;
  const checking = screen === "kitcheck";
  const restoring = screen === "restore";
  return (
    <div className="first-cols">
      <div>
        <h1>{step.title}</h1>
        <p className="lead">{step.lead}</p>
        <p className="soft">{step.detail} The words appear only in the signer’s terminal, never in this window. Turn off screen recording.</p>
        {!call && <>
          <div className="term"><span>{run}</span></div>
          <div className="row" style={{ marginTop: 10 }}><CopyBtn text={run} /></div>
        </>}
        {start ? <p>Start the local daemon first. Review your vault separately when the daemon is ready.</p>
          : call && <OwnerStatus decision={decision} success={step.success} failure={step.failure} />}
        {owner && <>
          <p style={{ marginTop: 16 }}>Public owner key</p>
          <code className="public-pin">{owner}</code>
          <div className="row"><CopyBtn text={owner} label="Copy public key" /></div>
        </>}
        <div className="row" style={{ marginTop: 28 }}>
          {start ? <StartDaemon start={start} /> : call && !owner && <OwnerButton kind="go big" decision={decision}>
            <Ic name={restoring ? "history" : "shield-check"} />{step.button}
          </OwnerButton>}
          {owner && (restoring || checking) &&
            <Btn kind="go big" label={restoring ? "Open wallet" : "Done"} onClick={() => go(restoring ? "wallet" : "home")} />}
          {!restoring && !checking && <Btn label="I saved it" kind={owner || !call ? "go big" : "big"}
            disabled={decision.pending} onClick={() => go("kitcheck")} />}
          {checking && <Btn label="Show the words again" kind="big" disabled={decision.pending} onClick={() => go("kit")} />}
          {restoring && !owner
            ? <Btn label="I don’t have a kit" kind="big" disabled={decision.pending} onClick={() => go("welcome")} />
            : <Btn label={owner ? "Home" : "Not now"} kind="big" disabled={decision.pending} onClick={() => go("home")} />}
        </div>
      </div>
      <div>
        {owner && call ? <FindStorage key={owner} call={call} owner={owner} /> : <>
          <h2>{checking ? "Want a second way back?" : restoring ? "What comes back" : "What the kit protects"}</h2>
          {checking ? <p className="soft">Restore the kit on a second Mac you trust. Enroll that Mac in your storage group, then check its device ID before transferring write access.</p>
            : <Done icon="check" items={["Your owner key", "Your built-in test wallet", "Keys for encrypted agent data"]} />}
          <p className="soft" style={{ marginTop: 16 }}>Your storage group must still have the data. Add local secrets again on a replacement device.</p>
          <Warn>Anyone with these words can use your keys. We can’t reset them for you.</Warn>
        </>}
      </div>
    </div>
  );
}

export function KitPage(props: PageProps) {
  const { screen, view } = props;
  const connection = view.connection;
  const scope = connection.state === "online" ? `${connection.status.profile}/${connection.status.generation}` : connection.state;
  return (
    <Screen id={screen} full>
      <div className="first recovery"><KitStep key={`${screen}/${scope}`} {...props} /></div>
      <div className="window-drag" />
    </Screen>
  );
}
