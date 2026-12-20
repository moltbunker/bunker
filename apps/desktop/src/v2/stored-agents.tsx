import { useState } from "react";
import { type PrivateCall, validPrivateRequest } from "../private-bridge";
import { CopyBtn, Seg } from "./kit";
import { OwnerButton, OwnerStatus, useOwnerAction } from "./owner-actions";
import { SecretsPanel, StoragePanel } from "./private-storage";

function AgentPicker({ owner, call }: { owner: string; call: PrivateCall }) {
  const [agent, setAgent] = useState("");
  const [tab, setTab] = useState<"Storage" | "Secrets">("Storage");
  const find = useOwnerAction(call, { action: "discover", owner });
  const { device, agents = [] } = find.report ?? {};
  const valid = validPrivateRequest(find.request);
  const Panel = tab === "Storage" ? StoragePanel : SecretsPanel;
  return <>
    <div className="row">
      <OwnerButton decision={find} disabled={!valid}>Find stored agents</OwnerButton>
      <OwnerStatus decision={find} success={agents.length ? "Select an agent to continue." : "No stores found in this group."}
        waiting="Checking the storage group…" failure="Couldn’t read this group. Check the storage configuration." />
    </div>
    {device && <div>
      <p>This device</p><code>{device}</code> <CopyBtn text={device} label="Copy device ID" />
    </div>}
    {agents.length > 0 && <label className="field">
      <span>Stored agents</span>
      <select className="input code" value={agents.includes(agent) ? agent : ""} onChange={event => setAgent(event.target.value)}>
        <option value="">Select an agent…</option>
        {agents.map(id => <option key={id} value={id}>{id}</option>)}
      </select>
    </label>}
    <label className="field">
      <span>Public agent ID</span>
      <input className="input code" value={agent} type="text" autoComplete="off" spellCheck={false}
        maxLength={64} disabled={!valid} placeholder="Select above or paste a 64-character ID"
        onChange={event => setAgent(event.target.value.trim())} />
    </label>
    {validPrivateRequest({ action: "list", owner, agent }) && <>
      <div className="row"><Seg label="Agent data" options={["Storage", "Secrets"] as const} value={tab} set={setTab} /></div>
      <Panel key={agent} fleet={{ owner, agent, name: "Stored agent" }} fresh privateAction={call} />
    </>}
  </>;
}

export function StoredAgents({ call, ready }: { call: PrivateCall; ready: boolean }) {
  const [owner, setOwner] = useState("");
  return <section className="sec private-storage" style={{ marginTop: 16 }}>
    <h2>Stored agents</h2>
    <details>
      <summary>Open storage or local secrets without a running deployment</summary>
      <div className="stack">
        <p className="soft">Use the public key from your recovery kit check. Keep recovery words and credentials out of these fields.
          To reconnect a storage group, start the daemon with its private configuration folder. Secrets stay on their original Mac.</p>
        {ready ? <>
          <label className="field">
            <span>Public owner key</span>
            <input className="input code" value={owner} type="text" spellCheck={false} autoComplete="off" maxLength={64}
              placeholder="64 lowercase hexadecimal characters" onChange={event => setOwner(event.target.value.trim())} />
          </label>
          <AgentPicker key={owner} owner={owner} call={call} />
        </> : <p role="status">Start the local daemon and wait for it to be ready.</p>}
      </div>
    </details>
  </section>;
}
