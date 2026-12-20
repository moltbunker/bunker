import { useState } from "react";
import { Btn, Ic, Seg, Sheet, Warn } from "./kit";
import type { Commands, Draft, StorageAction } from "./private-commands";

type Review = Exclude<StorageAction, "list" | "discover" | "secret-list">;
export type Selection = Draft & { action: Review };

const details: Record<Review, [string, string, string]> = {
  init: ["Set up storage", "Create encrypted storage", "Start a new encrypted store for this agent. Its lifetime is separate from runtime."],
  put: ["Save data", "Choose input file", "Pick a private file on this Mac. Saving to an existing name replaces that item."],
  get: ["Download item", "Choose destination", "Choose a new file in a private folder. The download contains unencrypted data."],
  export: ["Download everything", "Choose destination", "Choose a new folder for the decrypted values and files. Secrets stay on this device."],
  run: ["Run on one value", "Choose program", "The pinned local program may read and replace only this value. A new name starts empty."],
  delete: ["Delete item", "Delete item", "This removes the item from the storage group. The agent keeps running."],
  erase: ["Erase storage", "Erase storage", "This permanently retires the agent ID in this storage group. Download any data you need first. Local secrets are separate."],
  renew: ["Extend storage", "Extend storage", "Set an end date later than the current one. This does not extend the agent’s runtime."],
  handoff: ["Transfer write access", "Transfer write access", "The other device becomes the writer. This device can still read and request recovery."],
  recover: ["Recover write access", "Make this device the writer", "The previous writer loses write access. Retire its credentials separately if the device was lost."],
  allow: ["Let the agent open its data", "Sign and allow", "Give every approved hosting node, including the spare, the new hosting key. This does not open the replicated store or share secrets."],
  seal: ["Seal future data", "Sign and seal", "Create a new hosting key without sharing it. Earlier keys and anything already read can stay on the nodes."],
  "secret-set": ["Add a secret", "Choose secret file", "Pick a private file of 1 byte to 16 KiB. Replacing a secret removes its grant. The input file stays on disk."],
  "secret-grant": ["Grant access", "Sign and grant", "Allow one configured connector to receive this secret on approved requests. This replaces any previous grant."],
  "secret-use": ["Use secret", "Send to connector", "Send one request to the configured connector. It receives the raw credential."],
  "secret-run": ["Run with a connector", "Choose program", "The pinned local program can request one call. Only the approved connector receives the raw credential."],
  "secret-revoke": ["Revoke access", "Revoke access", "Withdraw this grant for future requests. A request already authorized can finish."],
  "secret-remove": ["Remove secret", "Remove secret", "Remove the secret and its grant from this device. To invalidate a credential already shared, revoke it at its issuer."],
};

const destructive = new Set<StorageAction>(["delete", "erase", "handoff", "recover", "seal", "secret-remove", "secret-revoke"]);

export function PrivateButton({ commands, draft, label, close }: {
  commands: Commands; draft: Draft; label: string; close?: () => void;
}) {
  const { action } = draft;
  const disabled = !commands.canSend(draft);
  const reason = commands.pending ? "Finish the open request first." : !commands.ready ? "Refresh the agent and check the daemon."
    : action === "secret-set" ? "Enter a valid secret name first." : "Check the required details and refresh the current permissions.";
  return (
    <button type="button" className={destructive.has(action) ? "btn stop" : close ? "btn go" : "btn"}
      data-bunker-private={action} data-bunker-agent={action === "discover" ? undefined : commands.fleet.agent}
      disabled={disabled} title={disabled ? reason : undefined} onClick={() => {
        if (!commands.canSend(draft)) return;
        void commands.submit(draft);
        close?.();
      }}>
      {close && <Ic name="key-round" />}{label}
    </button>
  );
}

function Entry({ label, value = "", change, limit, tip, digits }: {
  label: string; value?: string | undefined; change: (input: string) => void; limit: number; tip: string; digits?: boolean;
}) {
  return (
    <label className="field">
      <span>{label}</span>
      <input className="input code" type="text" inputMode={digits ? "numeric" : "text"} value={value}
        maxLength={limit} autoComplete="off" autoCorrect="off" autoCapitalize="none" spellCheck={false}
        onChange={event => change(event.currentTarget.value)} />
      <small className="soft">{tip}</small>
    </label>
  );
}

export function ReviewSheet({ commands, selection, close }: {
  commands: Commands; selection: Selection; close: () => void;
}) {
  const [draft, setDraft] = useState(selection);
  const { action, name } = draft;
  const { fleet, snapshot } = commands;
  const [title, confirm, text] = details[action];
  const uses = action === "secret-use" || action === "secret-run";
  const grant = snapshot.secrets?.secrets?.find(i => i.name === name);
  const editName = action === "put" || action === "run" || action === "secret-set";
  const showRevision = !action.startsWith("secret-") && action !== "allow" && action !== "seal" && action !== "init";
  const choosingName = editName && !selection.name;
  return (
    <Sheet wide label={title} title={action === "allow" ? `Let ${fleet.name} open its own data?` : title} text={text} close={close}
      actions={<>
        <Btn label={action === "allow" ? "Keep it sealed" : "Cancel"} onClick={close} />
        <PrivateButton commands={commands} draft={draft} label={confirm} close={close} />
      </>}>
      <div className="stack private-review">
        <p><b>{fleet.name}</b>{selection.name && <> · <code>{selection.name}</code></>}
          {showRevision && snapshot.catalog && <> · Revision {snapshot.catalog.revision}</>}</p>
        {choosingName && <Entry label={action === "secret-set" ? "Secret name" : "Name"} value={name}
          limit={action === "secret-set" ? 64 : 128} change={name => setDraft({ ...draft, name })}
          tip={action === "secret-set" ? "Start with a letter. Use a label that is safe to display." :
            "Use letters, digits, dot, dash or underscore. A single or double dot is reserved."} />}
        {action === "put" && <>
          <Seg label="Store as" options={["Value", "File"]} value={draft.artifact ? "File" : "Value"}
            set={kind => setDraft({ ...draft, artifact: kind === "File" })} />
          <p className="soft">{draft.artifact ? "Files can be up to 100 MiB." : "Values can be up to 1 MiB."}</p>
        </>}
        {(action === "init" || action === "renew") && <Entry label="Days from today" digits limit={3}
          value={draft.duration} change={duration => setDraft({ ...draft, duration })}
          tip={action === "renew" && snapshot.catalog?.expires ?
            `Choose 1–366 days ending after ${new Date(snapshot.catalog.expires * 1000).toLocaleString()}.` : "Choose 1–366 days."} />}
        {(action === "handoff" || action === "secret-grant") && <Entry label={action === "handoff" ? "New writer ID" : "Connector peer ID"}
          value={draft.peer} limit={64} change={peer => setDraft({ ...draft, peer })}
          tip={action === "handoff" ? "Use the other device’s 64 lowercase hex characters." : "Use the verified TLS public key pin in lowercase hex."} />}
        {action === "secret-grant" && <>
          <Entry label="Connector name" value={draft.binding} limit={64}
            change={binding => setDraft({ ...draft, binding })}
            tip="Use the configured name. Start with a letter." />
          <Entry label="Duration in seconds" digits value={draft.duration} limit={7}
            change={duration => setDraft({ ...draft, duration })} tip="Choose 1–2,592,000 seconds. Five minutes is 300 seconds." />
        </>}
        {uses && grant && <p>Connector <b>{grant.binding}</b><br /><code>{grant.node}</code></p>}
        {(action === "run" || action === "secret-run") && <p>Program SHA-256<br /><code>{fleet.component}</code></p>}
        {action === "allow" && <Warn>Hosting operators could read data opened with this key.</Warn>}
        {(uses || action === "secret-grant") && <Warn>Only trust a service that can safely keep the credential. Revocation cannot recall earlier copies.</Warn>}
        {!commands.ready && <Warn>Check the daemon and refresh this agent before continuing.</Warn>}
        {commands.ready && action === "allow" && !commands.canSend(draft) && <Warn>
          {!fleet.hosting?.nodes ? "This deployment has no hosting nodes. No hosting key can be shared."
            : "Check the latest key status. Sharing requires up to four hosts and a sealed key."}
        </Warn>}
        {commands.ready && !commands.canSend(draft) && uses && <Warn>Refresh the grant and check the connector name.</Warn>}
        {commands.ready && action === "run" && snapshot.catalog?.items?.some(i => i.artifact && i.name === name) &&
          <Warn>Choose a value or a new name. The program cannot open a file.</Warn>}
      </div>
    </Sheet>
  );
}
