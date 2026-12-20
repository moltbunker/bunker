import { useCallback, useState } from "react";
import { Btn, CopyBtn, St, Table, Warn } from "./kit";
import { type Commands, type PanelProps, panelKey, usePrivateCommands } from "./private-commands";
import { PrivateButton, ReviewSheet, type Selection } from "./private-review";
import "./private-storage.css";

type View = { commands: Commands; review: (selection: Selection) => void };
type Route = { sheet?: "allow" | "secret-set" | undefined; close?: () => void; open?: () => void };

function Status({ commands: { ready, pending, notice } }: Pick<View, "commands">) {
  if (!ready) return <Warn>Check the daemon and refresh this agent. For an expired agent, open storage from Settings.</Warn>;
  if (pending === "discover") return <p role="status">Looking for storage in the configured group…</p>;
  if (pending) return <p role="status">Complete the request on this Mac. Enter your passphrase only in the owner terminal.</p>;
  if (notice && !notice.ok) return <p role="alert">{notice.message}</p>;
  return <p className="soft" role="status">{notice?.message ?? "Approve signed requests in the owner terminal."}</p>;
}

const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();

function Device({ commands, review }: View) {
  const { snapshot: { catalog, discovery }, fleet, now, pending } = commands;
  const device = catalog?.device ?? discovery?.device;
  const mine = catalog?.writer === device;
  const expires = catalog?.expires ?? 0;
  return (
    <section className="sec stack">
      <h2>Write access</h2>
      <p className="soft">Your devices can read the data. One device at a time can write.</p>
      {catalog && <St kind={mine ? "live" : "off"} label={mine ? "This device writes" : "Another device writes"} />}
      <div className="row">
        <PrivateButton commands={commands} draft={{ action: "discover" }} label="Find storage" />
        {device && <CopyBtn text={device} label="Copy device ID" />}
      </div>
      {discovery && !catalog && <p>{discovery.agents?.includes(fleet.agent)
        ? "Found this agent. Check storage to read it." : "This agent wasn’t listed by the group."}</p>}
      {device && <details>
        <summary>Device IDs</summary>
        <p>This device<br /><code>{device}</code></p>
        {catalog && !mine && <p>Current writer<br /><code>{catalog.writer}</code></p>}
      </details>}
      {catalog && <div className="row">{mine ?
        <Btn label="Transfer write access" disabled={!!pending || expires <= now} onClick={() => review({ action: "handoff" })} /> :
        <Btn label="Recover write access" disabled={!commands.canSend({ action: "recover" })} onClick={() => review({ action: "recover" })} />}
      </div>}
    </section>
  );
}

function Lifetime({ commands, review }: View) {
  const { snapshot: { catalog }, now, pending } = commands;
  if (!catalog?.expires) return null;
  const end = catalog.expires;
  const mine = catalog.writer === catalog.device;
  const expired = now >= end;
  const retained = end + 30 * 86400 > now;
  return (
    <section className="sec stack">
      <h2>Storage time</h2>
      <p>{expired ? "Ended" : "Ends"} {when(end)}</p>
      {expired && <Warn>{retained ? `Writes paused. Renew or download by ${when(end + 30 * 86400)}.` : "The 30-day recovery period has ended."}</Warn>}
      {!expired && end - now <= 7 * 86400 && <Warn>Storage ends within {end - now <= 86400 ? "one day" : "seven days"}.</Warn>}
      <p className="soft">Storage lasts independently of runtime. After it ends you have 30 days to renew or download.</p>
      {mine && <div className="row">
        <Btn label="Extend storage" disabled={!!pending || !retained} onClick={() => review({ action: "renew" })} />
        <Btn label="Erase storage" disabled={!commands.canSend({ action: "erase" })} onClick={() => review({ action: "erase" })} />
      </div>}
    </section>
  );
}

function Hosting({ commands, review }: View) {
  if (!commands.fleet.release) return null;
  const current = commands.fleet.hosting;
  const receipt = commands.snapshot.hosting;
  const report = receipt && (receipt.epoch ?? 0) > (current?.epoch ?? 0) ? receipt : current;
  return (
    <section className="sec stack">
      <h2>Hosting key</h2>
      <p className="soft">This key opens data for the hosted agent. Your replicated store and local secrets stay separate.</p>
      {commands.ready && !current?.nodes && <p className="soft">This deployment has no hosting nodes to receive a key.</p>}
      {report && commands.ready && !!report.epoch && <>
        <p>Key version {report.epoch} · {report.holders} holders</p>
        <St kind={report.confirmed !== report.nodes ? "wait" : "live"} label={`${report.confirmed} of ${report.nodes} nodes confirmed`} />
      </>}
      <div className="row">
        {!report?.holders && <Btn label="Let the agent open it" icon="key-round" disabled={!commands.ready || !!commands.pending}
          onClick={() => review({ action: "allow" })} />}
        {!!report?.holders && <Btn label="Seal future data" disabled={!commands.canSend({ action: "seal" })} onClick={() => review({ action: "seal" })} />}
      </div>
    </section>
  );
}

export function StorageContents({ commands, review }: View) {
  const { fleet, ready, pending, snapshot, now } = commands;
  const catalog = ready ? snapshot.catalog : undefined;
  const writable = !!catalog?.expires && catalog.expires > now && catalog.writer === catalog.device;
  return (
    <div className="cols private-storage">
      <section className="stack">
        <div className="between">
          <h2>Encrypted storage</h2>
          <PrivateButton commands={commands} draft={{ action: "list" }} label="Check storage" />
        </div>
        <Status commands={commands} />
        {catalog && <p><b>{(catalog.bytes ?? 0).toLocaleString()} bytes</b> · Revision {catalog.revision}</p>}
        <div className="row">
          {!catalog && !snapshot.retired && <Btn label="Set up storage" icon="plus" disabled={!ready || !!pending}
            onClick={() => review({ action: "init" })} />}
          {writable && <Btn label="Save data" icon="plus" disabled={!!pending} onClick={() => review({ action: "put" })} />}
          {writable && fleet.component && <Btn label="Run on one value" disabled={!!pending} onClick={() => review({ action: "run" })} />}
          {catalog && <Btn label="Download everything" icon="download" disabled={!commands.canSend({ action: "export" })}
            onClick={() => review({ action: "export" })} />}
        </div>
        <Table head={["Name", "Type", "Bytes", "Actions"]}
          empty={catalog ? "Nothing stored yet." : snapshot.retired ? "Store retired." : "Check storage to see saved values and files."}
          rows={(catalog?.items ?? []).map(({ name, bytes, artifact }) => [
            <code key="name">{name}</code>, artifact ? "File" : "Value", bytes.toLocaleString(),
            <details key={name}>
              <summary aria-label={`Manage ${name}`}>Manage</summary>
              <div className="stack">
                <Btn label="Download" disabled={!commands.canSend({ action: "get", name })} onClick={() => review({ action: "get", name })} />
                {writable && <>
                  <Btn label="Replace" disabled={!!pending} onClick={() => review({ action: "put", name, artifact })} />
                  {!artifact && fleet.component && <Btn label="Run" disabled={!!pending} onClick={() => review({ action: "run", name })} />}
                  <Btn label="Delete" disabled={!!pending} onClick={() => review({ action: "delete", name })} />
                </>}
              </div>
            </details>,
          ])} />
      </section>
      <aside>
        {ready && <Device commands={commands} review={review} />}
        {ready && <Lifetime commands={commands} review={review} />}
        <Hosting commands={commands} review={review} />
      </aside>
    </div>
  );
}

export function SecretContents({ commands, review }: View) {
  const { ready, pending, snapshot, now, fleet } = commands;
  const report = ready ? snapshot.secrets : undefined;
  return (
    <div className="private-storage stack">
      <h2>Secrets</h2>
      <p className="soft">Encrypted on this Mac. Recovery kits and replicated storage leave secrets out. Keep a separate copy.</p>
      <div className="row">
        <PrivateButton commands={commands} draft={{ action: "secret-list" }} label="Check secrets" />
        <Btn label="Add a secret" icon="plus" disabled={!ready || !!pending} onClick={() => review({ action: "secret-set" })} />
      </div>
      <Status commands={commands} />
      {report && !report.secrets?.length && <p className="soft">No secrets saved on this Mac for this agent.</p>}
      {report?.secrets?.map(({ name, active, until, node, binding }) => {
        const live = active && !!until && until > now;
        return (
          <details key={name} className="private-grant">
            <summary><b>{name}</b> <St kind={live ? "live" : "off"} label={live ? "Granted" : node ? "Inactive" : "No grant"} /></summary>
            {node && until && <p>Connector <b>{binding}</b> · {until > now ? "Until" : "Ended"} {when(until)}<br /><code>{node}</code></p>}
            <div className="row">
              <Btn label={node ? "Change grant" : "Grant access"} disabled={!!pending}
                onClick={() => review({ action: "secret-grant", name })} />
              {live && <Btn label="Use secret" disabled={!commands.canSend({ action: "secret-use", name })}
                onClick={() => review({ action: "secret-use", name })} />}
              {live && fleet.component && <Btn label="Run with a connector" disabled={!commands.canSend({ action: "secret-run", name })}
                onClick={() => review({ action: "secret-run", name })} />}
              {node && <Btn label="Revoke access" disabled={!!pending} onClick={() => review({ action: "secret-revoke", name })} />}
              <Btn label="Replace" disabled={!!pending} onClick={() => review({ action: "secret-set", name })} />
              <Btn label="Remove secret" disabled={!!pending} onClick={() => review({ action: "secret-remove", name })} />
            </div>
          </details>
        );
      })}
    </div>
  );
}

function Panel({ secrets, open, close, sheet, ...props }: PanelProps & Route & { secrets?: boolean }) {
  const commands = usePrivateCommands(props);
  const [local, setLocal] = useState<Selection>();
  const dismiss = useCallback(() => setLocal(undefined), []);
  const selection = sheet ? { action: sheet } : local;
  function review(next: Selection) {
    if (open && (next.action === "allow" || (next.action === "secret-set" && !next.name))) open();
    else setLocal(next);
  }
  const Contents = secrets ? SecretContents : StorageContents;
  return (
    <>
      <Contents commands={commands} review={review} />
      {selection && <ReviewSheet key={selection.action} commands={commands} selection={selection} close={sheet && close ? close : dismiss} />}
    </>
  );
}

// A restored agent can be selected in Settings even without a deployment.
// In that case there is no release to grant or local program to run.
export function StoragePanel(props: PanelProps & Route) {
  return <Panel key={panelKey(props)} {...props} />;
}

export function SecretsPanel(props: PanelProps & Route) {
  return <Panel key={panelKey(props)} {...props} secrets />;
}
