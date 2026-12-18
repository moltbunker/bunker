import type { ReactNode } from "react";
import { Btn, Done, Head, Kv, NotYet, Seg, soonTitle, Toggle, unknown } from "./kit";

// The screens of the deploy flow that the older pages do not draw: a
// website folder, a GitHub link, and the choices of a reservation.

// A check that has not run. It never reads as passed.
function Checks({ items }: { items: readonly string[] }) {
  return <Done icon="circle-dashed" items={items} />;
}

export function SiteScreen({ steps, back }: { steps: ReactNode; back: () => void }) {
  return (
    <>
      <Head title="Deploy a website" text="Your pages travel with the agent in one sealed package. Every clone can serve them."
        actions={<><Btn label="Other ways" icon="arrow-right" onClick={back} /><Btn label="Choose another folder" icon="folder-open" soon /><Btn label="Reserve runtime" kind="go" soon /></>}>
        {steps}
      </Head>
      <div className="body cols">
        <section>
          <NotYet>Website packages aren’t switched on yet. Nothing on this screen is live.</NotYet>
          <div className="page" role="img" aria-label="No website chosen yet" style={{ marginTop: 16 }}>
            <div className="bar"><span className="code">{unknown}</span></div>
            <div className="paper"><h3>No folder chosen yet</h3><p>Its first page shows here before you sign.</p></div>
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <Btn label="Open it on this Mac" icon="globe" soon /><span className="soft">Only you can see it until you sign.</span>
          </div>
        </section>
        <aside>
          <section className="sec"><h2>In the package</h2>
            <Kv rows={[["Folder", unknown], ["Pages", unknown], ["Files", unknown], ["Opens with", <span className="code" key="open">index.html</span>]]} />
          </section>
          <section className="sec"><h2>What gets checked</h2>
            <Checks items={["Every page opens", "No broken links", "Every file is sealed, so a node can’t change it"]} />
          </section>
          <section className="sec"><h2>Its address</h2><p className="code">{unknown}</p>
            <p className="soft" style={{ marginTop: 4 }}>Free, and it keeps this name for life. You can add a name you choose later.</p>
          </section>
        </aside>
      </div>
    </>
  );
}

export function GithubScreen({ steps, back }: { steps: ReactNode; back: () => void }) {
  return (
    <>
      <Head title="Deploy from GitHub" text="Paste a link to a public repository. This Mac gets one exact version and builds it offline."
        actions={<><Btn label="Other ways" icon="arrow-right" onClick={back} /><Btn label="Reserve runtime" kind="go" soon /></>}>
        {steps}
      </Head>
      <div className="body">
        <NotYet>
          Pasting a link isn’t switched on in this window yet. From a terminal it works today: <code>bunker deploy LINK</code>. The agent shows up under Your agents.
        </NotYet>
        <div className="row" style={{ maxWidth: 720, marginTop: 16 }}>
          <label className="grow">
            <input className="input" style={{ height: 38 }} aria-label="Link to a public repository" placeholder="https://github.com/…" disabled title={soonTitle} />
          </label>
          <Btn label="Get it" icon="download" kind="big" soon />
        </div>
        <div className="half" style={{ marginTop: 34 }}>
          <section><h2 style={{ marginBottom: 8 }}>What we found</h2>
            <Kv rows={[["Agent", unknown], ["Version", unknown], ["Exact commit", unknown], ["Language", unknown], ["Licence", unknown]]} />
          </section>
          <section><h2 style={{ marginBottom: 8 }}>What gets checked</h2>
            <Checks items={["Built once, offline", "Built again, same result", "Gave the right answers"]} />
            <h2 style={{ margin: "28px 0 0" }}>After it’s alive</h2>
            <Toggle title="Look for new versions" text="Builds them here, then asks you. Nothing goes live by itself" on={false} soon />
          </section>
        </div>
      </div>
    </>
  );
}

// The choices of a reservation, as drawn. This version signs one kind of
// run from the window, and the screen says which.
export function ReserveChoices({ children }: { children: ReactNode }) {
  return (
    <div className="body cols" style={{ padding: "0 0 12px", overflow: "visible" }}>
      <div>
        <NotYet>
          Sizes, lifetimes, Tor and paying aren’t switched on yet. From this window an agent runs for 15 minutes on this Mac, free. For a longer run, use a terminal: <code>bunker deploy --days</code>.
        </NotYet>
        <div className="opt"><b>Power</b><div><Seg label="Power" options={["Minimal", "Standard", "Performance"]} value={undefined} soon />
          <p className="soft">Up to 512 MB of memory for each clone today.</p></div></div>
        <div className="opt"><b>Lifetime</b><div><Seg label="Lifetime" options={["24 hours", "7 days", "30 days", "Forever"]} value={undefined} soon />
          <p className="soft">15 minutes from this window.</p></div></div>
        <div className="opt"><b>Clones</b><div><div className="row" style={{ height: 30 }}>
          <span className="pips" role="img" aria-label="Three clones, not started yet"><i className="gap" /><i className="gap" /><i className="gap" /></span>
          <span>Three, each with a spare</span></div>
          <p className="soft">All on this Mac for now</p></div></div>
        <div className="opt"><b>Visibility</b><div><Seg label="Visibility" options={["Open", "Open and Tor", "Tor only"]} value={undefined} soon />
          <p className="soft">Only computers you invited can reach it.</p></div></div>
        <div className="opt"><b>Self-cloning</b><label className="row" style={{ height: 30 }}>
          <input type="checkbox" className="switch" checked readOnly disabled title="Always on in this version" />
          <span>A signed spare takes over when a clone fails</span></label></div>
      </div>
      <aside>
        <h2>Cost</h2>
        <p className="big" style={{ margin: "6px 0 2px", fontSize: 38, lineHeight: "46px", color: "var(--ink)" }}>$0</p>
        <p className="soft">Nothing is charged in this version. All three clones included.</p>
        <h2 style={{ margin: "26px 0 8px" }}>Pay with</h2>
        <Seg label="Pay with" options={["BUNKER", "USDC", "ETH"]} value={undefined} soon />
        <div className="row" style={{ marginTop: 20 }}>{children}</div>
      </aside>
    </div>
  );
}
