import { type ReactNode, useEffect, useRef } from "react";
import { type SiteSelection, siteSnapshot } from "../wasm-setup";
import { Btn, Done, Head, Ic, Kv, NotYet, Seg, soonTitle, Toggle, unknown } from "./kit";

// The screens of the deploy flow that the older pages do not draw: a
// website folder, a GitHub link, and the choices of a reservation.

// A check that has not run. It never reads as passed.
function Checks({ items }: { items: readonly string[] }) {
  return <Done icon="circle-dashed" items={items} />;
}

// Only fixed-size pixels cross the bridge. The app never parses website HTML.
function FirstPage({ pixels }: { pixels: Uint8Array }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const ctx = ref.current?.getContext("2d");
    if (!ctx) return;
    const { width, height } = siteSnapshot;
    const frame = ctx.createImageData(width, height);
    frame.data.set(pixels);
    ctx.putImageData(frame, 0, 0);
  }, [pixels]);
  return <canvas ref={ref} {...siteSnapshot} style={{ display: "block", width: "100%", height: 300, objectFit: "cover", objectPosition: "top" }} />;
}

export function SiteScreen({ steps, back, site, busy, notices, prepare }: {
  steps: ReactNode; back: () => void; site: SiteSelection | undefined; busy: boolean; notices: ReactNode;
  prepare: (...args: ["site-pack"] | ["site-preview" | "site-reserve", string]) => void;
}) {
  const size = site && (site.bytes >= 1000000 ? `${(site.bytes / 1000000).toFixed(1)} MB` : `${site.bytes.toLocaleString()} bytes`);
  const need = site ? undefined : "Choose a website folder first";
  return (
    <>
      <Head title="Deploy a website" text="Your pages travel with the agent in one sealed package. Every clone can serve them."
        actions={<>
          <Btn label="Other ways" icon="arrow-right" onClick={back} disabled={busy} />
          <button type="button" className="btn" id="site-pack" data-bunker-setup="site-pack"
            disabled={busy} onClick={() => prepare("site-pack")}><Ic name="folder-open" />{site ? "Choose another folder" : "Choose folder"}</button>
          <button type="button" className="btn go" id="site-reserve" data-bunker-setup="site-reserve" data-bunker-agent={site?.component}
            title={need} disabled={busy || !site} onClick={() => site && prepare("site-reserve", site.component)}>Reserve runtime</button>
        </>}>
        {steps}
      </Head>
      {notices}
      <div className="body cols">
        <section>
          <div className="page" role="img" aria-label={site ? "Preview of the website" : "No website chosen yet"}>
            <div className="bar"><span className="code">{site ? `${site.name} / index.html` : unknown}</span></div>
            {site ? <FirstPage pixels={site.pixels} /> :
              <div className="paper"><h3>No folder chosen yet</h3><p>Choose the finished site with index.html at the top. Only include files meant to be public.</p></div>}
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <button type="button" className="btn" id="site-preview" data-bunker-setup="site-preview" data-bunker-agent={site?.component}
              title={need} disabled={busy || !site} onClick={() => site && prepare("site-preview", site.component)}>
              <Ic name="globe" />Open it on this Mac
            </button>
            <span className="soft">Local preview. Scripts and outside requests are off.</span>
          </div>
        </section>
        <aside>
          <section className="sec"><h2>In the package</h2>
            <Kv rows={[["Folder", site?.name ?? unknown], ["Pages", site?.pages ?? unknown],
              ["Files", site ? `${site.files}, ${size}` : unknown], ["Opens with", <span className="code" key="open">index.html</span>]]} />
          </section>
          <section className="sec"><h2>{site ? "It works" : "What gets checked"}</h2>
            <Done icon={site ? "circle-check" : "circle-dashed"} items={["The first page opens", "Local page links resolve", "Every file has a verified hash"]} />
          </section>
          <section className="sec"><h2>Its address</h2><p className="code">moltbunker.dev</p>
            <p className="soft" style={{ marginTop: 4 }}>You’ll see the assigned name before you sign. This step does not publish the website.</p>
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
