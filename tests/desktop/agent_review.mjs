// Started only by TestDesktopReview, with a disposable signed history.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {mkdtempSync,realpathSync,writeFileSync} from "node:fs";
import {join,relative} from "node:path";
import {setTimeout as sleep} from "node:timers/promises";
import {pipe,wait} from "../browser/chrome.mjs";

const [app,profile,generation]=process.argv.slice(2);
const base=realpathSync(new URL("../../.build/mac-app/",import.meta.url));
assert.equal(realpathSync(app),app);
assert.match(relative(base,app),/^run-[A-Za-z0-9_-]{8}\/out\/Bunker-darwin-arm64\/Bunker\.app$/);
assert.equal(realpathSync(profile),profile);
assert.match(profile,/^\/private\/tmp\/bunker-wf-[0-9]+$/);
assert.match(generation,/^[1-9][0-9]*$/);
const child=spawn(join(app,"Contents/MacOS/bunker-desktop"),
 ["--profile",profile,"--user-data-dir="+join(profile,"electron"),"--disable-background-networking",
  "--disable-component-update","--disable-sync","--remote-debugging-pipe"],
 {cwd:profile,env:{HOME:profile,TMPDIR:profile},stdio:["ignore","ignore","ignore","pipe","pipe"]});
await once(child,"spawn");
const exit=once(child,"exit");
const send=pipe(child,[]);
const shots=mkdtempSync(join(base,"screen-"));
let phase="startup";
async function until(fn) {
 const end=Date.now()+6500;
 while(Date.now()<end) {
   const value=await fn();
   if(value) return value;
   await sleep(100);
 }
 throw new Error("Missing UI state");
}
try {
 const page=await until(async()=> (await send("Target.getTargets")).targetInfos.find(t=>t.type==="page"&&t.url==="bunker-app://desktop/index.html"));
 const {sessionId}=await send("Target.attachToTarget",{targetId:page.targetId,flatten:true});
 const call=(name,args)=>send(name,args,sessionId);
 const read=async expression=>{
  const {result,exceptionDetails}=await call("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
  assert(!exceptionDetails);
  return result.value;
 };
 const capture=async (name)=>{
   await sleep(175);
   assert(await read("document.documentElement.scrollWidth <= window.innerWidth"));
   const {data}=await call("Page.captureScreenshot",{format:"png"});
   const path=join(shots,name+".png");
   writeFileSync(path,Buffer.from(data,"base64"),{flag:"wx",mode:0o600});
   console.log("AGENT_SCREEN",path);
 };
 phase="overview";
 await until(()=>read('document.querySelector(".node-fields dd:nth-child(2)") && document.querySelectorAll(".node-fields dd")[1]?.textContent === "' + generation + '"'));
 phase="report";
 await read('document.querySelector("#settings-tab").click()');
 await read('document.querySelector("#agents-tab").click()');
 await until(()=>read('document.querySelectorAll(".agent-release").length===3'));
 phase="projection";
 assert.deepEqual(await read('Array.from(document.querySelectorAll(".agent-totals dd"),e=>e.textContent)'),["1","1","0","0"]);
 assert.deepEqual(await read('Array.from(document.querySelectorAll(".agent-grants strong"),e=>e.textContent)'),["Send email","Model completion","Read repository"]);
 assert.deepEqual(await read('Array.from(document.querySelectorAll(".agent-release summary span:last-child"),e=>e.textContent)'),["Revoked","Approved","Approved"]);
 assert(await read('document.querySelectorAll(".agent-alerts li").length===2 && !document.body.innerText.includes("synthetic-owner-note")'));
 assert(await read('typeof window.bunker.approve === "undefined" && typeof window.bunker.workflow === "undefined"'));
 phase="wide";
 await capture("agents");
 phase="details";
 await read('document.querySelector(".agent-release summary").click()');
 assert(await read('Array.from(document.querySelectorAll(".agent-release[open] dd"),e=>e.textContent).filter(v=>/^[a-f0-9]{64}$/.test(v)).length===2'));
 await read('document.querySelector("#agent-history").scrollIntoView()');
 await capture("history");
 phase="compact";
 await call("Emulation.setDeviceMetricsOverride",{width:520,height:730,deviceScaleFactor:1,mobile:false});
 await read("window.scrollTo(0,0)");
 await capture("compact");
 phase="navigation";
 await read('document.querySelector("#provider-tab").click()');
 await until(()=>read('!document.querySelector(".agent-records") && !!document.querySelector(".provider-report, [data-screen=provide]")'));
} catch {
 console.log("AGENT_FAILURE",phase);
 process.exitCode=1;
} finally {
 if(child.exitCode===null && child.signalCode===null) {
  child.kill("SIGTERM");
  try {await wait(exit,4000);}
  catch {child.kill("SIGKILL");await wait(exit,2000);process.exitCode=1;}
 }
}
