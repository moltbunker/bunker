// Exercise only test-created pages over a private Chrome pipe. The adapter
// link arrives on stdin and must stay out of command lines and test output.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, resolve, sep } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

let stage = 1;
const root = realpathSync(".build");
const profile = mkdtempSync(join(root, "browser-test-"));
const wait = (task, ms) => Promise.race([
  task,
  sleep(ms, null, {ref:false}).then(() => { throw new Error("timeout"); }),
]);

function pipe(child) {
  let seq = 0;
  let buffer = "";
  const pending = new Map();
  child.stdio[4].setEncoding("utf8").on("data", data => {
    buffer += data;
    let end;
    while ((end = buffer.indexOf("\0")) >= 0) {
      const message = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      const entry = pending.get(message.id);
      if (!entry) continue;
      pending.delete(message.id);
      if (message.error) entry.reject(new Error("chrome"));
      else entry.resolve(message.result);
    }
  });
  const close = () => {
    for (const entry of pending.values()) entry.reject(new Error("closed"));
    pending.clear();
  };
  child.on("exit", close);
  child.stdio[3].on("error", close);
  return (method, params = {}, sessionId) => wait(new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, {resolve, reject});
    child.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + "\0");
  }), 16000);
}

let chrome, send;
const second = createServer((_, response) => {
  response.writeHead(200, {"Content-Type":"text/html"});
  response.end("<!doctype html><title>Other origin</title>");
});
try {
  let line = "";
  for await (const chunk of process.stdin) line += chunk;
  const { url } = JSON.parse(line);
  if (!/^http:\/\/[a-z2-7]{26}\.localhost:\d{1,5}\/#[-\w]{32}$/.test(url)) throw new Error("origin");
  const { origin } = new URL(url);
  const pictures = process.env.BUNKER_BROWSER_SCREENSHOTS;
  if (pictures && (!realpathSync(pictures).startsWith(root+sep) || resolve(pictures)!==realpathSync(pictures))) {
    throw new Error("screenshots");
  }
  chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", [
    "--headless", "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-sync", "--disable-extensions", "--disable-default-apps", "--disable-component-update",
    "--disable-breakpad", "--no-proxy-server", "--no-pings", "--password-store=basic", "--use-mock-keychain",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE *.localhost, EXCLUDE 127.0.0.1",
    "--remote-debugging-pipe", "--user-data-dir="+profile, "about:blank",
  ], {stdio:["ignore","ignore","ignore","pipe","pipe"], env:{HOME:profile,PATH:process.env.PATH,TMPDIR:profile}});
  await once(chrome,"spawn");
  send = pipe(chrome);
  async function tab() {
    const {targetId} = await send("Target.createTarget",{url:"about:blank"});
    const {sessionId} = await send("Target.attachToTarget",{targetId,flatten:true});
    const call = (name, args) => send(name, args, sessionId);
    const evaluate = async expression => {
      const result = await call("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});
      if (result.exceptionDetails) throw new Error("script");
      return result.result.value;
    };
    const until = async expression => {
      const end = Date.now()+14500;
      do {
        if (await evaluate(expression)) return;
        await sleep(80);
      } while (Date.now()<end);
      throw new Error("condition");
    };
    const size = async (width,height) => {
      await call("Emulation.setDeviceMetricsOverride",{width,height,deviceScaleFactor:1,mobile:width<600});
      await evaluate("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))");
      if (!await evaluate("document.documentElement.scrollWidth <= innerWidth")) throw new Error("overflow");
    };
    const capture = async name => {
      if (!pictures) return;
      const shot = await call("Page.captureScreenshot",{format:"png"});
      writeFileSync(join(pictures,name+".png"),Buffer.from(shot.data,"base64"),{flag:"wx",mode:0o600});
    };
    return {call,evaluate,until,size,capture};
  }
  stage = 2;
  const reader = await tab();
  await reader.call("Page.navigate",{url});
  await reader.until("document.readyState==='complete' && document.querySelector('#term') && location.hash==='' && !document.querySelector('#term').disabled");
  await reader.size(1280,800);
  await reader.capture("start");

  stage = 3;
  await reader.evaluate("document.querySelector('#term').focus()");
  await reader.call("Input.insertText",{text:"search"});
  await reader.call("Input.dispatchKeyEvent",{type:"keyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,text:"\r"});
  await reader.call("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13});
  await reader.until("document.querySelectorAll('#results li').length===2 || !document.querySelector('#message').hidden");
  stage = 4;
  if (!await reader.evaluate(`[...document.querySelectorAll("#results li")].map(li=>li.querySelector('code').textContent+' '+li.querySelector("h3").textContent).join('|')==='p002 Encrypted search|p003 Distributed search for agents'`)) throw new Error("titles");
  await reader.capture("results");
  await reader.size(390,844);
  await reader.capture("phone");
  await reader.evaluate("document.querySelector('#about').click()");
  await reader.until("document.querySelector('dialog').open");
  await reader.evaluate("document.querySelector('#close').click()");
  stage = 5;
  second.listen(0,"127.0.0.1");
  await once(second,"listening");
  const other = await tab();
  const url2="http://127.0.0.1:"+second.address().port+"/";
  await other.call("Page.navigate",{url:url2});
  await other.until("document.title==='Other origin'");
  // The other page receives the origin only. The browser must refuse a
  // cross-origin read, an ordinary form POST and an authenticated preflight.
  for (const [path,settings] of [
    ["/",{}],
    ["/search",{method:"POST",body:"search"}],
    ["/document",{method:"POST",body:"p002",headers:{"X-Bunker-Session":"other"}}],
    ["/management/stop",{method:"POST",body:"stop"}],
  ]) {
    const readable=await other.evaluate("fetch("+JSON.stringify(origin+path)+","+JSON.stringify(settings)+").then(()=>true,()=>false)");
    if (readable) throw new Error("origin isolation");
  }
  stage = 6;
  await reader.evaluate("document.querySelector('#reset').click(); document.querySelector('#term').value='absent'; document.querySelector('#run').click()");
  await reader.until("document.querySelector('#summary').textContent==='No papers found' && !document.querySelector('#results li')");
  await reader.evaluate("document.querySelector('#reset').click(); document.querySelector('#term').value='p999'; document.querySelector('#run').click()");
  await reader.until("document.querySelector('#summary').textContent==='Paper not found'");
  stage = 7;
  await reader.call("Page.reload",{ignoreCache:true});
  await reader.until("document.querySelector('#term')?.disabled && document.querySelector('#summary').textContent==='Reconnect to the reader'");
} catch {
  process.exitCode = stage+10;
} finally {
  if (second.listening) second.close();
  if (chrome?.pid && chrome.exitCode===null && chrome.signalCode===null) {
    const exit = once(chrome,"exit");
    try {
      await wait(send("Browser.close").catch(()=>{}),1000);
      await wait(exit,2000);
    } catch {
      chrome.kill("SIGKILL");
      await wait(exit,1500).catch(()=>{});
    }
  }
  rmSync(profile,{recursive:true,force:true,maxRetries:3});
}
