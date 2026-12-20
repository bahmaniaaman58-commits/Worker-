// Linkbox Turbo | MEGA file & folder browser | Cloudflare Workers ES module
// Paste this ENTIRE file into one Worker. No npm, secrets or bindings required.
// HTTP endpoints serve static code only. The browser reads the MEGA link,
// streams data directly from MEGA and creates ZIPs locally. Quotas apply.
// Dependencies and their license notices are embedded at the end of this file.

const policy = [
  "default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
  "worker-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
  "connect-src https://*.mega.co.nz https://*.mega.nz https://*.mega.io",
  "object-src 'none'", "form-action 'none'"
].join("; ");

export default {
  async fetch(request) {
    const { pathname } = new URL(request.url);
    const headers = new Headers({
      "Content-Security-Policy": policy,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      "Cache-Control": "no-store"
    });
    if (request.method !== "GET" && request.method !== "HEAD") {
      headers.set("Allow", "GET, HEAD");
      return new Response(null, {status:405, headers});
    }
    let type, body;
    switch (pathname) {
      case "/":
      case "/index.html": type = "text/html"; body = PAGE; break;
      case "/style.css": type = "text/css"; body = STYLES; break;
      case "/app.js": type = "text/javascript"; body = APP; break;
      case "/lane.js": type = "text/javascript"; body = LANE; break;
      case "/vendor.js": headers.set("Cache-Control","private, max-age=3600"); type = "text/javascript"; body = VENDOR; break;
      default: return new Response(null, {status:404, headers});
    }
    headers.set("Content-Type", type + "; charset=utf-8");
    return new Response(request.method === "HEAD" ? null : body, {headers});
  }
};

const LANE = String.raw`// Each browser thread decrypts one full file, including its integrity check.
// The page regulates network requests across all active threads.
import { mega } from "/vendor.js";

export function attach(port) {
  let task;
  const send = (msg, transfer = []) => port.postMessage(msg, transfer);
  const wake = t => { const fn = t.wake; t.wake = null; fn?.(); };
  function abort(t) {
    if (!t) return;
    t.abort.abort();
    wake(t);
    for (const cb of t.grants.values()) cb();
    t.grants.clear();
    t.stream?.destroy();
  }
  async function granted(t, end) {
    const ticket = ++t.ticket;
    await new Promise(resolve => {
      t.grants.set(ticket, resolve);
      send({op:"ask",ticket,end});
    });
    t.abort.signal.throwIfAborted();
  }
  function network(t) {
    const load = async (address, opts = {}) => {
      const u = new URL(address);
      if (u.protocol !== "https:" || u.username || u.password ||
          !/(^|\.)mega\.(nz|co\.nz|io)$/.test(u.hostname)) throw Error("Unexpected MEGA download address.");
      const api = opts.method === "POST";
      const range = !api && /\/(\d+)-(\d+)$/.exec(u.pathname);
      const start = range ? Number(range[1]) : 0;
      const end = range ? Number(range[2]) + 1 : 0;
      if (!api && (!range || end <= start || end - start > t.chunk || end > t.size)) {
        throw Error("Unexpected download range. Scan the link again.");
      }
      t.abort.signal.throwIfAborted();
      await granted(t, end);
      const local = new AbortController();
      const stop = () => local.abort();
      t.abort.signal.addEventListener("abort",stop,{once:true});
      const timer = setTimeout(() => local.abort(new DOMException("Request timed out", "TimeoutError")), 90000);
      let received = 0, success = false;
      try {
        const res = await fetch(u, {...opts, signal:local.signal, redirect:"error",
          credentials:"omit", referrerPolicy:"no-referrer", cache:"no-store"});
        if (res.status === 509 || res.status === 429) {
          await res.body?.cancel();
          throw Error("MEGA transfer limit reached. Wait for the limit to reset.");
        }
        if (api && res.headers.get("X-Hashcash")) { success=true; return res; }
        if (!res.ok) {
          await res.body?.cancel();
          throw Error("MEGA returned HTTP " + res.status + ". Try again later.");
        }
        if (api) {
          const data = await res.json();
          if (data?.[0]?.s !== undefined && data[0].s !== t.size) throw Error("The file size changed. Scan the link again.");
          success = true;
          return {ok:true,status:200,headers:res.headers,json:async()=>data};
        }
        if (res.status !== 200 && res.status !== 206) throw Error("Unexpected download range.");
        const length = res.headers.get("content-length");
        if (length !== null && Number(length) !== end - start) {
          await res.body?.cancel();
          throw Error("Incomplete download. Check the connection and try again.");
        }
        const data = await res.arrayBuffer();
        if (data.byteLength !== end - start) throw Error("Incomplete download. Check the connection and try again.");
        received = data.byteLength;
        success = true;
        return {ok:true,status:200,headers:res.headers,arrayBuffer:async()=>data};
      } catch (error) {
        if (!t.abort.signal.aborted) send({op:"error",error:String(error?.message || "Connection failed")});
        throw error;
      } finally {
        clearTimeout(timer);
        t.abort.signal.removeEventListener("abort",stop);
        if (!t.abort.signal.aborted) send({op:"release",received,success});
      }
    };
    // Maintain a sliding window even if MEGAJS drains several buffered
    // parts in one turn. Each range is fetched once, in the browser.
    const pending = new Map();
    let next=0;
    return new mega.API(false, {fetch:async (address,opts={})=>{
      if (opts.method==="POST") return load(address,opts);
      const url=new URL(address);
      const range=/\/(\d+)-(\d+)$/.exec(url.pathname);
      if (!range) throw Error("Unexpected download range.");
      const start=Number(range[1]);
      if (Number(range[2])+1!==Math.min(t.size,start+t.chunk)) throw Error("Unexpected download range.");
      const ceiling=Math.min(t.size,start+t.limit*t.chunk);
      const prefix=url.pathname.slice(0,range.index+1);
      for (;next<ceiling;next+=t.chunk) {
        url.pathname=prefix+next+"-"+(Math.min(t.size,next+t.chunk)-1);
        pending.set(next,load(url.href,opts).then(response=>({response}),error=>({error})));
      }
      const part=pending.get(start);
      if (!part) throw Error("Unexpected download range.");
      pending.delete(start);
      const result=await part;
      if (result.error) throw result.error;
      return result.response;
    }});
  }
  async function wait(t) {
    while (!t.credit && !t.abort.signal.aborted) await new Promise(resolve => {t.wake=resolve;});
    t.abort.signal.throwIfAborted();
  }
  async function run(t) {
    try {
      if (t.size) {
        const file = new mega.File({downloadId:t.id,key:t.key,api:network(t)});
        const stream = file.download({
          forceHttps:true, maxConnections:t.limit, initialChunkSize:t.chunk, maxChunkSize:t.chunk,
          handleRetries(_tries, error, cb) { cb(error); }
        });
        t.stream=stream;
        stream.pause();
        let size=0;
        for await (const part of stream) {
          await wait(t);
          t.credit=false;
          size += part.byteLength;
          if (size > t.size) throw Error("The file size changed. Scan the share again.");
          // Copy exactly the occupied bytes before transferring ownership.
          const bytes = new Uint8Array(part.byteLength);
          bytes.set(part);
          send({op:"part",bytes}, [bytes.buffer]);
        }
        if (size !== t.size) throw Error("Incomplete download. Try again.");
      }
      await wait(t);
      send({op:"end"});
    } catch (error) {
      if (!t.abort.signal.aborted) send({op:"error",error:String(error?.message || "MEGA download failed.")});
    } finally {
      abort(t);
      if (task === t) task=null;
    }
  }
  port.onmessage = ({data:m}) => {
    if (m.op==="start") {
      task={...m,abort:new AbortController(),grants:new Map(),ticket:0,credit:true};
      run(task);
    } else if (m.op==="grant" && task) {
      task.grants.get(m.ticket)?.();
      task.grants.delete(m.ticket);
    } else if (m.op==="next" && task) {
      task.credit=true;
      wake(task);
    } else if (m.op==="stop") { abort(task); }
  };
  send({op:"ready"});
}
if (typeof WorkerGlobalScope !== "undefined" && globalThis instanceof WorkerGlobalScope) attach(globalThis);
`;

const PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linkbox Turbo · MEGA file browser</title>
<link rel="stylesheet" href="/style.css">
<link rel="icon" href="data:,">
<script type="module" src="/app.js"></script>
</head>
<body>
<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" class="defs">
  <symbol id="arrow" viewBox="0 0 24 24"><path d="M4 12h16m-7-7 7 7-7 7"/></symbol>
  <symbol id="link" viewBox="0 0 24 24"><path d="m10 13 4-4m-6 2 4-4 2-2a4.24 4.24 0 0 1 6 6l-3 3m-1-1-4 4-2 2a4.24 4.24 0 0 1-6-6l3-3"/></symbol>
  <symbol id="lock" viewBox="0 0 24 24"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/></symbol>
  <symbol id="video" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="4"/><path d="m10 9 5 3-5 3z"/></symbol>
  <symbol id="photo" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="4"/><circle cx="9" cy="9" r="1.55"/><path d="m4 18 5-4 3 2 5-6 4 4"/></symbol>
  <symbol id="other" viewBox="0 0 24 24"><path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5M9 13h6m-6 4h4"/></symbol>
  <symbol id="down" viewBox="0 0 24 24"><path d="M12 3v12m-5-5 5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4"/></symbol>
  <symbol id="search" viewBox="0 0 24 24"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></symbol>
  <symbol id="folder" viewBox="0 0 24 24"><path d="M3 7a3 3 0 0 1 3-3h4l3 3h5a3 3 0 0 1 3 3v7a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3ZM3 10h18"/></symbol>
</svg>
<header><div class="wrap bar">
  <div class="brand"><svg width="34" height="34" aria-hidden="true" viewBox="0 0 36 36"><rect x="0" y="0" width="36" height="36" rx="11" fill="#2454e7"/><path d="m7 12 11-6 11 6-11 6z" fill="#fff"/><path d="m7 16 11 6 11-6v5l-11 6-11-6z" fill="#a3f3ef"/><path d="m7 23 11 6 11-6-11 8z" fill="#fff"/></svg>Linkbox</div>
  <button class="plain" type="button" id="help">How it works <span class="question">?</span></button>
</div></header>
<main class="wrap">
  <section id="hero">
    <svg id="art" viewBox="0 0 290 208" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="back" x1="0" y1="0" x2=".85" y2=".88"><stop stop-color="#315edf"/><stop offset="1" stop-color="#112a92"/></linearGradient>
        <linearGradient id="front" x1=".1" y1="0" x2=".65" y2="1"><stop stop-color="#83bdff"/><stop offset=".24" stop-color="#4685ff"/><stop offset="1" stop-color="#224ddd"/></linearGradient>
        <linearGradient id="paper" x2=".9" y2="1"><stop stop-color="#fff"/><stop offset="1" stop-color="#cfddfc"/></linearGradient>
      </defs>
      <g transform="rotate(-8 145 104)">
        <path d="M46 58Q46 45 60 45h42q7 0 12 6l10 10h100q14 0 14 14v94q0 12-12 12H60q-14 0-14-14Z" fill="url(#back)"/>
        <g transform="rotate(-7 120 108)"><rect x="69" y="30" width="99" height="116" rx="10" fill="url(#paper)" stroke="white" stroke-width="2"/>
          <rect x="79" y="40" width="79" height="62" rx="5" fill="#a8d5fc"/><circle cx="99" cy="55" r="8" fill="#ffdb7b"/>
          <path d="m79 87 25-19 14 12 20-23 20 19v25H79Z" fill="#20bea8"/><path d="m79 89 19-9 29 12 31-15v25H79Z" fill="#128885"/></g>
        <g transform="rotate(18 180 94)">
          <rect x="139" y="29" width="82" height="112" rx="10" fill="url(#paper)" stroke="white" stroke-width="2"/>
          <circle cx="180" cy="61" r="19" fill="#8867ee"/><path d="m175 52 14 9-14 9Z" fill="white"/>
          <path d="M154 90h50m-50 9h36" stroke="#adc0ee" stroke-width="5" stroke-linecap="round"/>
        </g>
        <path d="M37 101q-1-12 11-12h69q6 0 11 5l10 10h86q14 0 12 12l-5 52q-1 13-14 13H62q-14 0-15-12Z" fill="url(#front)" stroke="#82aff9" stroke-width="1.5"/>
        <path d="M65 112h35" stroke="#d5e9ff" stroke-width="5" stroke-linecap="round"/>
        <path d="M137 124v33m-14-14 14 14 14-14" stroke="white" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
      </g>
      <path d="M238 18v24m-12-12h24M22 59v13m-6-6h12" stroke="#64a2ee" stroke-width="3.5" stroke-linecap="round"/><circle cx="265" cy="110" r="5" fill="#23b99d"/>
    </svg>
    <div class="copy">
      <h1>Browse a MEGA link</h1>
      <p>Download multiple files at once. Save them separately or in one ZIP.</p>
    </div>
    <form id="scanForm" autocomplete="off">
      <div class="inputbox">
        <svg class="ico"><use href="#link"/></svg>
        <input id="url" type="text" aria-label="MEGA link including key" inputmode="url" autocapitalize="off" autocorrect="off" spellcheck="false" autocomplete="off" maxlength="512" placeholder="Paste a MEGA file or folder link" required>
        <button class="plain" type="button" id="paste">Paste</button>
      </div>
      <button type="submit" class="primary" id="scan" disabled><span id="scanLabel">Scan link</span><svg class="ico"><use href="#arrow"/></svg></button>
    </form>
    <div class="hint"><svg class="ico"><use href="#lock"/></svg>Your link key stays in this browser.</div>
  </section>
  <noscript>Enable JavaScript to use this file browser.</noscript>
  <div id="status" role="status" aria-live="polite">Loading file browser…</div>
  <div class="transfer card" id="transfer" hidden>
    <div class="bar"><strong id="working"></strong><span id="percent"></span></div>
    <div class="bar stats"><b id="speed"></b><span id="lanes"></span></div>
    <progress id="progress" aria-label="Download progress"></progress>
    <div class="bar"><span id="detail"></span><div class="actions"><button class="plain" id="pause">Pause</button><button class="plain danger" id="cancel">Cancel</button></div></div>
  </div>
  <div class="card" id="ready" hidden>
    <strong id="readyTitle">Ready to save</strong>
    <p id="readyInfo"></p>
    <div id="copies"></div>
    <div class="actions"><a id="save" class="primary">Save to device</a><button id="discard" class="plain danger">Clear copy</button></div>
  </div>
  <section id="results" class="card" hidden>
    <div class="heading bar">
      <div class="title"><h2 id="title"></h2><div id="summary"></div></div>
      <button id="clear" class="plain">Clear</button>
    </div>
    <div class="bar modes">
      <div><strong>Download speed</strong><div id="modeNote"></div></div>
      <select id="mode" aria-label="Download speed">
        <option value="8" selected>Turbo</option>
        <option value="4">Balanced</option>
        <option value="2">Light</option>
      </select>
    </div>
    <div class="bar tools">
      <div id="filters" role="group" aria-label="File type">
        <button data-filter="all" aria-pressed="true">All</button>
        <button data-filter="video" aria-pressed="false">Videos</button>
        <button data-filter="photo" aria-pressed="false">Photos</button>
        <button data-filter="other" aria-pressed="false">Other</button>
      </div>
      <div class="inputbox search"><svg class="ico"><use href="#search"/></svg><input type="search" id="query" placeholder="Find a file or folder" aria-label="Search files"></div>
    </div>
    <div class="bar sub" id="choose"><label><input type="checkbox" id="checkAll"><span id="pickStatus"></span></label><button id="resetPick" class="plain">Reset</button></div>
    <div class="bar sub batchBar"><span id="count"></span><div class="actions" id="batchTools"><button id="batch" class="plain">Separate files</button><button id="zip" class="primary"><svg class="ico"><use href="#down"/></svg><span id="zipLabel">Save ZIP</span></button></div></div>
    <ul id="list"></ul>
    <div id="empty" hidden>No matching files.</div>
    <div class="bar" id="pages" hidden><button id="prev" class="plain">Previous</button><span id="pageNo"></span><button id="next" class="plain">Next</button></div>
  </section>
  <section id="start" class="card">
    <h2>Supported links</h2>
    <div class="example"><span class="badge"><svg class="ico"><use href="#folder"/></svg></span><div><strong>Shared folder</strong><code>mega.nz/folder/…#key</code></div></div>
    <div class="example"><span class="badge other"><svg class="ico"><use href="#other"/></svg></span><div><strong>Single file</strong><code>mega.nz/file/…#key</code></div></div>
    <p>Copy the full link, including everything after the #.</p>
  </section>
  <footer>Independent file browser · MEGA transfer limits apply</footer>
</main>
<dialog id="guide">
  <h2>How it works</h2>
  <ol>
    <li>Paste a full public link you have permission to use. Only the browser reads the key.</li>
    <li>Scan the link and select files. Your selection stays when you change filters. With no selection, the buttons apply to all matches on all pages.</li>
    <li>Turbo uses up to 8 parallel requests across 4 files. Try Balanced or Light on a slow connection or a phone with limited memory.</li>
    <li>Choose Separate files for individual save links, or Save ZIP for one download that keeps the folder structure.</li>
    <li>Choose a destination if prompted. Otherwise, tap <b>Save to device</b> when the file is ready. Keep this tab open until saving finishes.</li>
    <li>Pause and resume work in this tab. Reloading ends the transfer. MEGA may pause access when your transfer limit is reached.</li>
  </ol>
  <p>On browsers without a save picker, large downloads use temporary browser storage. You may need space for two copies. Once saved, use <b>Clear copy</b> to remove the temporary file.</p>
  <form method="dialog"><button class="primary">Got it</button></form>
</dialog>
</body>
</html>
`;

const STYLES = String.raw`*{box-sizing:border-box}
:root{font:16px/1.48 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;color:#14243f;background:#f6f8fc;--blue:#214edc;--muted:#56657c;--border:#dde4f0}
body,h1,h2,p,ul{margin:0}button,input,a{font:inherit;color:inherit}button,a.primary{cursor:pointer;font-weight:600;line-height:1.3;font-size:14px;border:none;background:none;display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:10px 12px;border-radius:10px;text-decoration:none}
button:disabled{opacity:.55;cursor:default}button:not(:disabled):active,.primary:active{transform:translateY(1px)}
[hidden]{display:none!important}button:focus-visible,a:focus-visible,.inputbox:focus-within{outline:3px solid #779cff;outline-offset:3px}
.defs{width:0;height:0;position:absolute;overflow:hidden}
.ico{width:21px;height:21px;display:block;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linejoin:round;stroke-linecap:round;flex:none}
header{border-bottom:1px solid var(--border);background:white}
.wrap{margin:auto;width:min(960px,92%)}.bar,.brand,.inputbox,.actions,.hint,.example,li.file{display:flex;align-items:center}.bar{justify-content:space-between;gap:14px}
header .wrap{height:78px}.brand{gap:10px;letter-spacing:-1px;font-size:23px;font-weight:750}
.plain{color:var(--blue)}.plain:not(:disabled):hover{background:#eef3ff}.danger{color:#b32536}#help{color:#495976;padding-right:2px}.question{border:1.6px solid;border-radius:50%;font-size:12px;width:18px;height:18px}
#hero{position:relative;isolation:isolate;background:linear-gradient(110deg,#edf3ff,#e6efff 68%,#d5e7ff);border:1px solid #d9e5fc;border-radius:24px;padding:40px;margin:36px 0 22px;overflow:hidden}
#art{width:30%;position:absolute;right:1.8%;top:11%;filter:drop-shadow(0 20px 14px #3156a327);z-index:-1}
.copy,#scanForm,.hint{max-width:72%}
h1{text-wrap:balance;font-size:clamp(30px,4.4vw,45px);line-height:1.16;letter-spacing:-.05em}
p{color:var(--muted);font-size:15px}.copy p{margin:11px 0 25px;font-size:16px;max-width:475px}
#scanForm{background:white;display:flex;gap:8px;padding:7px;border-radius:15px;box-shadow:0 7px 18px #2037710d,0 0 0 1px #cbdaf4}
.inputbox{gap:8px;min-width:0;flex:auto;background:white;color:#60718e;padding:0 3px 0 10px;border-radius:10px}
input{background:transparent;width:100%;border:none;outline:none;min-width:0;font-size:16px;padding:10px 0;color:#14243f}
input::placeholder{color:#6d7b94;font-size:14px}#paste{font-size:13px;padding:10px 7px}
.primary,a.primary{color:white;background:var(--blue);padding:12px 18px;white-space:nowrap;min-height:44px}.primary:not(:disabled):hover{background:#153cb5}
#scan{min-height:48px;padding:12px 20px}
.hint{margin:17px 0 0;font-size:13px;gap:6px;color:#475b7e}.hint .ico{width:16px;height:16px}
.card{background:white;border:1px solid var(--border);border-radius:20px;margin:18px 0;padding:25px 30px;box-shadow:0 4px 10px #19265b03}
h2{font-size:21px;line-height:1.26;letter-spacing:-.55px;overflow-wrap:anywhere}
#start{display:grid;grid-template-columns:1fr 1fr;gap:20px 12px}#start h2,#start p{grid-column:1/-1}#start p{font-size:14px;border-top:1px solid #ebeff6;padding-top:17px}
.example{gap:14px}.example strong{font-weight:600;font-size:15px}code{display:block;color:var(--muted);font-size:14px;line-height:1.7}
.badge{border-radius:12px;color:var(--blue);background:#eaf1ff;display:grid;place-items:center;flex:none;width:44px;height:44px}
.badge.video{background:#f1ebff;color:#6f45d5}.badge.photo{background:#ddf9f3;color:#06816a}.badge.other{background:#f0f3f9;color:#505f7c}
footer{color:#65748c;text-align:center;font-size:13px;padding:4px 0 32px}
#status:not(:empty){background:#eaf2ff;color:#224ea4;padding:14px 20px;border-radius:14px;margin:14px 0;font-size:15px;overflow-wrap:anywhere}#status.error:not(:empty){background:#ffebec;color:#a31934}
#working,.title,.filename{min-width:0;overflow-wrap:anywhere}.actions{gap:6px}.actions button{padding:10px}
#detail,#summary,#pageNo,#count,#readyInfo{color:var(--muted);font-size:14px}#readyInfo{margin:8px 0 14px}#summary{margin-top:5px}
progress{width:100%;accent-color:var(--blue);height:14px;margin:15px 0 2px}
.tools{margin:22px 0 14px;flex-wrap:wrap}#filters{display:flex;gap:2px;background:#f2f5fa;padding:4px;border-radius:12px}#filters button{color:#546581;flex:1}#filters [aria-pressed="true"]{background:white;box-shadow:0 1px 4px #152c571f;color:var(--blue)}
.search{border:1px solid var(--border);padding:0 10px;max-width:295px}.search input{padding:9px 0}.sub{padding:0 0 14px}
ul{padding:0}li.file{list-style:none;gap:14px;padding:15px 0;border-top:1px solid #e9eef6}.filename{flex:1}.filename strong{font-weight:600;font-size:15px;display:block}.filename small{display:block;font-size:13px;color:var(--muted);margin-top:3px}
.get{background:#f1f5ff;color:var(--blue);padding:11px}.get:not(:disabled):hover{background:#dae6ff}#empty{text-align:center;color:var(--muted);padding:30px 0}
#pages{border-top:1px solid var(--border);padding-top:15px}
dialog{max-width:min(440px,92vw);padding:26px;border:0;border-radius:20px;color:inherit}dialog::backdrop{background:#0c1a3d65}dialog ol{padding:0 0 0 20px;font-size:15px}dialog li{margin:10px 0}dialog p{font-size:14px}dialog form{margin-top:20px}
@media(max-width:820px){#hero{padding:30px}#art{width:26%;right:1%;top:14%}.copy,#scanForm,.hint{max-width:76%}.search{max-width:none}#scan{padding:12px}#filters button{padding:10px}#scanForm .ico{width:19px}}
@media(max-width:680px){
  .wrap{width:calc(100% - 32px)}header .wrap{height:64px}.brand{font-size:21px;gap:8px}.brand svg{width:30px}#help{font-size:13px}
  #hero{padding:24px 18px 20px;border-radius:19px;margin:20px 0 15px}#art{top:17px;width:29%;right:1.8%}.copy{max-width:72%}.copy h1{font-size:clamp(27px,7.5vw,34px)}.copy p{font-size:14px;margin:10px 0 19px}
  #scanForm,.hint{max-width:none}#scanForm{padding:0;background:transparent;box-shadow:none;display:grid;grid-template-columns:100%;gap:10px}#scanForm .inputbox{height:52px;padding:0 7px 0 11px;border:1px solid #cbdaf4}#url::placeholder{font-size:13px}.hint{font-size:12px;margin-top:13px;justify-content:center}
  .card{padding:20px 17px;border-radius:17px;margin:14px 0}.example{gap:13px}#start{grid-template-columns:1fr;gap:17px}
  h2{font-size:19px}#start p{font-size:13px}footer{font-size:12px;padding-top:7px}
  .bar{gap:8px}.tools{gap:12px;margin:17px 0 13px}#filters,.search{width:100%}#filters button{font-size:13px;padding:11px 6px}#zip{font-size:13px;padding:10px 12px}.sub{padding-bottom:12px}
  li.file{gap:10px}.file .badge{width:38px;height:40px}.get span{display:none}.filename strong{font-size:14px}#count,#detail,#summary{font-size:13px}.actions{gap:0}.actions button{font-size:13px;padding:10px 8px}.transfer .bar:last-child{flex-wrap:wrap}#ready .actions{gap:8px;flex-wrap:wrap}
}
@media(max-width:365px){#hero{padding:18px 13px}#paste{padding-inline:4px}.inputbox{gap:5px}#filters button{padding-inline:4px}.card{padding:17px 12px}.copy{max-width:76%}.question{display:none}#art{width:25%}.get{padding-inline:9px}#zip .ico{display:none}}

#mode, .pick, #checkAll{cursor:pointer}
.modes{background:#f1f6ff;border:1px solid #dce7ff;border-radius:14px;margin-top:20px;padding:13px 15px}
.modes strong{font-size:15px}
#mode{border:1px solid #cbdbfa;background:#fff;color:#204bc0;font-family:inherit;font-size:15px;font-weight:650;height:44px;border-radius:10px;padding:0 10px;min-width:120px}
#modeNote{font-size:13px;color:#466088;margin-top:2px}
#choose{min-height:46px;padding:0 0 5px;font-size:14px;color:#3a4f73}
#choose label{display:flex;gap:12px;align-items:center;cursor:pointer;padding:10px 0}
.pick,#checkAll{width:19px;height:19px;margin:0;flex:none;accent-color:var(--blue)}
#batchTools{gap:8px}
#batchTools button{min-height:44px;padding:10px 16px}
.stats{font-size:14px;margin-top:12px;color:#556682;font-variant-numeric:tabular-nums;flex-wrap:wrap}
#speed{font-weight:700;color:#1554cb;font-size:17px}
#copies{max-height:45vh;overflow:auto}
#copies a{display:block;overflow-wrap:anywhere;background:#edf4ff;color:var(--blue);padding:12px 14px;margin-bottom:7px;font-size:15px;font-weight:600;text-decoration:none;border-radius:10px}
#copies a.tapped{color:#12715a;background:#e1f7ee}
#readyInfo{overflow-wrap:anywhere}
@media(max-width:680px){
  .modes{padding:11px 12px;gap:9px}
  #mode{min-width:92px;max-width:110px;padding:0 6px;font-size:14px}
  #modeNote{font-size:12px}
  #batchTools{width:100%}
  #batchTools button{flex:auto;padding:10px 8px;font-size:13px;white-space:nowrap}
  .batchBar{align-items:stretch;flex-direction:column}
  .stats{gap:4px;font-size:12px}
  .modes strong{font-size:14px}
  #choose label{font-size:13px;gap:9px}
  #choose{min-height:36px}
  #choose button{font-size:13px}
}
@media(max-width:365px){.file .badge{display:none}#batchTools{flex-wrap:wrap}}
#batch{background:#edf3ff}
`;

const APP = String.raw`import { mega, makeZip, predictLength } from "/vendor.js";

import { attach } from "/lane.js";
const $ = id => document.getElementById(id);
const MAX_FILES = 5000, PAGE_SIZE = 50, MIB = 1048576;
const videos = new Set("mp4 mkv avi mov wmv flv webm m4v ts 3gp mpg mpeg m2ts".split(" "));
const photos = new Set("jpg jpeg png gif webp bmp tiff tif heic heif raw avif dng".split(" "));
const labels = { all: "All", video: "Videos", photo: "Photos", other: "Other" };
let items = [], matches = [], group = "all", page = 0, rootName = "", busy = false;
let active = null, pending = null, isFolder = false;

class Notice extends Error {}
function message(text = "", error = false) {
  $("status").textContent = text;
  $("status").classList.toggle("error", error);
}
function showError(error) {
  const text = String(error?.message || "");
  if (error instanceof Notice) return message(text, true);
  if (error?.name === "AbortError") return message("Cancelled.");
  if (error?.name === "QuotaExceededError") return message("Not enough free browser storage. Free some space or save a smaller selection.", true);
  if (/overquota|bandwidth|quota|ratelimit|509/i.test(text)) return message("MEGA has limited this transfer. Wait for the limit to reset, then try again.", true);
  if (/enoent|blocked|eaccess|expired|node .*not found/i.test(text)) return message("This share is unavailable. Check that the link is still active.", true);
  if (/provided key|decrypt|invalid key|ekey|key length/i.test(text)) return message("The key did not open this share. Copy the complete link including the part after #.", true);
  if (/MAC verification|integrity/i.test(text)) return message("File verification failed. The transfer was discarded. Scan the original link again.", true);
  if (/timed out|timeout/i.test(text)) return message("MEGA took too long to respond. Check the connection and try again.", true);
  if (/fetch|network|connection/i.test(text)) return message("Could not reach MEGA. Check your connection or open the original link in MEGA.", true);
  if (error?.name === "NotAllowedError" || error?.name === "SecurityError") return message("Saving was blocked. Open the page in its own tab and allow the download.", true);
  message("Could not complete the request. Check the link in MEGA and try again.", true);
}
function human(n) {
  if (n < 1024) return n + " B";
  const i = Math.min(5, Math.floor(Math.log(n) / Math.log(1024)));
  return Number((n / 1024**i).toFixed(2)) + " " + ["B","KiB","MiB","GiB","TiB","PiB"][i];
}
function total(list) {
  const n = list.reduce((s, item) => s + item.size, 0);
  if (!Number.isSafeInteger(n)) throw new Notice("This selection is too large.");
  return n;
}
function count(n) { return n + (n === 1 ? " file" : " files"); }

// Only accept real MEGA share formats. A fragment may select a folder or file.
function parseLink(raw) {
  let u, value = raw.trim();
  if (/^(?:www\.)?mega\.(?:nz|co\.nz)\//i.test(value)) value = "https://" + value;
  try { u = new URL(value); } catch {}
  if (!u || u.protocol !== "https:" || u.port || u.username || u.password ||
      !/^(www\.)?mega\.(nz|co\.nz)$/.test(u.hostname)) {
    throw new Notice("Paste a valid https://mega.nz file or folder link.");
  }
  let kind, id, key, selected, selectedType;
  const legacy = /^#(F?)!([\w-]{8})!([\w-]+)(?:!([\w-]{8}))?$/.exec(u.hash);
  if (legacy && u.pathname === "/") {
    kind = legacy[1] ? "folder" : "file";
    [, , id, key, selected] = legacy;
  } else {
    const path = /^\/(folder|file|embed(?:\/file)?)\/([\w-]{8})\/?$/.exec(u.pathname);
    if (!path) throw new Notice("Use a public MEGA file or folder link.");
    kind = path[1] === "folder" ? "folder" : "file";
    id = path[2];
    const hash = /^#([\w-]+)(?:\/(file|folder)\/([\w-]{8}))?\/?$/.exec(u.hash);
    if (hash) [, key, selectedType, selected] = hash;
  }
  if (key?.length !== (kind === "file" ? 43 : 22) || (kind === "file" && selected)) {
    throw new Notice("Copy the full MEGA link, including the key after #.");
  }
  return { url: "https://mega.nz/" + kind + "/" + id + "#" + key, selected, selectedType };
}

// Sanitize each segment separately and keep colliding names distinct in ZIPs.
const encoder = new TextEncoder();
function safeName(name) {
  let s = String(name || "file").normalize("NFC")
    .replace(/[\\/:*?"<>|\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "_")
    .trim().replace(/[ .]+$/g, "");
  if (!s || s === "." || s === "..") s = "file";
  if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)/i.test(s)) s = "_" + s;
  if (encoder.encode(s).length > 220) {
    const suffix = /\.[a-zA-Z0-9]{1,12}$/.exec(s)?.[0] || "";
    let shortened = "";
    for (const c of s) {
      if (encoder.encode(shortened + c).length > 203) break;
      shortened += c;
    }
    s = shortened.trimEnd() + suffix;
  }
  return s;
}
function uniqueName(name, taken) {
  let current = name, i = 2, dot = name.lastIndexOf(".");
  if (dot <= 0) dot = name.length;
  while (taken.has(current.toLowerCase())) {
    current = name.slice(0, dot) + " (" + (i++) + ")" + name.slice(dot);
  }
  taken.add(current.toLowerCase());
  return current;
}
function collect(root) {
  const result = [], seen = new Set(), stack = [{node: root, dir:"", name:safeName(root.name), depth:0}];
  while (stack.length) {
    const {node, dir, name, depth} = stack.pop();
    if (seen.has(node) || depth > 128) throw new Notice("This folder has a loop or is too deeply nested.");
    seen.add(node);
    if (!node.attributes || typeof node.name !== "string" || node.key?.length !== (node.directory ? 16 : 32)) {
      throw new Notice("A file or folder could not be opened with this key. Try a smaller share.");
    }
    if (node.directory) {
      const folder = node === root ? "" : dir + name + "/";
      const taken = new Set();
      const children = node.children.map(child => ({
        node:child, dir:folder, name:uniqueName(safeName(child.name),taken), depth:depth + 1
      }));
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
      continue;
    }
    if (result.length >= MAX_FILES) throw new Notice("This share exceeds 5,000 files. Open a subfolder link.");
    if (!Number.isSafeInteger(node.size) || node.size < 0) throw new Notice("MEGA returned an invalid file size.");
    const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
    const type = videos.has(ext) ? "video" : photos.has(ext) ? "photo" : "other";
    result.push({node, name, dir, path:dir + name, size:node.size, type});
  }
  return result;
}

function newJob() {
  const controller = new AbortController();
  return { controller, signal:controller.signal, paused:null, wake:null, stream:null };
}
async function resumeGate(job) {
  while (job.paused) await job.paused;
  job.signal.throwIfAborted();
}
function unpause(job) {
  job.paused = null;
  job.wake?.();
  job.wake = null;
  $("pause").textContent = "Pause";
  if (job.pool) {
    job.tick=performance.now();
    job.baseline=job.received;
    job.pool.pump();
  }
}
function stop(job) {
  job.controller.abort();
  unpause(job);
  job.pool?.close();
}
// The browser talks directly to MEGA. Neither keys nor data go to the Worker.
function makeAPI(job) {
  return new mega.API(false, {fetch: async (address, opts = {}) => {
    await resumeGate(job);
    const u = new URL(address);
    if (u.protocol !== "https:" || u.username || u.password ||
        !/(^|\.)mega\.(nz|co\.nz|io)$/.test(u.hostname)) {
      throw new Notice("Unexpected MEGA download address. Open the original share in MEGA.");
    }
    const abort = new AbortController();
    const cancel = () => abort.abort(job.signal.reason);
    job.signal.addEventListener("abort", cancel, {once:true});
    const timer = setTimeout(() => abort.abort(new DOMException("Timeout", "TimeoutError")), 90000);
    try {
      const response = await fetch(u, {...opts, signal:abort.signal, redirect:"error",
        credentials:"omit", referrerPolicy:"no-referrer", cache:"no-store"});
      if (response.status === 509 || response.status === 429) {
        await response.body?.cancel();
        throw new Notice("MEGA transfer limit reached. Wait for the limit to reset before retrying.");
      }
      if (!response.ok && !response.headers.get("X-Hashcash")) {
        await response.body?.cancel();
        throw new Notice("MEGA returned HTTP " + response.status + ". Check the link or try again later.");
      }
      if (opts.method === "POST") {
        if (response.headers.get("X-Hashcash")) return response;
        const data = await response.json();
        return {ok:true, status:200, headers:response.headers, json:async () => data};
      }
      throw new Notice("Unexpected metadata request.");
    } finally {
      clearTimeout(timer);
      job.signal.removeEventListener("abort", cancel);
    }
  }});
}

async function scan(event) {
  event.preventDefault();
  if (busy) return;
  if (pending) return message("Finish saving and clear the current copy first.", true);
  let link;
  try { link = parseLink($("url").value); } catch (e) { showError(e); return; }
  clearList();
  const job = newJob();
  active = job;
  setBusy(true);
  $("scanLabel").textContent = "Scanning…";
  message("Reading the shared link…");
  const timeout = setTimeout(() => job.controller.abort(new DOMException("Timeout", "TimeoutError")), 105000);
  try {
    const file = mega.File.fromURL(link.url, {api:makeAPI(job), loadedFile:link.selected});
    const root = await file.loadAttributes();
    job.signal.throwIfAborted();
    if (link.selectedType && (root.directory !== (link.selectedType === "folder"))) {
      throw new Notice("The selected item does not match the link.");
    }
    items = collect(root);
    rootName = safeName(root.name);
    isFolder = root.directory;
    $("title").textContent = rootName;
    $("summary").textContent = count(items.length) + " · " + human(total(items));
    $("start").hidden = true;
    $("results").hidden = false;
    $("url").value = "";
    message(items.length ? "" : "This folder is empty.");
    render();
  } catch (e) {
    showError(job.signal.aborted ? job.signal.reason : e);
  } finally {
    clearTimeout(timeout);
    active = null;
    $("scanLabel").textContent = "Scan link";
    setBusy(false);
  }
}
function clearList() {
  picked.clear();
  items = []; matches = []; page = 0; group = "all"; rootName = ""; isFolder = false;
  $("query").value = "";
  $("list").replaceChildren();
  $("results").hidden = true;
  $("start").hidden = false;
  message();
}
function setBusy(flag) {
  busy = flag;
  for (const el of document.querySelectorAll("#scanForm button,#scanForm input,#results button,#results input,#results select")) el.disabled = flag;
  if (!flag) updateButtons();
}
function updateButtons() {
  selectStatus(); modeInfo();
  $("zip").hidden = !isFolder;
  $("prev").disabled = page === 0;
  $("next").disabled = (page + 1) * PAGE_SIZE >= matches.length;
  for (const button of document.querySelectorAll(".get")) button.disabled = !!pending;
}
function render() {
  const query = $("query").value.toLowerCase().trim();
  matches = items.filter(x => (group === "all" || group === x.type) && x.path.toLowerCase().includes(query));
  const pages = Math.ceil(matches.length / PAGE_SIZE);
  page = Math.max(0, Math.min(page, pages - 1));
  $("count").textContent = count(matches.length) + " · " + human(total(matches));
  $("zipLabel").textContent = "Save ZIP (" + matches.length + ")";
  $("empty").hidden = matches.length > 0;
  $("pages").hidden = pages <= 1;
  $("pageNo").textContent = (page + 1) + " / " + pages;
  for (const button of document.querySelectorAll("[data-filter]")) {
    const key = button.dataset.filter;
    button.textContent = labels[key];
    button.setAttribute("aria-pressed", String(group === key));
  }
  const list = document.createDocumentFragment();
  for (const row of matches.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)) {
    const el = document.createElement("li");
    el.className = "file";
    el.innerHTML = '<span class="badge"><svg class="ico"><use/></svg></span><div class="filename"><strong></strong><small></small></div><button class="get"><svg class="ico"><use href="#down"/></svg><span>Save</span></button>';
    if (isFolder) {
      const checkbox=document.createElement("input");
      checkbox.type="checkbox";
      checkbox.className="pick";
      checkbox.checked=picked.has(row);
      checkbox.setAttribute("aria-label","Select "+row.path);
      checkbox.onchange=()=> {
        if (checkbox.checked) picked.add(row); else picked.delete(row);
        selectStatus();
      };
      el.prepend(checkbox);
    }
    el.querySelector(".badge").classList.add(row.type);
    el.querySelector(".badge use").setAttribute("href", "#" + row.type);
    el.querySelector("strong").textContent = row.name;
    el.querySelector("small").textContent = human(row.size) + (row.dir ? " · " + row.dir : "");
    const button = el.querySelector("button");
    button.setAttribute("aria-label","Save " + row.path);
    button.onclick = () => download([row], false);
    list.append(el);
  }
  $("list").replaceChildren(list);
  updateButtons();
}

// Transfer manager. One network budget for the whole batch, including
// metadata requests. Only the first block of later ZIP entries is prefetched.
const picked = new Set();
function downloadRows() { return picked.size ? items.filter(x=>picked.has(x)) : matches; }
function selectStatus() {
  const rows = downloadRows();
  const n = matches.reduce((k,x)=>k+Number(picked.has(x)),0);
  $("checkAll").checked = !!matches.length && n === matches.length;
  $("checkAll").indeterminate = n > 0 && n < matches.length;
  $("checkAll").disabled = busy || !matches.length;
  $("pickStatus").textContent = picked.size ? picked.size + " selected · " + human(total(rows)) : "Select all matches";
  $("resetPick").hidden = !picked.size;
  $("zipLabel").textContent = "Save ZIP (" + rows.length + ")";
  $("batch").textContent = rows.length === 1 ? "Download file" : "Separate files";
  $("batch").disabled = $("zip").disabled = busy || !rows.length || !!pending;
  $("batchTools").hidden = !isFolder;
  $("choose").hidden = !isFolder;
}
function modeInfo() {
  const limit = Number($("mode").value);
  $("modeNote").textContent = "Up to " + limit + " parallel requests" +
    (isFolder ? " · " + (limit / 2) + (limit===2 ? " file" : " files") + " at once" : "");
}
$("mode").onchange = modeInfo;
$("checkAll").onchange = () => {
  for (const row of matches) {
    if ($("checkAll").checked) picked.add(row); else picked.delete(row);
  }
  render();
};
$("resetPick").onclick = () => { picked.clear(); render(); };
$("batch").onclick = () => download(downloadRows().slice(), false);
$("zip").onclick = () => download(downloadRows().slice(), true);

function showMeter(job) {
  const now=performance.now();
  const seconds=(now-job.tick)/1000;
  if (job.paused) {
    $("speed").textContent="Paused";
    job.rate=0;
  } else {
    if (seconds>=0.4) {
      const current=(job.received-job.baseline)/seconds;
      job.rate=job.rate ? job.rate*0.55 + current*0.45 : current;
      job.tick=now;
      job.baseline=job.received;
    }
    $("speed").textContent=(job.rate/1000000).toFixed(2) + " MB/s";
  }
  const left = job.total - job.received;
  const eta = left > 0 && job.rate > 1000 ? Math.ceil(left/job.rate) : 0;
  $("lanes").textContent=job.used + " / " + job.limit + " requests" +
    (eta ? " · " + (eta>59 ? Math.floor(eta/60)+"m " : "") + (eta%60)+"s left" : "");
  const fraction=job.total ? Math.min(1,job.received/job.total) : 0;
  $("progress").value=fraction;
  $("percent").textContent=Math.floor(100*fraction)+"%";
  $("detail").textContent=human(job.received)+" of "+human(job.total);
}

function createPool(job, rows, zipped) {
  const limit=job.limit=Number($("mode").value);
  const width=Math.min(rows.length, limit/2);
  const lanes=[];
  const owners=new Map();
  let cursor=0, closed=false, blocked=false;
  job.tick=performance.now();
  job.total=total(rows);
  job.rate=job.used=job.baseline=job.received=0;
  const timer=setInterval(()=>showMeter(job),450);
  showMeter(job);
  function pump() {
    if (closed || blocked || job.paused || job.signal.aborted) return;
    let idle=0;
    while (job.used < limit && idle < lanes.length) {
      const lane=lanes[cursor++ % lanes.length];
      const turn=lane.waiting[0];
      const ahead=lane.consuming ? limit : 1;
      if (!turn || turn.end > lane.released + lane.chunk * ahead) { idle++; continue; }
      // Reserve the first request for each new file, so a large first file
      // cannot occupy every slot while the other threads are starting.
      const reserve=lanes.filter(x=>x!==lane && x.needsFirst && !x.inflight).length;
      if (job.used >= limit-reserve) { idle++; continue; }
      if (turn.end>0) lane.needsFirst=false;
      lane.inflight++;
      job.used++;
      lane.waiting.shift();
      lane.port.postMessage({op:"grant",ticket:turn.ticket});
      idle=0;
    }
  }
  function close() {
    if (closed) return;
    closed=true;
    clearInterval(timer);
    for (const lane of lanes) {
      lane.notify?.();
      lane.port?.terminate?.();
      if (lane.local) {
        lane.port.postMessage({op:"stop"});
        lane.port.close();
      }
    }
    owners.clear();
  }
  function fail(err) {
    if (closed || job.signal.aborted) return;
    job.failure=err;
    stop(job);
  }
  job.pool={close,pump};
  function connect(lane, local=false) {
    let port;
    if (!local) {
      try { port=new Worker("/lane.js",{type:"module"}); }
      catch { return connect(lane,true); }
      port.onerror = e => {
        e.preventDefault();
        port.terminate();
        if (closed) return;
        if (!lane.ready) connect(lane,true);
        else fail(new Notice("Download thread stopped. Try a lighter speed setting."));
      };
    } else {
      const channel=new MessageChannel();
      port=channel.port1;
      lane.local=true;
      attach(channel.port2);
    }
    lane.port=port;
    port.onmessage = ({data:m})=>{
      if (closed || lane.port!==port) return;
      if (m.op === "ready") {
        lane.ready=true;
        if (lane.start) port.postMessage(lane.start);
      } else if (m.op === "ask") {
        lane.waiting.push(m);
        pump();
      } else if (m.op === "release") {
        lane.inflight--;
        job.used--;
        job.received+=m.received;
        if (!m.success) blocked=true;
        pump();
      } else if (m.op === "error") {
        const txt=String(m.error || "");
        fail(/^(MEGA returned HTTP|MEGA transfer limit|Incomplete download|The file size changed|Unexpected download range)/.test(txt)
          ? new Notice(txt) : new Error(txt));
      } else {
        lane.data=m;
        lane.notify?.();
        lane.notify=null;
      }
    };
  }
  function start(lane,index) {
    if (index>=rows.length || closed) { pump(); return; }
    const item=rows[index];
    lane.chunk = item.size <= 4*MIB ? 256*1024 : MIB;
    lane.released=0;
    lane.needsFirst=item.size>0;
    lane.inflight=0;
    lane.consuming=!zipped || index===0;
    lane.start={op:"start",key:Uint8Array.from(item.node.key), id:item.node.downloadId,
      size:item.size,chunk:lane.chunk,limit};
    owners.set(item,lane);
    if (lane.ready) lane.port.postMessage(lane.start);
  }
  for(let i=0;i<width;i++) {
    const lane={waiting:[],ready:false,data:null};
    lanes.push(lane);
    connect(lane);
    start(lane,i);
  }
  let next=width;
  async function* read(item) {
    await resumeGate(job);
    const lane=owners.get(item);
    if (!lane) throw new Notice("The transfer queue was interrupted. Retry the download.");
    lane.consuming=true;
    pump();
    while (true) {
      await resumeGate(job);
      if (!lane.data) await new Promise(resolve=> {lane.notify=resolve;});
      await resumeGate(job);
      const m=lane.data;
      lane.data=null;
      if (m.op==="end") break;
      yield m.bytes;
      await resumeGate(job);
      lane.released+=m.bytes.byteLength;
      lane.port.postMessage({op:"next"});
      pump();
    }
    owners.delete(item);
    lane.start=null;
    if (zipped) start(lane,next++);
  }
  return {read, lanes, start, close, pump};
}
async function* bytesOf(item,job) { yield* job.pool.read(item); }
function* entries(rows, job) {
  let i = 0;
  for (const row of rows) {
    $("working").textContent = (++i) + " / " + rows.length + " · " + row.name;
    yield { name:row.path, size:row.size, input:bytesOf(row, job) };
  }
}

async function* readZip(rows, job, size) {
  const reader = makeZip(entries(rows, job), {length:size, compress:false}).getReader();
  let ended = false;
  try {
    while (true) {
      await resumeGate(job);
      const { value, done } = await reader.read();
      if (done) { ended = true; break; }
      yield value;
    }
  } finally {
    if (!ended) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// A native save picker is preferred. For mobile browsers, use Blob storage for
// small files and private temporary disk space for larger ones.
const TMP = "linkbox-downloads-v1";
const MEMORY_LIMIT = navigator.storage?.getDirectory ? 32 * MIB : 64 * MIB;
async function tempDir(create = false) {
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(TMP, {create});
}
async function purgeStale() {
  try {
    const dir = await tempDir();
    for await (const [key, handle] of dir.entries()) {
      if (handle.kind !== "file" || !/^[0-9a-f-]{36}\.part$/.test(key)) continue;
      const file = await handle.getFile();
      if (Date.now() - file.lastModified > 86400000) await dir.removeEntry(key);
    }
  } catch { /* An empty origin or a private tab may have no storage. */ }
}
async function output(name, size, mime, store="auto") {
  if (store==="auto" && typeof window.showSaveFilePicker === "function" && window.top === window) {
    let target;
    try { target = await window.showSaveFilePicker({suggestedName:name}); }
    catch (e) {
      if (e.name !== "SecurityError" && e.name !== "NotSupportedError" && e.name !== "TypeError") throw e;
    }
    if (target) {
      const writer = await target.createWritable();
      return { write:chunk => writer.write(chunk), finish:() => writer.close(), abort:() => writer.abort() };
    }
  }
  if (store!=="disk" && size <= MEMORY_LIMIT) {
    const chunks = [];
    return {
      write(chunk) { chunks.push(chunk.slice()); },
      async finish() { const blob=new Blob(chunks,{type:mime}); chunks.length=0; return {blob}; },
      async abort() { chunks.length = 0; }
    };
  }
  if (!navigator.storage?.getDirectory) throw new Notice("This browser has no temporary disk storage for this batch. Use a smaller selection or open the share in MEGA.");
  const dir = await tempDir(true);
  const id = crypto.randomUUID() + ".part";
  const cleanup = () => dir.removeEntry(id);
  const handle = await dir.getFileHandle(id, {create:true});
  let writer;
  try { writer = await handle.createWritable(); }
  catch (e) { await cleanup().catch(() => {}); throw e; }
  return {
    write:chunk => writer.write(chunk),
    async finish() {
      await writer.close();
      const file = await handle.getFile();
      if (file.size !== size) throw new Notice("The temporary file was incomplete.");
      return {blob:file, cleanup};
    },
    async abort() {
      await writer.abort().catch(() => {});
      await cleanup().catch(() => {});
    }
  };
}
function offer(list) {
  const multi=list.length>1;
  pending = list.map(row=>({...row,url:URL.createObjectURL(row.blob)}));
  $("readyTitle").textContent = multi ? list.length+" files ready" : "Ready to save";
  $("readyInfo").textContent = multi ? "Tap each file to save it. Clear the copies once all downloads finish." :
    list[0].name + " · " + human(list[0].blob.size) + ". Clear the copy once your download finishes.";
  $("save").hidden=multi;
  $("copies").replaceChildren();
  $("discard").textContent = multi ? "Clear copies" : "Clear copy";
  for (const row of pending) {
    const link=multi ? document.createElement("a") : $("save");
    link.href=row.url;
    link.download=row.name;
    if (multi) {
      link.textContent="↓  " + row.name + " · " + human(row.blob.size);
      link.onclick=()=>link.classList.add("tapped");
      $("copies").append(link);
    }
  }
  $("ready").hidden = false;
}
async function discard() {
  if (!pending) return true;
  for (const copy of pending) {
    if (copy.cleanup) {
      try { await copy.cleanup(); copy.cleanup=null; }
      catch { message("Could not clear temporary storage. Wait for the save to finish and try again.", true); return false; }
    }
  }
  for (const row of pending) URL.revokeObjectURL(row.url);
  pending=null;
  $("copies").replaceChildren();
  $("save").removeAttribute("href");
  $("save").removeAttribute("download");
  $("readyInfo").textContent="";
  $("ready").hidden=true;
  updateButtons();
  message();
  return true;
}

async function writeAll(stream, writer, expected, job) {
  let written=0;
  for await (const chunk of stream) {
    await resumeGate(job);
    if (written+chunk.byteLength > expected) throw new Notice("The output length changed. Scan the folder again.");
    await writer.write(chunk);
    written+=chunk.byteLength;
  }
  await resumeGate(job);
  if (written!==expected) throw new Notice("Unexpected output size. Download discarded.");
}

async function separate(rows,job) {
  const pool=job.pool, files=[], taken=new Set();
  let next=pool.lanes.length, completed=0;
  let memory=MEMORY_LIMIT;
  const names=rows.map(row=>uniqueName(row.name,taken));
  const store=rows.map(row=> {
    if (row.size<=memory) {memory-=row.size; return "memory";}
    return "disk";
  });
  $("working").textContent="Preparing "+count(rows.length);
  async function consume(lane,index) {
    let writer;
    try {
      while(index<rows.length) {
        await resumeGate(job);
        const row=rows[index], name=names[index];
        writer=await output(name,row.size,"application/octet-stream",store[index]);
        await writeAll(bytesOf(row,job),writer,row.size,job);
        files[index]={...await writer.finish(),name};
        writer=null;
        await resumeGate(job);
        $("working").textContent=(++completed)+" of "+count(rows.length)+" verified";
        index=next++;
        pool.start(lane,index);
      }
    } catch(e) {
      if (!job.signal.aborted) {job.failure=e;stop(job);}
      if (writer) await writer.abort().catch(()=>{});
    }
  }
  await Promise.all(pool.lanes.map(consume));
  if (job.signal.aborted) {
    await Promise.allSettled(files.map(f=>f.cleanup?.()));
    job.signal.throwIfAborted();
  }
  offer(files);
}

async function download(rows, zipped) {
  if (busy || pending || !rows.length) return;
  const job = newJob();
  active = job;
  let writer, committed = false;
  const batch = !zipped && rows.length>1;
  setBusy(true);
  message();
  $("working").textContent = rows[0].name;
  $("percent").textContent = "0%";
  $("speed").textContent = "0.00 MB/s";
  $("lanes").textContent = "Starting…";
  $("progress").value = 0;
  $("detail").textContent = "Preparing download…";
  $("pause").disabled = true;
  $("cancel").disabled = false;
  $("transfer").hidden = false;
  try {
    const name = zipped ? safeName(rootName + (picked.size ? "-Selected" : group === "all" ? "" : "-" + labels[group]) + ".zip") : rows[0].name;
    const expected = zipped ? Number(predictLength(rows.map(x => ({name:x.path,size:x.size})))) : rows[0].size;
    if (!Number.isSafeInteger(expected)) throw new Notice("This download is too large.");
    if (!batch) writer = await output(name,expected,zipped?"application/zip":"application/octet-stream");
    job.signal.throwIfAborted();
    $("transfer").scrollIntoView({behavior:"smooth",block:"nearest"});
    $("pause").disabled=false;
    job.pool=createPool(job,rows,zipped);
    if (batch) {
      await separate(rows,job);
    } else {
      const source=zipped ? readZip(rows,job,expected) : bytesOf(rows[0],job);
      await writeAll(source,writer,expected,job);
      $("cancel").disabled=$("pause").disabled=true;
      $("detail").textContent="Finishing…";
      const copy=await writer.finish();
      committed=true;
      if (copy?.blob) offer([{...copy,name}]);
      else message("Saved "+name+" · "+human(expected));
    }
  } catch (e) {
    const cancelled=job.signal.aborted && !job.failure;
    stop(job);
    if (!committed && writer) await writer.abort().catch(()=>{});
    if (cancelled) message("Cancelled. No partial download was kept.");
    else showError(job.failure || e);
  } finally {
    job.pool?.close();
    active=null;
    unpause(job);
    $("transfer").hidden=true;
    $("working").textContent="";
    setBusy(false);
    const focus=pending ? $("ready") : $("status");
    focus.scrollIntoView({block:"nearest",behavior:"smooth"});
  }
}

$("scanForm").onsubmit = scan;
$("paste").onclick = async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (!text) throw Error();
    $("url").value = text.trim().slice(0,512);
    message();
  } catch { message("Tap and hold the link field, then choose Paste."); }
  $("url").focus();
};
$("query").oninput = () => { page = 0; render(); };
$("filters").onclick = e => {
  const button = e.target.closest("button");
  if (button && !busy) { group = button.dataset.filter; page = 0; render(); }
};
$("prev").onclick = () => { page--; render(); $("results").scrollIntoView(); };
$("next").onclick = () => { page++; render(); $("results").scrollIntoView(); };
$("clear").onclick = async () => {
  if (pending && !confirm("Clear the temporary copy and file list? Wait until your download finishes.")) return;
  if (!await discard()) return;
  clearList();
  $("url").value = "";
  $("title").textContent = $("summary").textContent = "";
  $("url").focus();
};
$("help").onclick = () => $("guide").showModal();

$("discard").onclick = discard;
$("pause").onclick = () => {
  const job = active;
  if (!job) return;
  if (job.paused) unpause(job);
  else {
    job.paused = new Promise(resolve => { job.wake = resolve; });
    $("pause").textContent = "Resume"; showMeter(job);
  }
};
$("cancel").onclick = () => { if (active) stop(active); };
window.addEventListener("beforeunload", e => {
  if (busy || pending) { e.preventDefault(); e.returnValue = ""; }
});
$("scan").disabled = false;
message();
purgeStale();
`;

/* megajs 1.3.10
MIT License

Copyright (c) 2023 Gustavo Rodrigues

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

*/

/* client-zip 2.6.0
Copyright 2020 David Junger

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/

// Bundled browser modules. Keep this line intact.
const VENDOR = "/* megajs 1.3.10\nMIT License\n\nCopyright (c) 2023 Gustavo Rodrigues\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n\n*/\nvar mega=(()=>{var ky=Object.create;var Fs=Object.defineProperty;var Ly=Object.getOwnPropertyDescriptor;var Cy=Object.getOwnPropertyNames;var Ny=Object.getPrototypeOf,qy=Object.prototype.hasOwnProperty;var _e=(t,e)=>()=>(t&&(e=t(t=0)),e);var _=(t,e)=>()=>(e||t((e={exports:{}}).exports,e),e.exports);var Dy=(t,e,r,n)=>{if(e&&typeof e==\"object\"||typeof e==\"function\")for(let i of Cy(e))!qy.call(t,i)&&i!==r&&Fs(t,i,{get:()=>e[i],enumerable:!(n=Ly(e,i))||n.enumerable});return t};var Re=(t,e,r)=>(r=t!=null?ky(Ny(t)):{},Dy(e||!t||!t.__esModule?Fs(r,\"default\",{value:t,enumerable:!0}):r,t));var Ws=_(nn=>{\"use strict\";u();nn.byteLength=jy;nn.toByteArray=Wy;nn.fromByteArray=Gy;var xe=[],he=[],Fy=typeof Uint8Array<\"u\"?Uint8Array:Array,ji=\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\";for(ut=0,js=ji.length;ut<js;++ut)xe[ut]=ji[ut],he[ji.charCodeAt(ut)]=ut;var ut,js;he[45]=62;he[95]=63;function Us(t){var e=t.length;if(e%4>0)throw new Error(\"Invalid string. Length must be a multiple of 4\");var r=t.indexOf(\"=\");r===-1&&(r=e);var n=r===e?0:4-r%4;return[r,n]}function jy(t){var e=Us(t),r=e[0],n=e[1];return(r+n)*3/4-n}function Uy(t,e,r){return(e+r)*3/4-r}function Wy(t){var e,r=Us(t),n=r[0],i=r[1],o=new Fy(Uy(t,n,i)),a=0,s=i>0?n-4:n,l;for(l=0;l<s;l+=4)e=he[t.charCodeAt(l)]<<18|he[t.charCodeAt(l+1)]<<12|he[t.charCodeAt(l+2)]<<6|he[t.charCodeAt(l+3)],o[a++]=e>>16&255,o[a++]=e>>8&255,o[a++]=e&255;return i===2&&(e=he[t.charCodeAt(l)]<<2|he[t.charCodeAt(l+1)]>>4,o[a++]=e&255),i===1&&(e=he[t.charCodeAt(l)]<<10|he[t.charCodeAt(l+1)]<<4|he[t.charCodeAt(l+2)]>>2,o[a++]=e>>8&255,o[a++]=e&255),o}function $y(t){return xe[t>>18&63]+xe[t>>12&63]+xe[t>>6&63]+xe[t&63]}function Hy(t,e,r){for(var n,i=[],o=e;o<r;o+=3)n=(t[o]<<16&16711680)+(t[o+1]<<8&65280)+(t[o+2]&255),i.push($y(n));return i.join(\"\")}function Gy(t){for(var e,r=t.length,n=r%3,i=[],o=16383,a=0,s=r-n;a<s;a+=o)i.push(Hy(t,a,a+o>s?s:a+o));return n===1?(e=t[r-1],i.push(xe[e>>2]+xe[e<<4&63]+\"==\")):n===2&&(e=(t[r-2]<<8)+t[r-1],i.push(xe[e>>10]+xe[e>>4&63]+xe[e<<2&63]+\"=\")),i.join(\"\")}});var $s=_(Ui=>{u();Ui.read=function(t,e,r,n,i){var o,a,s=i*8-n-1,l=(1<<s)-1,f=l>>1,c=-7,d=r?i-1:0,g=r?-1:1,p=t[e+d];for(d+=g,o=p&(1<<-c)-1,p>>=-c,c+=s;c>0;o=o*256+t[e+d],d+=g,c-=8);for(a=o&(1<<-c)-1,o>>=-c,c+=n;c>0;a=a*256+t[e+d],d+=g,c-=8);if(o===0)o=1-f;else{if(o===l)return a?NaN:(p?-1:1)*(1/0);a=a+Math.pow(2,n),o=o-f}return(p?-1:1)*a*Math.pow(2,o-n)};Ui.write=function(t,e,r,n,i,o){var a,s,l,f=o*8-i-1,c=(1<<f)-1,d=c>>1,g=i===23?Math.pow(2,-24)-Math.pow(2,-77):0,p=n?0:o-1,E=n?1:-1,m=e<0||e===0&&1/e<0?1:0;for(e=Math.abs(e),isNaN(e)||e===1/0?(s=isNaN(e)?1:0,a=c):(a=Math.floor(Math.log(e)/Math.LN2),e*(l=Math.pow(2,-a))<1&&(a--,l*=2),a+d>=1?e+=g/l:e+=g*Math.pow(2,1-d),e*l>=2&&(a++,l/=2),a+d>=c?(s=0,a=c):a+d>=1?(s=(e*l-1)*Math.pow(2,i),a=a+d):(s=e*Math.pow(2,d-1)*Math.pow(2,i),a=0));i>=8;t[r+p]=s&255,p+=E,s/=256,i-=8);for(a=a<<i|s,f+=i;f>0;t[r+p]=a&255,p+=E,a/=256,f-=8);t[r+p-E]|=m*128}});var de=_(qt=>{\"use strict\";u();var Wi=Ws(),Ct=$s(),Hs=typeof Symbol==\"function\"&&typeof Symbol.for==\"function\"?Symbol.for(\"nodejs.util.inspect.custom\"):null;qt.Buffer=w;qt.SlowBuffer=Xy;qt.INSPECT_MAX_BYTES=50;var on=2147483647;qt.kMaxLength=on;w.TYPED_ARRAY_SUPPORT=Vy();!w.TYPED_ARRAY_SUPPORT&&typeof console<\"u\"&&typeof console.error==\"function\"&&console.error(\"This browser lacks typed array (Uint8Array) support which is required by `buffer` v5.x. Use `buffer` v4.x if you require old browser support.\");function Vy(){try{let t=new Uint8Array(1),e={foo:function(){return 42}};return Object.setPrototypeOf(e,Uint8Array.prototype),Object.setPrototypeOf(t,e),t.foo()===42}catch{return!1}}Object.defineProperty(w.prototype,\"parent\",{enumerable:!0,get:function(){if(w.isBuffer(this))return this.buffer}});Object.defineProperty(w.prototype,\"offset\",{enumerable:!0,get:function(){if(w.isBuffer(this))return this.byteOffset}});function Ue(t){if(t>on)throw new RangeError('The value \"'+t+'\" is invalid for option \"size\"');let e=new Uint8Array(t);return Object.setPrototypeOf(e,w.prototype),e}function w(t,e,r){if(typeof t==\"number\"){if(typeof e==\"string\")throw new TypeError('The \"string\" argument must be of type string. Received type number');return Vi(t)}return zs(t,e,r)}w.poolSize=8192;function zs(t,e,r){if(typeof t==\"string\")return zy(t,e);if(ArrayBuffer.isView(t))return Yy(t);if(t==null)throw new TypeError(\"The first argument must be one of type string, Buffer, ArrayBuffer, Array, or Array-like Object. Received type \"+typeof t);if(Te(t,ArrayBuffer)||t&&Te(t.buffer,ArrayBuffer)||typeof SharedArrayBuffer<\"u\"&&(Te(t,SharedArrayBuffer)||t&&Te(t.buffer,SharedArrayBuffer)))return Hi(t,e,r);if(typeof t==\"number\")throw new TypeError('The \"value\" argument must not be of type number. Received type number');let n=t.valueOf&&t.valueOf();if(n!=null&&n!==t)return w.from(n,e,r);let i=Jy(t);if(i)return i;if(typeof Symbol<\"u\"&&Symbol.toPrimitive!=null&&typeof t[Symbol.toPrimitive]==\"function\")return w.from(t[Symbol.toPrimitive](\"string\"),e,r);throw new TypeError(\"The first argument must be one of type string, Buffer, ArrayBuffer, Array, or Array-like Object. Received type \"+typeof t)}w.from=function(t,e,r){return zs(t,e,r)};Object.setPrototypeOf(w.prototype,Uint8Array.prototype);Object.setPrototypeOf(w,Uint8Array);function Ys(t){if(typeof t!=\"number\")throw new TypeError('\"size\" argument must be of type number');if(t<0)throw new RangeError('The value \"'+t+'\" is invalid for option \"size\"')}function Ky(t,e,r){return Ys(t),t<=0?Ue(t):e!==void 0?typeof r==\"string\"?Ue(t).fill(e,r):Ue(t).fill(e):Ue(t)}w.alloc=function(t,e,r){return Ky(t,e,r)};function Vi(t){return Ys(t),Ue(t<0?0:Ki(t)|0)}w.allocUnsafe=function(t){return Vi(t)};w.allocUnsafeSlow=function(t){return Vi(t)};function zy(t,e){if((typeof e!=\"string\"||e===\"\")&&(e=\"utf8\"),!w.isEncoding(e))throw new TypeError(\"Unknown encoding: \"+e);let r=Js(t,e)|0,n=Ue(r),i=n.write(t,e);return i!==r&&(n=n.slice(0,i)),n}function $i(t){let e=t.length<0?0:Ki(t.length)|0,r=Ue(e);for(let n=0;n<e;n+=1)r[n]=t[n]&255;return r}function Yy(t){if(Te(t,Uint8Array)){let e=new Uint8Array(t);return Hi(e.buffer,e.byteOffset,e.byteLength)}return $i(t)}function Hi(t,e,r){if(e<0||t.byteLength<e)throw new RangeError('\"offset\" is outside of buffer bounds');if(t.byteLength<e+(r||0))throw new RangeError('\"length\" is outside of buffer bounds');let n;return e===void 0&&r===void 0?n=new Uint8Array(t):r===void 0?n=new Uint8Array(t,e):n=new Uint8Array(t,e,r),Object.setPrototypeOf(n,w.prototype),n}function Jy(t){if(w.isBuffer(t)){let e=Ki(t.length)|0,r=Ue(e);return r.length===0||t.copy(r,0,0,e),r}if(t.length!==void 0)return typeof t.length!=\"number\"||Yi(t.length)?Ue(0):$i(t);if(t.type===\"Buffer\"&&Array.isArray(t.data))return $i(t.data)}function Ki(t){if(t>=on)throw new RangeError(\"Attempt to allocate Buffer larger than maximum size: 0x\"+on.toString(16)+\" bytes\");return t|0}function Xy(t){return+t!=t&&(t=0),w.alloc(+t)}w.isBuffer=function(e){return e!=null&&e._isBuffer===!0&&e!==w.prototype};w.compare=function(e,r){if(Te(e,Uint8Array)&&(e=w.from(e,e.offset,e.byteLength)),Te(r,Uint8Array)&&(r=w.from(r,r.offset,r.byteLength)),!w.isBuffer(e)||!w.isBuffer(r))throw new TypeError('The \"buf1\", \"buf2\" arguments must be one of type Buffer or Uint8Array');if(e===r)return 0;let n=e.length,i=r.length;for(let o=0,a=Math.min(n,i);o<a;++o)if(e[o]!==r[o]){n=e[o],i=r[o];break}return n<i?-1:i<n?1:0};w.isEncoding=function(e){switch(String(e).toLowerCase()){case\"hex\":case\"utf8\":case\"utf-8\":case\"ascii\":case\"latin1\":case\"binary\":case\"base64\":case\"ucs2\":case\"ucs-2\":case\"utf16le\":case\"utf-16le\":return!0;default:return!1}};w.concat=function(e,r){if(!Array.isArray(e))throw new TypeError('\"list\" argument must be an Array of Buffers');if(e.length===0)return w.alloc(0);let n;if(r===void 0)for(r=0,n=0;n<e.length;++n)r+=e[n].length;let i=w.allocUnsafe(r),o=0;for(n=0;n<e.length;++n){let a=e[n];if(Te(a,Uint8Array))o+a.length>i.length?(w.isBuffer(a)||(a=w.from(a)),a.copy(i,o)):Uint8Array.prototype.set.call(i,a,o);else if(w.isBuffer(a))a.copy(i,o);else throw new TypeError('\"list\" argument must be an Array of Buffers');o+=a.length}return i};function Js(t,e){if(w.isBuffer(t))return t.length;if(ArrayBuffer.isView(t)||Te(t,ArrayBuffer))return t.byteLength;if(typeof t!=\"string\")throw new TypeError('The \"string\" argument must be one of type string, Buffer, or ArrayBuffer. Received type '+typeof t);let r=t.length,n=arguments.length>2&&arguments[2]===!0;if(!n&&r===0)return 0;let i=!1;for(;;)switch(e){case\"ascii\":case\"latin1\":case\"binary\":return r;case\"utf8\":case\"utf-8\":return Gi(t).length;case\"ucs2\":case\"ucs-2\":case\"utf16le\":case\"utf-16le\":return r*2;case\"hex\":return r>>>1;case\"base64\":return ol(t).length;default:if(i)return n?-1:Gi(t).length;e=(\"\"+e).toLowerCase(),i=!0}}w.byteLength=Js;function Qy(t,e,r){let n=!1;if((e===void 0||e<0)&&(e=0),e>this.length||((r===void 0||r>this.length)&&(r=this.length),r<=0)||(r>>>=0,e>>>=0,r<=e))return\"\";for(t||(t=\"utf8\");;)switch(t){case\"hex\":return lg(this,e,r);case\"utf8\":case\"utf-8\":return Qs(this,e,r);case\"ascii\":return ag(this,e,r);case\"latin1\":case\"binary\":return sg(this,e,r);case\"base64\":return ig(this,e,r);case\"ucs2\":case\"ucs-2\":case\"utf16le\":case\"utf-16le\":return fg(this,e,r);default:if(n)throw new TypeError(\"Unknown encoding: \"+t);t=(t+\"\").toLowerCase(),n=!0}}w.prototype._isBuffer=!0;function ct(t,e,r){let n=t[e];t[e]=t[r],t[r]=n}w.prototype.swap16=function(){let e=this.length;if(e%2!==0)throw new RangeError(\"Buffer size must be a multiple of 16-bits\");for(let r=0;r<e;r+=2)ct(this,r,r+1);return this};w.prototype.swap32=function(){let e=this.length;if(e%4!==0)throw new RangeError(\"Buffer size must be a multiple of 32-bits\");for(let r=0;r<e;r+=4)ct(this,r,r+3),ct(this,r+1,r+2);return this};w.prototype.swap64=function(){let e=this.length;if(e%8!==0)throw new RangeError(\"Buffer size must be a multiple of 64-bits\");for(let r=0;r<e;r+=8)ct(this,r,r+7),ct(this,r+1,r+6),ct(this,r+2,r+5),ct(this,r+3,r+4);return this};w.prototype.toString=function(){let e=this.length;return e===0?\"\":arguments.length===0?Qs(this,0,e):Qy.apply(this,arguments)};w.prototype.toLocaleString=w.prototype.toString;w.prototype.equals=function(e){if(!w.isBuffer(e))throw new TypeError(\"Argument must be a Buffer\");return this===e?!0:w.compare(this,e)===0};w.prototype.inspect=function(){let e=\"\",r=qt.INSPECT_MAX_BYTES;return e=this.toString(\"hex\",0,r).replace(/(.{2})/g,\"$1 \").trim(),this.length>r&&(e+=\" ... \"),\"<Buffer \"+e+\">\"};Hs&&(w.prototype[Hs]=w.prototype.inspect);w.prototype.compare=function(e,r,n,i,o){if(Te(e,Uint8Array)&&(e=w.from(e,e.offset,e.byteLength)),!w.isBuffer(e))throw new TypeError('The \"target\" argument must be one of type Buffer or Uint8Array. Received type '+typeof e);if(r===void 0&&(r=0),n===void 0&&(n=e?e.length:0),i===void 0&&(i=0),o===void 0&&(o=this.length),r<0||n>e.length||i<0||o>this.length)throw new RangeError(\"out of range index\");if(i>=o&&r>=n)return 0;if(i>=o)return-1;if(r>=n)return 1;if(r>>>=0,n>>>=0,i>>>=0,o>>>=0,this===e)return 0;let a=o-i,s=n-r,l=Math.min(a,s),f=this.slice(i,o),c=e.slice(r,n);for(let d=0;d<l;++d)if(f[d]!==c[d]){a=f[d],s=c[d];break}return a<s?-1:s<a?1:0};function Xs(t,e,r,n,i){if(t.length===0)return-1;if(typeof r==\"string\"?(n=r,r=0):r>2147483647?r=2147483647:r<-2147483648&&(r=-2147483648),r=+r,Yi(r)&&(r=i?0:t.length-1),r<0&&(r=t.length+r),r>=t.length){if(i)return-1;r=t.length-1}else if(r<0)if(i)r=0;else return-1;if(typeof e==\"string\"&&(e=w.from(e,n)),w.isBuffer(e))return e.length===0?-1:Gs(t,e,r,n,i);if(typeof e==\"number\")return e=e&255,typeof Uint8Array.prototype.indexOf==\"function\"?i?Uint8Array.prototype.indexOf.call(t,e,r):Uint8Array.prototype.lastIndexOf.call(t,e,r):Gs(t,[e],r,n,i);throw new TypeError(\"val must be string, number or Buffer\")}function Gs(t,e,r,n,i){let o=1,a=t.length,s=e.length;if(n!==void 0&&(n=String(n).toLowerCase(),n===\"ucs2\"||n===\"ucs-2\"||n===\"utf16le\"||n===\"utf-16le\")){if(t.length<2||e.length<2)return-1;o=2,a/=2,s/=2,r/=2}function l(c,d){return o===1?c[d]:c.readUInt16BE(d*o)}let f;if(i){let c=-1;for(f=r;f<a;f++)if(l(t,f)===l(e,c===-1?0:f-c)){if(c===-1&&(c=f),f-c+1===s)return c*o}else c!==-1&&(f-=f-c),c=-1}else for(r+s>a&&(r=a-s),f=r;f>=0;f--){let c=!0;for(let d=0;d<s;d++)if(l(t,f+d)!==l(e,d)){c=!1;break}if(c)return f}return-1}w.prototype.includes=function(e,r,n){return this.indexOf(e,r,n)!==-1};w.prototype.indexOf=function(e,r,n){return Xs(this,e,r,n,!0)};w.prototype.lastIndexOf=function(e,r,n){return Xs(this,e,r,n,!1)};function Zy(t,e,r,n){r=Number(r)||0;let i=t.length-r;n?(n=Number(n),n>i&&(n=i)):n=i;let o=e.length;n>o/2&&(n=o/2);let a;for(a=0;a<n;++a){let s=parseInt(e.substr(a*2,2),16);if(Yi(s))return a;t[r+a]=s}return a}function eg(t,e,r,n){return an(Gi(e,t.length-r),t,r,n)}function tg(t,e,r,n){return an(hg(e),t,r,n)}function rg(t,e,r,n){return an(ol(e),t,r,n)}function ng(t,e,r,n){return an(pg(e,t.length-r),t,r,n)}w.prototype.write=function(e,r,n,i){if(r===void 0)i=\"utf8\",n=this.length,r=0;else if(n===void 0&&typeof r==\"string\")i=r,n=this.length,r=0;else if(isFinite(r))r=r>>>0,isFinite(n)?(n=n>>>0,i===void 0&&(i=\"utf8\")):(i=n,n=void 0);else throw new Error(\"Buffer.write(string, encoding, offset[, length]) is no longer supported\");let o=this.length-r;if((n===void 0||n>o)&&(n=o),e.length>0&&(n<0||r<0)||r>this.length)throw new RangeError(\"Attempt to write outside buffer bounds\");i||(i=\"utf8\");let a=!1;for(;;)switch(i){case\"hex\":return Zy(this,e,r,n);case\"utf8\":case\"utf-8\":return eg(this,e,r,n);case\"ascii\":case\"latin1\":case\"binary\":return tg(this,e,r,n);case\"base64\":return rg(this,e,r,n);case\"ucs2\":case\"ucs-2\":case\"utf16le\":case\"utf-16le\":return ng(this,e,r,n);default:if(a)throw new TypeError(\"Unknown encoding: \"+i);i=(\"\"+i).toLowerCase(),a=!0}};w.prototype.toJSON=function(){return{type:\"Buffer\",data:Array.prototype.slice.call(this._arr||this,0)}};function ig(t,e,r){return e===0&&r===t.length?Wi.fromByteArray(t):Wi.fromByteArray(t.slice(e,r))}function Qs(t,e,r){r=Math.min(t.length,r);let n=[],i=e;for(;i<r;){let o=t[i],a=null,s=o>239?4:o>223?3:o>191?2:1;if(i+s<=r){let l,f,c,d;switch(s){case 1:o<128&&(a=o);break;case 2:l=t[i+1],(l&192)===128&&(d=(o&31)<<6|l&63,d>127&&(a=d));break;case 3:l=t[i+1],f=t[i+2],(l&192)===128&&(f&192)===128&&(d=(o&15)<<12|(l&63)<<6|f&63,d>2047&&(d<55296||d>57343)&&(a=d));break;case 4:l=t[i+1],f=t[i+2],c=t[i+3],(l&192)===128&&(f&192)===128&&(c&192)===128&&(d=(o&15)<<18|(l&63)<<12|(f&63)<<6|c&63,d>65535&&d<1114112&&(a=d))}}a===null?(a=65533,s=1):a>65535&&(a-=65536,n.push(a>>>10&1023|55296),a=56320|a&1023),n.push(a),i+=s}return og(n)}var Vs=4096;function og(t){let e=t.length;if(e<=Vs)return String.fromCharCode.apply(String,t);let r=\"\",n=0;for(;n<e;)r+=String.fromCharCode.apply(String,t.slice(n,n+=Vs));return r}function ag(t,e,r){let n=\"\";r=Math.min(t.length,r);for(let i=e;i<r;++i)n+=String.fromCharCode(t[i]&127);return n}function sg(t,e,r){let n=\"\";r=Math.min(t.length,r);for(let i=e;i<r;++i)n+=String.fromCharCode(t[i]);return n}function lg(t,e,r){let n=t.length;(!e||e<0)&&(e=0),(!r||r<0||r>n)&&(r=n);let i=\"\";for(let o=e;o<r;++o)i+=yg[t[o]];return i}function fg(t,e,r){let n=t.slice(e,r),i=\"\";for(let o=0;o<n.length-1;o+=2)i+=String.fromCharCode(n[o]+n[o+1]*256);return i}w.prototype.slice=function(e,r){let n=this.length;e=~~e,r=r===void 0?n:~~r,e<0?(e+=n,e<0&&(e=0)):e>n&&(e=n),r<0?(r+=n,r<0&&(r=0)):r>n&&(r=n),r<e&&(r=e);let i=this.subarray(e,r);return Object.setPrototypeOf(i,w.prototype),i};function Q(t,e,r){if(t%1!==0||t<0)throw new RangeError(\"offset is not uint\");if(t+e>r)throw new RangeError(\"Trying to access beyond buffer length\")}w.prototype.readUintLE=w.prototype.readUIntLE=function(e,r,n){e=e>>>0,r=r>>>0,n||Q(e,r,this.length);let i=this[e],o=1,a=0;for(;++a<r&&(o*=256);)i+=this[e+a]*o;return i};w.prototype.readUintBE=w.prototype.readUIntBE=function(e,r,n){e=e>>>0,r=r>>>0,n||Q(e,r,this.length);let i=this[e+--r],o=1;for(;r>0&&(o*=256);)i+=this[e+--r]*o;return i};w.prototype.readUint8=w.prototype.readUInt8=function(e,r){return e=e>>>0,r||Q(e,1,this.length),this[e]};w.prototype.readUint16LE=w.prototype.readUInt16LE=function(e,r){return e=e>>>0,r||Q(e,2,this.length),this[e]|this[e+1]<<8};w.prototype.readUint16BE=w.prototype.readUInt16BE=function(e,r){return e=e>>>0,r||Q(e,2,this.length),this[e]<<8|this[e+1]};w.prototype.readUint32LE=w.prototype.readUInt32LE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),(this[e]|this[e+1]<<8|this[e+2]<<16)+this[e+3]*16777216};w.prototype.readUint32BE=w.prototype.readUInt32BE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),this[e]*16777216+(this[e+1]<<16|this[e+2]<<8|this[e+3])};w.prototype.readBigUInt64LE=Ze(function(e){e=e>>>0,Nt(e,\"offset\");let r=this[e],n=this[e+7];(r===void 0||n===void 0)&&Er(e,this.length-8);let i=r+this[++e]*2**8+this[++e]*2**16+this[++e]*2**24,o=this[++e]+this[++e]*2**8+this[++e]*2**16+n*2**24;return BigInt(i)+(BigInt(o)<<BigInt(32))});w.prototype.readBigUInt64BE=Ze(function(e){e=e>>>0,Nt(e,\"offset\");let r=this[e],n=this[e+7];(r===void 0||n===void 0)&&Er(e,this.length-8);let i=r*2**24+this[++e]*2**16+this[++e]*2**8+this[++e],o=this[++e]*2**24+this[++e]*2**16+this[++e]*2**8+n;return(BigInt(i)<<BigInt(32))+BigInt(o)});w.prototype.readIntLE=function(e,r,n){e=e>>>0,r=r>>>0,n||Q(e,r,this.length);let i=this[e],o=1,a=0;for(;++a<r&&(o*=256);)i+=this[e+a]*o;return o*=128,i>=o&&(i-=Math.pow(2,8*r)),i};w.prototype.readIntBE=function(e,r,n){e=e>>>0,r=r>>>0,n||Q(e,r,this.length);let i=r,o=1,a=this[e+--i];for(;i>0&&(o*=256);)a+=this[e+--i]*o;return o*=128,a>=o&&(a-=Math.pow(2,8*r)),a};w.prototype.readInt8=function(e,r){return e=e>>>0,r||Q(e,1,this.length),this[e]&128?(255-this[e]+1)*-1:this[e]};w.prototype.readInt16LE=function(e,r){e=e>>>0,r||Q(e,2,this.length);let n=this[e]|this[e+1]<<8;return n&32768?n|4294901760:n};w.prototype.readInt16BE=function(e,r){e=e>>>0,r||Q(e,2,this.length);let n=this[e+1]|this[e]<<8;return n&32768?n|4294901760:n};w.prototype.readInt32LE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),this[e]|this[e+1]<<8|this[e+2]<<16|this[e+3]<<24};w.prototype.readInt32BE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),this[e]<<24|this[e+1]<<16|this[e+2]<<8|this[e+3]};w.prototype.readBigInt64LE=Ze(function(e){e=e>>>0,Nt(e,\"offset\");let r=this[e],n=this[e+7];(r===void 0||n===void 0)&&Er(e,this.length-8);let i=this[e+4]+this[e+5]*2**8+this[e+6]*2**16+(n<<24);return(BigInt(i)<<BigInt(32))+BigInt(r+this[++e]*2**8+this[++e]*2**16+this[++e]*2**24)});w.prototype.readBigInt64BE=Ze(function(e){e=e>>>0,Nt(e,\"offset\");let r=this[e],n=this[e+7];(r===void 0||n===void 0)&&Er(e,this.length-8);let i=(r<<24)+this[++e]*2**16+this[++e]*2**8+this[++e];return(BigInt(i)<<BigInt(32))+BigInt(this[++e]*2**24+this[++e]*2**16+this[++e]*2**8+n)});w.prototype.readFloatLE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),Ct.read(this,e,!0,23,4)};w.prototype.readFloatBE=function(e,r){return e=e>>>0,r||Q(e,4,this.length),Ct.read(this,e,!1,23,4)};w.prototype.readDoubleLE=function(e,r){return e=e>>>0,r||Q(e,8,this.length),Ct.read(this,e,!0,52,8)};w.prototype.readDoubleBE=function(e,r){return e=e>>>0,r||Q(e,8,this.length),Ct.read(this,e,!1,52,8)};function fe(t,e,r,n,i,o){if(!w.isBuffer(t))throw new TypeError('\"buffer\" argument must be a Buffer instance');if(e>i||e<o)throw new RangeError('\"value\" argument is out of bounds');if(r+n>t.length)throw new RangeError(\"Index out of range\")}w.prototype.writeUintLE=w.prototype.writeUIntLE=function(e,r,n,i){if(e=+e,r=r>>>0,n=n>>>0,!i){let s=Math.pow(2,8*n)-1;fe(this,e,r,n,s,0)}let o=1,a=0;for(this[r]=e&255;++a<n&&(o*=256);)this[r+a]=e/o&255;return r+n};w.prototype.writeUintBE=w.prototype.writeUIntBE=function(e,r,n,i){if(e=+e,r=r>>>0,n=n>>>0,!i){let s=Math.pow(2,8*n)-1;fe(this,e,r,n,s,0)}let o=n-1,a=1;for(this[r+o]=e&255;--o>=0&&(a*=256);)this[r+o]=e/a&255;return r+n};w.prototype.writeUint8=w.prototype.writeUInt8=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,1,255,0),this[r]=e&255,r+1};w.prototype.writeUint16LE=w.prototype.writeUInt16LE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,2,65535,0),this[r]=e&255,this[r+1]=e>>>8,r+2};w.prototype.writeUint16BE=w.prototype.writeUInt16BE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,2,65535,0),this[r]=e>>>8,this[r+1]=e&255,r+2};w.prototype.writeUint32LE=w.prototype.writeUInt32LE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,4,4294967295,0),this[r+3]=e>>>24,this[r+2]=e>>>16,this[r+1]=e>>>8,this[r]=e&255,r+4};w.prototype.writeUint32BE=w.prototype.writeUInt32BE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,4,4294967295,0),this[r]=e>>>24,this[r+1]=e>>>16,this[r+2]=e>>>8,this[r+3]=e&255,r+4};function Zs(t,e,r,n,i){il(e,n,i,t,r,7);let o=Number(e&BigInt(4294967295));t[r++]=o,o=o>>8,t[r++]=o,o=o>>8,t[r++]=o,o=o>>8,t[r++]=o;let a=Number(e>>BigInt(32)&BigInt(4294967295));return t[r++]=a,a=a>>8,t[r++]=a,a=a>>8,t[r++]=a,a=a>>8,t[r++]=a,r}function el(t,e,r,n,i){il(e,n,i,t,r,7);let o=Number(e&BigInt(4294967295));t[r+7]=o,o=o>>8,t[r+6]=o,o=o>>8,t[r+5]=o,o=o>>8,t[r+4]=o;let a=Number(e>>BigInt(32)&BigInt(4294967295));return t[r+3]=a,a=a>>8,t[r+2]=a,a=a>>8,t[r+1]=a,a=a>>8,t[r]=a,r+8}w.prototype.writeBigUInt64LE=Ze(function(e,r=0){return Zs(this,e,r,BigInt(0),BigInt(\"0xffffffffffffffff\"))});w.prototype.writeBigUInt64BE=Ze(function(e,r=0){return el(this,e,r,BigInt(0),BigInt(\"0xffffffffffffffff\"))});w.prototype.writeIntLE=function(e,r,n,i){if(e=+e,r=r>>>0,!i){let l=Math.pow(2,8*n-1);fe(this,e,r,n,l-1,-l)}let o=0,a=1,s=0;for(this[r]=e&255;++o<n&&(a*=256);)e<0&&s===0&&this[r+o-1]!==0&&(s=1),this[r+o]=(e/a>>0)-s&255;return r+n};w.prototype.writeIntBE=function(e,r,n,i){if(e=+e,r=r>>>0,!i){let l=Math.pow(2,8*n-1);fe(this,e,r,n,l-1,-l)}let o=n-1,a=1,s=0;for(this[r+o]=e&255;--o>=0&&(a*=256);)e<0&&s===0&&this[r+o+1]!==0&&(s=1),this[r+o]=(e/a>>0)-s&255;return r+n};w.prototype.writeInt8=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,1,127,-128),e<0&&(e=255+e+1),this[r]=e&255,r+1};w.prototype.writeInt16LE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,2,32767,-32768),this[r]=e&255,this[r+1]=e>>>8,r+2};w.prototype.writeInt16BE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,2,32767,-32768),this[r]=e>>>8,this[r+1]=e&255,r+2};w.prototype.writeInt32LE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,4,2147483647,-2147483648),this[r]=e&255,this[r+1]=e>>>8,this[r+2]=e>>>16,this[r+3]=e>>>24,r+4};w.prototype.writeInt32BE=function(e,r,n){return e=+e,r=r>>>0,n||fe(this,e,r,4,2147483647,-2147483648),e<0&&(e=4294967295+e+1),this[r]=e>>>24,this[r+1]=e>>>16,this[r+2]=e>>>8,this[r+3]=e&255,r+4};w.prototype.writeBigInt64LE=Ze(function(e,r=0){return Zs(this,e,r,-BigInt(\"0x8000000000000000\"),BigInt(\"0x7fffffffffffffff\"))});w.prototype.writeBigInt64BE=Ze(function(e,r=0){return el(this,e,r,-BigInt(\"0x8000000000000000\"),BigInt(\"0x7fffffffffffffff\"))});function tl(t,e,r,n,i,o){if(r+n>t.length)throw new RangeError(\"Index out of range\");if(r<0)throw new RangeError(\"Index out of range\")}function rl(t,e,r,n,i){return e=+e,r=r>>>0,i||tl(t,e,r,4,34028234663852886e22,-34028234663852886e22),Ct.write(t,e,r,n,23,4),r+4}w.prototype.writeFloatLE=function(e,r,n){return rl(this,e,r,!0,n)};w.prototype.writeFloatBE=function(e,r,n){return rl(this,e,r,!1,n)};function nl(t,e,r,n,i){return e=+e,r=r>>>0,i||tl(t,e,r,8,17976931348623157e292,-17976931348623157e292),Ct.write(t,e,r,n,52,8),r+8}w.prototype.writeDoubleLE=function(e,r,n){return nl(this,e,r,!0,n)};w.prototype.writeDoubleBE=function(e,r,n){return nl(this,e,r,!1,n)};w.prototype.copy=function(e,r,n,i){if(!w.isBuffer(e))throw new TypeError(\"argument should be a Buffer\");if(n||(n=0),!i&&i!==0&&(i=this.length),r>=e.length&&(r=e.length),r||(r=0),i>0&&i<n&&(i=n),i===n||e.length===0||this.length===0)return 0;if(r<0)throw new RangeError(\"targetStart out of bounds\");if(n<0||n>=this.length)throw new RangeError(\"Index out of range\");if(i<0)throw new RangeError(\"sourceEnd out of bounds\");i>this.length&&(i=this.length),e.length-r<i-n&&(i=e.length-r+n);let o=i-n;return this===e&&typeof Uint8Array.prototype.copyWithin==\"function\"?this.copyWithin(r,n,i):Uint8Array.prototype.set.call(e,this.subarray(n,i),r),o};w.prototype.fill=function(e,r,n,i){if(typeof e==\"string\"){if(typeof r==\"string\"?(i=r,r=0,n=this.length):typeof n==\"string\"&&(i=n,n=this.length),i!==void 0&&typeof i!=\"string\")throw new TypeError(\"encoding must be a string\");if(typeof i==\"string\"&&!w.isEncoding(i))throw new TypeError(\"Unknown encoding: \"+i);if(e.length===1){let a=e.charCodeAt(0);(i===\"utf8\"&&a<128||i===\"latin1\")&&(e=a)}}else typeof e==\"number\"?e=e&255:typeof e==\"boolean\"&&(e=Number(e));if(r<0||this.length<r||this.length<n)throw new RangeError(\"Out of range index\");if(n<=r)return this;r=r>>>0,n=n===void 0?this.length:n>>>0,e||(e=0);let o;if(typeof e==\"number\")for(o=r;o<n;++o)this[o]=e;else{let a=w.isBuffer(e)?e:w.from(e,i),s=a.length;if(s===0)throw new TypeError('The value \"'+e+'\" is invalid for argument \"value\"');for(o=0;o<n-r;++o)this[o+r]=a[o%s]}return this};var Lt={};function zi(t,e,r){Lt[t]=class extends r{constructor(){super(),Object.defineProperty(this,\"message\",{value:e.apply(this,arguments),writable:!0,configurable:!0}),this.name=`${this.name} [${t}]`,this.stack,delete this.name}get code(){return t}set code(i){Object.defineProperty(this,\"code\",{configurable:!0,enumerable:!0,value:i,writable:!0})}toString(){return`${this.name} [${t}]: ${this.message}`}}}zi(\"ERR_BUFFER_OUT_OF_BOUNDS\",function(t){return t?`${t} is outside of buffer bounds`:\"Attempt to access memory outside buffer bounds\"},RangeError);zi(\"ERR_INVALID_ARG_TYPE\",function(t,e){return`The \"${t}\" argument must be of type number. Received type ${typeof e}`},TypeError);zi(\"ERR_OUT_OF_RANGE\",function(t,e,r){let n=`The value of \"${t}\" is out of range.`,i=r;return Number.isInteger(r)&&Math.abs(r)>2**32?i=Ks(String(r)):typeof r==\"bigint\"&&(i=String(r),(r>BigInt(2)**BigInt(32)||r<-(BigInt(2)**BigInt(32)))&&(i=Ks(i)),i+=\"n\"),n+=` It must be ${e}. Received ${i}`,n},RangeError);function Ks(t){let e=\"\",r=t.length,n=t[0]===\"-\"?1:0;for(;r>=n+4;r-=3)e=`_${t.slice(r-3,r)}${e}`;return`${t.slice(0,r)}${e}`}function ug(t,e,r){Nt(e,\"offset\"),(t[e]===void 0||t[e+r]===void 0)&&Er(e,t.length-(r+1))}function il(t,e,r,n,i,o){if(t>r||t<e){let a=typeof e==\"bigint\"?\"n\":\"\",s;throw o>3?e===0||e===BigInt(0)?s=`>= 0${a} and < 2${a} ** ${(o+1)*8}${a}`:s=`>= -(2${a} ** ${(o+1)*8-1}${a}) and < 2 ** ${(o+1)*8-1}${a}`:s=`>= ${e}${a} and <= ${r}${a}`,new Lt.ERR_OUT_OF_RANGE(\"value\",s,t)}ug(n,i,o)}function Nt(t,e){if(typeof t!=\"number\")throw new Lt.ERR_INVALID_ARG_TYPE(e,\"number\",t)}function Er(t,e,r){throw Math.floor(t)!==t?(Nt(t,r),new Lt.ERR_OUT_OF_RANGE(r||\"offset\",\"an integer\",t)):e<0?new Lt.ERR_BUFFER_OUT_OF_BOUNDS:new Lt.ERR_OUT_OF_RANGE(r||\"offset\",`>= ${r?1:0} and <= ${e}`,t)}var cg=/[^+/0-9A-Za-z-_]/g;function dg(t){if(t=t.split(\"=\")[0],t=t.trim().replace(cg,\"\"),t.length<2)return\"\";for(;t.length%4!==0;)t=t+\"=\";return t}function Gi(t,e){e=e||1/0;let r,n=t.length,i=null,o=[];for(let a=0;a<n;++a){if(r=t.charCodeAt(a),r>55295&&r<57344){if(!i){if(r>56319){(e-=3)>-1&&o.push(239,191,189);continue}else if(a+1===n){(e-=3)>-1&&o.push(239,191,189);continue}i=r;continue}if(r<56320){(e-=3)>-1&&o.push(239,191,189),i=r;continue}r=(i-55296<<10|r-56320)+65536}else i&&(e-=3)>-1&&o.push(239,191,189);if(i=null,r<128){if((e-=1)<0)break;o.push(r)}else if(r<2048){if((e-=2)<0)break;o.push(r>>6|192,r&63|128)}else if(r<65536){if((e-=3)<0)break;o.push(r>>12|224,r>>6&63|128,r&63|128)}else if(r<1114112){if((e-=4)<0)break;o.push(r>>18|240,r>>12&63|128,r>>6&63|128,r&63|128)}else throw new Error(\"Invalid code point\")}return o}function hg(t){let e=[];for(let r=0;r<t.length;++r)e.push(t.charCodeAt(r)&255);return e}function pg(t,e){let r,n,i,o=[];for(let a=0;a<t.length&&!((e-=2)<0);++a)r=t.charCodeAt(a),n=r>>8,i=r%256,o.push(i),o.push(n);return o}function ol(t){return Wi.toByteArray(dg(t))}function an(t,e,r,n){let i;for(i=0;i<n&&!(i+r>=e.length||i>=t.length);++i)e[i+r]=t[i];return i}function Te(t,e){return t instanceof e||t!=null&&t.constructor!=null&&t.constructor.name!=null&&t.constructor.name===e.name}function Yi(t){return t!==t}var yg=function(){let t=\"0123456789abcdef\",e=new Array(256);for(let r=0;r<16;++r){let n=r*16;for(let i=0;i<16;++i)e[n+i]=t[r]+t[i]}return e}();function Ze(t){return typeof BigInt>\"u\"?gg:t}function gg(){throw new Error(\"BigInt not supported\")}});var h,y,b,u=_e(()=>{h=Re(de(),1),y={env:{},nextTick:(t,...e)=>{globalThis.setTimeout(t,0,...e)}},b=globalThis});var H=_((UR,al)=>{\"use strict\";u();al.exports={ArrayIsArray(t){return Array.isArray(t)},ArrayPrototypeIncludes(t,e){return t.includes(e)},ArrayPrototypeIndexOf(t,e){return t.indexOf(e)},ArrayPrototypeJoin(t,e){return t.join(e)},ArrayPrototypeMap(t,e){return t.map(e)},ArrayPrototypePop(t,e){return t.pop(e)},ArrayPrototypePush(t,e){return t.push(e)},ArrayPrototypeSlice(t,e,r){return t.slice(e,r)},Error,FunctionPrototypeCall(t,e,...r){return t.call(e,...r)},FunctionPrototypeSymbolHasInstance(t,e){return Function.prototype[Symbol.hasInstance].call(t,e)},MathFloor:Math.floor,Number,NumberIsInteger:Number.isInteger,NumberIsNaN:Number.isNaN,NumberMAX_SAFE_INTEGER:Number.MAX_SAFE_INTEGER,NumberMIN_SAFE_INTEGER:Number.MIN_SAFE_INTEGER,NumberParseInt:Number.parseInt,ObjectDefineProperties(t,e){return Object.defineProperties(t,e)},ObjectDefineProperty(t,e,r){return Object.defineProperty(t,e,r)},ObjectGetOwnPropertyDescriptor(t,e){return Object.getOwnPropertyDescriptor(t,e)},ObjectKeys(t){return Object.keys(t)},ObjectSetPrototypeOf(t,e){return Object.setPrototypeOf(t,e)},Promise,PromisePrototypeCatch(t,e){return t.catch(e)},PromisePrototypeThen(t,e,r){return t.then(e,r)},PromiseReject(t){return Promise.reject(t)},PromiseResolve(t){return Promise.resolve(t)},ReflectApply:Reflect.apply,RegExpPrototypeTest(t,e){return t.test(e)},SafeSet:Set,String,StringPrototypeSlice(t,e,r){return t.slice(e,r)},StringPrototypeToLowerCase(t){return t.toLowerCase()},StringPrototypeToUpperCase(t){return t.toUpperCase()},StringPrototypeTrim(t){return t.trim()},Symbol,SymbolFor:Symbol.for,SymbolAsyncIterator:Symbol.asyncIterator,SymbolHasInstance:Symbol.hasInstance,SymbolIterator:Symbol.iterator,SymbolDispose:Symbol.dispose||Symbol(\"Symbol.dispose\"),SymbolAsyncDispose:Symbol.asyncDispose||Symbol(\"Symbol.asyncDispose\"),TypedArrayPrototypeSet(t,e,r){return t.set(e,r)},Boolean,Uint8Array}});var Dt=_(($R,sn)=>{\"use strict\";u();var{AbortController:sl,AbortSignal:bg}=typeof self<\"u\"?self:typeof window<\"u\"?window:void 0;sn.exports=sl;sn.exports.AbortSignal=bg;sn.exports.default=sl});var Ie=_((GR,Ji)=>{\"use strict\";u();var Ft=typeof Reflect==\"object\"?Reflect:null,ll=Ft&&typeof Ft.apply==\"function\"?Ft.apply:function(e,r,n){return Function.prototype.apply.call(e,r,n)},ln;Ft&&typeof Ft.ownKeys==\"function\"?ln=Ft.ownKeys:Object.getOwnPropertySymbols?ln=function(e){return Object.getOwnPropertyNames(e).concat(Object.getOwnPropertySymbols(e))}:ln=function(e){return Object.getOwnPropertyNames(e)};function wg(t){console&&console.warn&&console.warn(t)}var ul=Number.isNaN||function(e){return e!==e};function q(){q.init.call(this)}Ji.exports=q;Ji.exports.once=Sg;q.EventEmitter=q;q.prototype._events=void 0;q.prototype._eventsCount=0;q.prototype._maxListeners=void 0;var fl=10;function fn(t){if(typeof t!=\"function\")throw new TypeError('The \"listener\" argument must be of type Function. Received type '+typeof t)}Object.defineProperty(q,\"defaultMaxListeners\",{enumerable:!0,get:function(){return fl},set:function(t){if(typeof t!=\"number\"||t<0||ul(t))throw new RangeError('The value of \"defaultMaxListeners\" is out of range. It must be a non-negative number. Received '+t+\".\");fl=t}});q.init=function(){(this._events===void 0||this._events===Object.getPrototypeOf(this)._events)&&(this._events=Object.create(null),this._eventsCount=0),this._maxListeners=this._maxListeners||void 0};q.prototype.setMaxListeners=function(e){if(typeof e!=\"number\"||e<0||ul(e))throw new RangeError('The value of \"n\" is out of range. It must be a non-negative number. Received '+e+\".\");return this._maxListeners=e,this};function cl(t){return t._maxListeners===void 0?q.defaultMaxListeners:t._maxListeners}q.prototype.getMaxListeners=function(){return cl(this)};q.prototype.emit=function(e){for(var r=[],n=1;n<arguments.length;n++)r.push(arguments[n]);var i=e===\"error\",o=this._events;if(o!==void 0)i=i&&o.error===void 0;else if(!i)return!1;if(i){var a;if(r.length>0&&(a=r[0]),a instanceof Error)throw a;var s=new Error(\"Unhandled error.\"+(a?\" (\"+a.message+\")\":\"\"));throw s.context=a,s}var l=o[e];if(l===void 0)return!1;if(typeof l==\"function\")ll(l,this,r);else for(var f=l.length,c=gl(l,f),n=0;n<f;++n)ll(c[n],this,r);return!0};function dl(t,e,r,n){var i,o,a;if(fn(r),o=t._events,o===void 0?(o=t._events=Object.create(null),t._eventsCount=0):(o.newListener!==void 0&&(t.emit(\"newListener\",e,r.listener?r.listener:r),o=t._events),a=o[e]),a===void 0)a=o[e]=r,++t._eventsCount;else if(typeof a==\"function\"?a=o[e]=n?[r,a]:[a,r]:n?a.unshift(r):a.push(r),i=cl(t),i>0&&a.length>i&&!a.warned){a.warned=!0;var s=new Error(\"Possible EventEmitter memory leak detected. \"+a.length+\" \"+String(e)+\" listeners added. Use emitter.setMaxListeners() to increase limit\");s.name=\"MaxListenersExceededWarning\",s.emitter=t,s.type=e,s.count=a.length,wg(s)}return t}q.prototype.addListener=function(e,r){return dl(this,e,r,!1)};q.prototype.on=q.prototype.addListener;q.prototype.prependListener=function(e,r){return dl(this,e,r,!0)};function mg(){if(!this.fired)return this.target.removeListener(this.type,this.wrapFn),this.fired=!0,arguments.length===0?this.listener.call(this.target):this.listener.apply(this.target,arguments)}function hl(t,e,r){var n={fired:!1,wrapFn:void 0,target:t,type:e,listener:r},i=mg.bind(n);return i.listener=r,n.wrapFn=i,i}q.prototype.once=function(e,r){return fn(r),this.on(e,hl(this,e,r)),this};q.prototype.prependOnceListener=function(e,r){return fn(r),this.prependListener(e,hl(this,e,r)),this};q.prototype.removeListener=function(e,r){var n,i,o,a,s;if(fn(r),i=this._events,i===void 0)return this;if(n=i[e],n===void 0)return this;if(n===r||n.listener===r)--this._eventsCount===0?this._events=Object.create(null):(delete i[e],i.removeListener&&this.emit(\"removeListener\",e,n.listener||r));else if(typeof n!=\"function\"){for(o=-1,a=n.length-1;a>=0;a--)if(n[a]===r||n[a].listener===r){s=n[a].listener,o=a;break}if(o<0)return this;o===0?n.shift():_g(n,o),n.length===1&&(i[e]=n[0]),i.removeListener!==void 0&&this.emit(\"removeListener\",e,s||r)}return this};q.prototype.off=q.prototype.removeListener;q.prototype.removeAllListeners=function(e){var r,n,i;if(n=this._events,n===void 0)return this;if(n.removeListener===void 0)return arguments.length===0?(this._events=Object.create(null),this._eventsCount=0):n[e]!==void 0&&(--this._eventsCount===0?this._events=Object.create(null):delete n[e]),this;if(arguments.length===0){var o=Object.keys(n),a;for(i=0;i<o.length;++i)a=o[i],a!==\"removeListener\"&&this.removeAllListeners(a);return this.removeAllListeners(\"removeListener\"),this._events=Object.create(null),this._eventsCount=0,this}if(r=n[e],typeof r==\"function\")this.removeListener(e,r);else if(r!==void 0)for(i=r.length-1;i>=0;i--)this.removeListener(e,r[i]);return this};function pl(t,e,r){var n=t._events;if(n===void 0)return[];var i=n[e];return i===void 0?[]:typeof i==\"function\"?r?[i.listener||i]:[i]:r?Eg(i):gl(i,i.length)}q.prototype.listeners=function(e){return pl(this,e,!0)};q.prototype.rawListeners=function(e){return pl(this,e,!1)};q.listenerCount=function(t,e){return typeof t.listenerCount==\"function\"?t.listenerCount(e):yl.call(t,e)};q.prototype.listenerCount=yl;function yl(t){var e=this._events;if(e!==void 0){var r=e[t];if(typeof r==\"function\")return 1;if(r!==void 0)return r.length}return 0}q.prototype.eventNames=function(){return this._eventsCount>0?ln(this._events):[]};function gl(t,e){for(var r=new Array(e),n=0;n<e;++n)r[n]=t[n];return r}function _g(t,e){for(;e+1<t.length;e++)t[e]=t[e+1];t.pop()}function Eg(t){for(var e=new Array(t.length),r=0;r<e.length;++r)e[r]=t[r].listener||t[r];return e}function Sg(t,e){return new Promise(function(r,n){function i(a){t.removeListener(e,o),n(a)}function o(){typeof t.removeListener==\"function\"&&t.removeListener(\"error\",i),r([].slice.call(arguments))}bl(t,e,o,{once:!0}),e!==\"error\"&&Ag(t,i,{once:!0})})}function Ag(t,e,r){typeof t.on==\"function\"&&bl(t,\"error\",e,r)}function bl(t,e,r,n){if(typeof t.on==\"function\")n.once?t.once(e,r):t.on(e,r);else if(typeof t.addEventListener==\"function\")t.addEventListener(e,function i(o){n.once&&t.removeEventListener(e,i),r(o)});else throw new TypeError('The \"emitter\" argument must be of type EventEmitter. Received type '+typeof t)}});var ne=_((KR,Qi)=>{\"use strict\";u();var vg=de(),{kResistStopPropagation:Rg,SymbolDispose:xg}=H(),Tg=globalThis.AbortSignal||Dt().AbortSignal,Ig=globalThis.AbortController||Dt().AbortController,Og=Object.getPrototypeOf(async function(){}).constructor,wl=globalThis.Blob||vg.Blob,Pg=typeof wl<\"u\"?function(e){return e instanceof wl}:function(e){return!1},ml=(t,e)=>{if(t!==void 0&&(t===null||typeof t!=\"object\"||!(\"aborted\"in t)))throw new ERR_INVALID_ARG_TYPE(e,\"AbortSignal\",t)},Bg=(t,e)=>{if(typeof t!=\"function\")throw new ERR_INVALID_ARG_TYPE(e,\"Function\",t)},Xi=class extends Error{constructor(e){if(!Array.isArray(e))throw new TypeError(`Expected input to be an Array, got ${typeof e}`);let r=\"\";for(let n=0;n<e.length;n++)r+=`    ${e[n].stack}\n`;super(r),this.name=\"AggregateError\",this.errors=e}};Qi.exports={AggregateError:Xi,kEmptyObject:Object.freeze({}),once(t){let e=!1;return function(...r){e||(e=!0,t.apply(this,r))}},createDeferredPromise:function(){let t,e;return{promise:new Promise((n,i)=>{t=n,e=i}),resolve:t,reject:e}},promisify(t){return new Promise((e,r)=>{t((n,...i)=>n?r(n):e(...i))})},debuglog(){return function(){}},format(t,...e){return t.replace(/%([sdifj])/g,function(...[r,n]){let i=e.shift();return n===\"f\"?i.toFixed(6):n===\"j\"?JSON.stringify(i):n===\"s\"&&typeof i==\"object\"?`${i.constructor!==Object?i.constructor.name:\"\"} {}`.trim():i.toString()})},inspect(t){switch(typeof t){case\"string\":if(t.includes(\"'\"))if(t.includes('\"')){if(!t.includes(\"`\")&&!t.includes(\"${\"))return`\\`${t}\\``}else return`\"${t}\"`;return`'${t}'`;case\"number\":return isNaN(t)?\"NaN\":Object.is(t,-0)?String(t):t;case\"bigint\":return`${String(t)}n`;case\"boolean\":case\"undefined\":return String(t);case\"object\":return\"{}\"}},types:{isAsyncFunction(t){return t instanceof Og},isArrayBufferView(t){return ArrayBuffer.isView(t)}},isBlob:Pg,deprecate(t,e){return t},addAbortListener:Ie().addAbortListener||function(e,r){if(e===void 0)throw new ERR_INVALID_ARG_TYPE(\"signal\",\"AbortSignal\",e);ml(e,\"signal\"),Bg(r,\"listener\");let n;return e.aborted?queueMicrotask(()=>r()):(e.addEventListener(\"abort\",r,{__proto__:null,once:!0,[Rg]:!0}),n=()=>{e.removeEventListener(\"abort\",r)}),{__proto__:null,[xg](){var i;(i=n)===null||i===void 0||i()}}},AbortSignalAny:Tg.any||function(e){if(e.length===1)return e[0];let r=new Ig,n=()=>r.abort();return e.forEach(i=>{ml(i,\"signals\"),i.addEventListener(\"abort\",n,{once:!0})}),r.signal.addEventListener(\"abort\",()=>{e.forEach(i=>i.removeEventListener(\"abort\",n))},{once:!0}),r.signal}};Qi.exports.promisify.custom=Symbol.for(\"nodejs.util.promisify.custom\")});var ae=_((YR,Sl)=>{\"use strict\";u();var{format:Mg,inspect:un,AggregateError:kg}=ne(),Lg=globalThis.AggregateError||kg,Cg=Symbol(\"kIsNodeError\"),Ng=[\"string\",\"function\",\"number\",\"object\",\"Function\",\"Object\",\"boolean\",\"bigint\",\"symbol\"],qg=/^([A-Z][a-z0-9]*)+$/,Dg=\"__node_internal_\",cn={};function dt(t,e){if(!t)throw new cn.ERR_INTERNAL_ASSERTION(e)}function _l(t){let e=\"\",r=t.length,n=t[0]===\"-\"?1:0;for(;r>=n+4;r-=3)e=`_${t.slice(r-3,r)}${e}`;return`${t.slice(0,r)}${e}`}function Fg(t,e,r){if(typeof e==\"function\")return dt(e.length<=r.length,`Code: ${t}; The provided arguments length (${r.length}) does not match the required ones (${e.length}).`),e(...r);let n=(e.match(/%[dfijoOs]/g)||[]).length;return dt(n===r.length,`Code: ${t}; The provided arguments length (${r.length}) does not match the required ones (${n}).`),r.length===0?e:Mg(e,...r)}function te(t,e,r){r||(r=Error);class n extends r{constructor(...o){super(Fg(t,e,o))}toString(){return`${this.name} [${t}]: ${this.message}`}}Object.defineProperties(n.prototype,{name:{value:r.name,writable:!0,enumerable:!1,configurable:!0},toString:{value(){return`${this.name} [${t}]: ${this.message}`},writable:!0,enumerable:!1,configurable:!0}}),n.prototype.code=t,n.prototype[Cg]=!0,cn[t]=n}function El(t){let e=Dg+t.name;return Object.defineProperty(t,\"name\",{value:e}),t}function jg(t,e){if(t&&e&&t!==e){if(Array.isArray(e.errors))return e.errors.push(t),e;let r=new Lg([e,t],e.message);return r.code=e.code,r}return t||e}var Zi=class extends Error{constructor(e=\"The operation was aborted\",r=void 0){if(r!==void 0&&typeof r!=\"object\")throw new cn.ERR_INVALID_ARG_TYPE(\"options\",\"Object\",r);super(e,r),this.code=\"ABORT_ERR\",this.name=\"AbortError\"}};te(\"ERR_ASSERTION\",\"%s\",Error);te(\"ERR_INVALID_ARG_TYPE\",(t,e,r)=>{dt(typeof t==\"string\",\"'name' must be a string\"),Array.isArray(e)||(e=[e]);let n=\"The \";t.endsWith(\" argument\")?n+=`${t} `:n+=`\"${t}\" ${t.includes(\".\")?\"property\":\"argument\"} `,n+=\"must be \";let i=[],o=[],a=[];for(let l of e)dt(typeof l==\"string\",\"All expected entries have to be of type string\"),Ng.includes(l)?i.push(l.toLowerCase()):qg.test(l)?o.push(l):(dt(l!==\"object\",'The value \"object\" should be written as \"Object\"'),a.push(l));if(o.length>0){let l=i.indexOf(\"object\");l!==-1&&(i.splice(i,l,1),o.push(\"Object\"))}if(i.length>0){switch(i.length){case 1:n+=`of type ${i[0]}`;break;case 2:n+=`one of type ${i[0]} or ${i[1]}`;break;default:{let l=i.pop();n+=`one of type ${i.join(\", \")}, or ${l}`}}(o.length>0||a.length>0)&&(n+=\" or \")}if(o.length>0){switch(o.length){case 1:n+=`an instance of ${o[0]}`;break;case 2:n+=`an instance of ${o[0]} or ${o[1]}`;break;default:{let l=o.pop();n+=`an instance of ${o.join(\", \")}, or ${l}`}}a.length>0&&(n+=\" or \")}switch(a.length){case 0:break;case 1:a[0].toLowerCase()!==a[0]&&(n+=\"an \"),n+=`${a[0]}`;break;case 2:n+=`one of ${a[0]} or ${a[1]}`;break;default:{let l=a.pop();n+=`one of ${a.join(\", \")}, or ${l}`}}if(r==null)n+=`. Received ${r}`;else if(typeof r==\"function\"&&r.name)n+=`. Received function ${r.name}`;else if(typeof r==\"object\"){var s;if((s=r.constructor)!==null&&s!==void 0&&s.name)n+=`. Received an instance of ${r.constructor.name}`;else{let l=un(r,{depth:-1});n+=`. Received ${l}`}}else{let l=un(r,{colors:!1});l.length>25&&(l=`${l.slice(0,25)}...`),n+=`. Received type ${typeof r} (${l})`}return n},TypeError);te(\"ERR_INVALID_ARG_VALUE\",(t,e,r=\"is invalid\")=>{let n=un(e);return n.length>128&&(n=n.slice(0,128)+\"...\"),`The ${t.includes(\".\")?\"property\":\"argument\"} '${t}' ${r}. Received ${n}`},TypeError);te(\"ERR_INVALID_RETURN_VALUE\",(t,e,r)=>{var n;let i=r!=null&&(n=r.constructor)!==null&&n!==void 0&&n.name?`instance of ${r.constructor.name}`:`type ${typeof r}`;return`Expected ${t} to be returned from the \"${e}\" function but got ${i}.`},TypeError);te(\"ERR_MISSING_ARGS\",(...t)=>{dt(t.length>0,\"At least one arg needs to be specified\");let e,r=t.length;switch(t=(Array.isArray(t)?t:[t]).map(n=>`\"${n}\"`).join(\" or \"),r){case 1:e+=`The ${t[0]} argument`;break;case 2:e+=`The ${t[0]} and ${t[1]} arguments`;break;default:{let n=t.pop();e+=`The ${t.join(\", \")}, and ${n} arguments`}break}return`${e} must be specified`},TypeError);te(\"ERR_OUT_OF_RANGE\",(t,e,r)=>{dt(e,'Missing \"range\" argument');let n;return Number.isInteger(r)&&Math.abs(r)>2**32?n=_l(String(r)):typeof r==\"bigint\"?(n=String(r),(r>2n**32n||r<-(2n**32n))&&(n=_l(n)),n+=\"n\"):n=un(r),`The value of \"${t}\" is out of range. It must be ${e}. Received ${n}`},RangeError);te(\"ERR_MULTIPLE_CALLBACK\",\"Callback called multiple times\",Error);te(\"ERR_METHOD_NOT_IMPLEMENTED\",\"The %s method is not implemented\",Error);te(\"ERR_STREAM_ALREADY_FINISHED\",\"Cannot call %s after a stream was finished\",Error);te(\"ERR_STREAM_CANNOT_PIPE\",\"Cannot pipe, not readable\",Error);te(\"ERR_STREAM_DESTROYED\",\"Cannot call %s after a stream was destroyed\",Error);te(\"ERR_STREAM_NULL_VALUES\",\"May not write null values to stream\",TypeError);te(\"ERR_STREAM_PREMATURE_CLOSE\",\"Premature close\",Error);te(\"ERR_STREAM_PUSH_AFTER_EOF\",\"stream.push() after EOF\",Error);te(\"ERR_STREAM_UNSHIFT_AFTER_END_EVENT\",\"stream.unshift() after end event\",Error);te(\"ERR_STREAM_WRITE_AFTER_END\",\"write after end\",Error);te(\"ERR_UNKNOWN_ENCODING\",\"Unknown encoding: %s\",TypeError);Sl.exports={AbortError:Zi,aggregateTwoErrors:El(jg),hideStackFrames:El,codes:cn}});var Ut=_((XR,Ml)=>{\"use strict\";u();var{ArrayIsArray:to,ArrayPrototypeIncludes:xl,ArrayPrototypeJoin:Tl,ArrayPrototypeMap:Ug,NumberIsInteger:ro,NumberIsNaN:Wg,NumberMAX_SAFE_INTEGER:$g,NumberMIN_SAFE_INTEGER:Hg,NumberParseInt:Gg,ObjectPrototypeHasOwnProperty:Vg,RegExpPrototypeExec:Il,String:Kg,StringPrototypeToUpperCase:zg,StringPrototypeTrim:Yg}=H(),{hideStackFrames:pe,codes:{ERR_SOCKET_BAD_PORT:Jg,ERR_INVALID_ARG_TYPE:ie,ERR_INVALID_ARG_VALUE:jt,ERR_OUT_OF_RANGE:ht,ERR_UNKNOWN_SIGNAL:Al}}=ae(),{normalizeEncoding:Xg}=ne(),{isAsyncFunction:Qg,isArrayBufferView:Zg}=ne().types,vl={};function eb(t){return t===(t|0)}function tb(t){return t===t>>>0}var rb=/^[0-7]+$/,nb=\"must be a 32-bit unsigned integer or an octal string\";function ib(t,e,r){if(typeof t>\"u\"&&(t=r),typeof t==\"string\"){if(Il(rb,t)===null)throw new jt(e,t,nb);t=Gg(t,8)}return Ol(t,e),t}var ob=pe((t,e,r=Hg,n=$g)=>{if(typeof t!=\"number\")throw new ie(e,\"number\",t);if(!ro(t))throw new ht(e,\"an integer\",t);if(t<r||t>n)throw new ht(e,`>= ${r} && <= ${n}`,t)}),ab=pe((t,e,r=-2147483648,n=2147483647)=>{if(typeof t!=\"number\")throw new ie(e,\"number\",t);if(!ro(t))throw new ht(e,\"an integer\",t);if(t<r||t>n)throw new ht(e,`>= ${r} && <= ${n}`,t)}),Ol=pe((t,e,r=!1)=>{if(typeof t!=\"number\")throw new ie(e,\"number\",t);if(!ro(t))throw new ht(e,\"an integer\",t);let n=r?1:0,i=4294967295;if(t<n||t>i)throw new ht(e,`>= ${n} && <= ${i}`,t)});function no(t,e){if(typeof t!=\"string\")throw new ie(e,\"string\",t)}function sb(t,e,r=void 0,n){if(typeof t!=\"number\")throw new ie(e,\"number\",t);if(r!=null&&t<r||n!=null&&t>n||(r!=null||n!=null)&&Wg(t))throw new ht(e,`${r!=null?`>= ${r}`:\"\"}${r!=null&&n!=null?\" && \":\"\"}${n!=null?`<= ${n}`:\"\"}`,t)}var lb=pe((t,e,r)=>{if(!xl(r,t)){let i=\"must be one of: \"+Tl(Ug(r,o=>typeof o==\"string\"?`'${o}'`:Kg(o)),\", \");throw new jt(e,t,i)}});function Pl(t,e){if(typeof t!=\"boolean\")throw new ie(e,\"boolean\",t)}function eo(t,e,r){return t==null||!Vg(t,e)?r:t[e]}var fb=pe((t,e,r=null)=>{let n=eo(r,\"allowArray\",!1),i=eo(r,\"allowFunction\",!1);if(!eo(r,\"nullable\",!1)&&t===null||!n&&to(t)||typeof t!=\"object\"&&(!i||typeof t!=\"function\"))throw new ie(e,\"Object\",t)}),ub=pe((t,e)=>{if(t!=null&&typeof t!=\"object\"&&typeof t!=\"function\")throw new ie(e,\"a dictionary\",t)}),dn=pe((t,e,r=0)=>{if(!to(t))throw new ie(e,\"Array\",t);if(t.length<r){let n=`must be longer than ${r}`;throw new jt(e,t,n)}});function cb(t,e){dn(t,e);for(let r=0;r<t.length;r++)no(t[r],`${e}[${r}]`)}function db(t,e){dn(t,e);for(let r=0;r<t.length;r++)Pl(t[r],`${e}[${r}]`)}function hb(t,e){dn(t,e);for(let r=0;r<t.length;r++){let n=t[r],i=`${e}[${r}]`;if(n==null)throw new ie(i,\"AbortSignal\",n);Bl(n,i)}}function pb(t,e=\"signal\"){if(no(t,e),vl[t]===void 0)throw vl[zg(t)]!==void 0?new Al(t+\" (signals must use all capital letters)\"):new Al(t)}var yb=pe((t,e=\"buffer\")=>{if(!Zg(t))throw new ie(e,[\"Buffer\",\"TypedArray\",\"DataView\"],t)});function gb(t,e){let r=Xg(e),n=t.length;if(r===\"hex\"&&n%2!==0)throw new jt(\"encoding\",e,`is invalid for data of length ${n}`)}function bb(t,e=\"Port\",r=!0){if(typeof t!=\"number\"&&typeof t!=\"string\"||typeof t==\"string\"&&Yg(t).length===0||+t!==+t>>>0||t>65535||t===0&&!r)throw new Jg(e,t,r);return t|0}var Bl=pe((t,e)=>{if(t!==void 0&&(t===null||typeof t!=\"object\"||!(\"aborted\"in t)))throw new ie(e,\"AbortSignal\",t)}),wb=pe((t,e)=>{if(typeof t!=\"function\")throw new ie(e,\"Function\",t)}),mb=pe((t,e)=>{if(typeof t!=\"function\"||Qg(t))throw new ie(e,\"Function\",t)}),_b=pe((t,e)=>{if(t!==void 0)throw new ie(e,\"undefined\",t)});function Eb(t,e,r){if(!xl(r,t))throw new ie(e,`('${Tl(r,\"|\")}')`,t)}var Sb=/^(?:<[^>]*>)(?:\\s*;\\s*[^;\"\\s]+(?:=(\")?[^;\"\\s]*\\1)?)*$/;function Rl(t,e){if(typeof t>\"u\"||!Il(Sb,t))throw new jt(e,t,'must be an array or string of format \"</styles.css>; rel=preload; as=style\"')}function Ab(t){if(typeof t==\"string\")return Rl(t,\"hints\"),t;if(to(t)){let e=t.length,r=\"\";if(e===0)return r;for(let n=0;n<e;n++){let i=t[n];Rl(i,\"hints\"),r+=i,n!==e-1&&(r+=\", \")}return r}throw new jt(\"hints\",t,'must be an array or string of format \"</styles.css>; rel=preload; as=style\"')}Ml.exports={isInt32:eb,isUint32:tb,parseFileMode:ib,validateArray:dn,validateStringArray:cb,validateBooleanArray:db,validateAbortSignalArray:hb,validateBoolean:Pl,validateBuffer:yb,validateDictionary:ub,validateEncoding:gb,validateFunction:wb,validateInt32:ab,validateInteger:ob,validateNumber:sb,validateObject:fb,validateOneOf:lb,validatePlainFunction:mb,validatePort:bb,validateSignalName:pb,validateString:no,validateUint32:Ol,validateUndefined:_b,validateUnion:Eb,validateAbortSignal:Bl,validateLinkHeaderValue:Ab}});var et=_((ZR,Nl)=>{u();var K=Nl.exports={},Oe,Pe;function io(){throw new Error(\"setTimeout has not been defined\")}function oo(){throw new Error(\"clearTimeout has not been defined\")}(function(){try{typeof setTimeout==\"function\"?Oe=setTimeout:Oe=io}catch{Oe=io}try{typeof clearTimeout==\"function\"?Pe=clearTimeout:Pe=oo}catch{Pe=oo}})();function kl(t){if(Oe===setTimeout)return setTimeout(t,0);if((Oe===io||!Oe)&&setTimeout)return Oe=setTimeout,setTimeout(t,0);try{return Oe(t,0)}catch{try{return Oe.call(null,t,0)}catch{return Oe.call(this,t,0)}}}function vb(t){if(Pe===clearTimeout)return clearTimeout(t);if((Pe===oo||!Pe)&&clearTimeout)return Pe=clearTimeout,clearTimeout(t);try{return Pe(t)}catch{try{return Pe.call(null,t)}catch{return Pe.call(this,t)}}}var We=[],Wt=!1,pt,hn=-1;function Rb(){!Wt||!pt||(Wt=!1,pt.length?We=pt.concat(We):hn=-1,We.length&&Ll())}function Ll(){if(!Wt){var t=kl(Rb);Wt=!0;for(var e=We.length;e;){for(pt=We,We=[];++hn<e;)pt&&pt[hn].run();hn=-1,e=We.length}pt=null,Wt=!1,vb(t)}}K.nextTick=function(t){var e=new Array(arguments.length-1);if(arguments.length>1)for(var r=1;r<arguments.length;r++)e[r-1]=arguments[r];We.push(new Cl(t,e)),We.length===1&&!Wt&&kl(Ll)};function Cl(t,e){this.fun=t,this.array=e}Cl.prototype.run=function(){this.fun.apply(null,this.array)};K.title=\"browser\";K.browser=!0;K.env={};K.argv=[];K.version=\"\";K.versions={};function $e(){}K.on=$e;K.addListener=$e;K.once=$e;K.off=$e;K.removeListener=$e;K.removeAllListeners=$e;K.emit=$e;K.prependListener=$e;K.prependOnceListener=$e;K.listeners=function(t){return[]};K.binding=function(t){throw new Error(\"process.binding is not supported\")};K.cwd=function(){return\"/\"};K.chdir=function(t){throw new Error(\"process.chdir is not supported\")};K.umask=function(){return 0}});var Me=_((t1,Xl)=>{\"use strict\";u();var{SymbolAsyncIterator:ql,SymbolIterator:Dl,SymbolFor:yt}=H(),Fl=yt(\"nodejs.stream.destroyed\"),jl=yt(\"nodejs.stream.errored\"),ao=yt(\"nodejs.stream.readable\"),so=yt(\"nodejs.stream.writable\"),Ul=yt(\"nodejs.stream.disturbed\"),xb=yt(\"nodejs.webstream.isClosedPromise\"),Tb=yt(\"nodejs.webstream.controllerErrorFunction\");function pn(t,e=!1){var r;return!!(t&&typeof t.pipe==\"function\"&&typeof t.on==\"function\"&&(!e||typeof t.pause==\"function\"&&typeof t.resume==\"function\")&&(!t._writableState||((r=t._readableState)===null||r===void 0?void 0:r.readable)!==!1)&&(!t._writableState||t._readableState))}function yn(t){var e;return!!(t&&typeof t.write==\"function\"&&typeof t.on==\"function\"&&(!t._readableState||((e=t._writableState)===null||e===void 0?void 0:e.writable)!==!1))}function Ib(t){return!!(t&&typeof t.pipe==\"function\"&&t._readableState&&typeof t.on==\"function\"&&typeof t.write==\"function\")}function Be(t){return t&&(t._readableState||t._writableState||typeof t.write==\"function\"&&typeof t.on==\"function\"||typeof t.pipe==\"function\"&&typeof t.on==\"function\")}function Wl(t){return!!(t&&!Be(t)&&typeof t.pipeThrough==\"function\"&&typeof t.getReader==\"function\"&&typeof t.cancel==\"function\")}function $l(t){return!!(t&&!Be(t)&&typeof t.getWriter==\"function\"&&typeof t.abort==\"function\")}function Hl(t){return!!(t&&!Be(t)&&typeof t.readable==\"object\"&&typeof t.writable==\"object\")}function Ob(t){return Wl(t)||$l(t)||Hl(t)}function Pb(t,e){return t==null?!1:e===!0?typeof t[ql]==\"function\":e===!1?typeof t[Dl]==\"function\":typeof t[ql]==\"function\"||typeof t[Dl]==\"function\"}function gn(t){if(!Be(t))return null;let e=t._writableState,r=t._readableState,n=e||r;return!!(t.destroyed||t[Fl]||n!=null&&n.destroyed)}function Gl(t){if(!yn(t))return null;if(t.writableEnded===!0)return!0;let e=t._writableState;return e!=null&&e.errored?!1:typeof e?.ended!=\"boolean\"?null:e.ended}function Bb(t,e){if(!yn(t))return null;if(t.writableFinished===!0)return!0;let r=t._writableState;return r!=null&&r.errored?!1:typeof r?.finished!=\"boolean\"?null:!!(r.finished||e===!1&&r.ended===!0&&r.length===0)}function Mb(t){if(!pn(t))return null;if(t.readableEnded===!0)return!0;let e=t._readableState;return!e||e.errored?!1:typeof e?.ended!=\"boolean\"?null:e.ended}function Vl(t,e){if(!pn(t))return null;let r=t._readableState;return r!=null&&r.errored?!1:typeof r?.endEmitted!=\"boolean\"?null:!!(r.endEmitted||e===!1&&r.ended===!0&&r.length===0)}function Kl(t){return t&&t[ao]!=null?t[ao]:typeof t?.readable!=\"boolean\"?null:gn(t)?!1:pn(t)&&t.readable&&!Vl(t)}function zl(t){return t&&t[so]!=null?t[so]:typeof t?.writable!=\"boolean\"?null:gn(t)?!1:yn(t)&&t.writable&&!Gl(t)}function kb(t,e){return Be(t)?gn(t)?!0:!(e?.readable!==!1&&Kl(t)||e?.writable!==!1&&zl(t)):null}function Lb(t){var e,r;return Be(t)?t.writableErrored?t.writableErrored:(e=(r=t._writableState)===null||r===void 0?void 0:r.errored)!==null&&e!==void 0?e:null:null}function Cb(t){var e,r;return Be(t)?t.readableErrored?t.readableErrored:(e=(r=t._readableState)===null||r===void 0?void 0:r.errored)!==null&&e!==void 0?e:null:null}function Nb(t){if(!Be(t))return null;if(typeof t.closed==\"boolean\")return t.closed;let e=t._writableState,r=t._readableState;return typeof e?.closed==\"boolean\"||typeof r?.closed==\"boolean\"?e?.closed||r?.closed:typeof t._closed==\"boolean\"&&Yl(t)?t._closed:null}function Yl(t){return typeof t._closed==\"boolean\"&&typeof t._defaultKeepAlive==\"boolean\"&&typeof t._removedConnection==\"boolean\"&&typeof t._removedContLen==\"boolean\"}function Jl(t){return typeof t._sent100==\"boolean\"&&Yl(t)}function qb(t){var e;return typeof t._consuming==\"boolean\"&&typeof t._dumped==\"boolean\"&&((e=t.req)===null||e===void 0?void 0:e.upgradeOrConnect)===void 0}function Db(t){if(!Be(t))return null;let e=t._writableState,r=t._readableState,n=e||r;return!n&&Jl(t)||!!(n&&n.autoDestroy&&n.emitClose&&n.closed===!1)}function Fb(t){var e;return!!(t&&((e=t[Ul])!==null&&e!==void 0?e:t.readableDidRead||t.readableAborted))}function jb(t){var e,r,n,i,o,a,s,l,f,c;return!!(t&&((e=(r=(n=(i=(o=(a=t[jl])!==null&&a!==void 0?a:t.readableErrored)!==null&&o!==void 0?o:t.writableErrored)!==null&&i!==void 0?i:(s=t._readableState)===null||s===void 0?void 0:s.errorEmitted)!==null&&n!==void 0?n:(l=t._writableState)===null||l===void 0?void 0:l.errorEmitted)!==null&&r!==void 0?r:(f=t._readableState)===null||f===void 0?void 0:f.errored)!==null&&e!==void 0?e:!((c=t._writableState)===null||c===void 0)&&c.errored))}Xl.exports={isDestroyed:gn,kIsDestroyed:Fl,isDisturbed:Fb,kIsDisturbed:Ul,isErrored:jb,kIsErrored:jl,isReadable:Kl,kIsReadable:ao,kIsClosedPromise:xb,kControllerErrorFunction:Tb,kIsWritable:so,isClosed:Nb,isDuplexNodeStream:Ib,isFinished:kb,isIterable:Pb,isReadableNodeStream:pn,isReadableStream:Wl,isReadableEnded:Mb,isReadableFinished:Vl,isReadableErrored:Cb,isNodeStream:Be,isWebStream:Ob,isWritable:zl,isWritableNodeStream:yn,isWritableStream:$l,isWritableEnded:Gl,isWritableFinished:Bb,isWritableErrored:Lb,isServerRequest:qb,isServerResponse:Jl,willEmitClose:Db,isTransformStream:Hl}});var He=_((n1,ho)=>{u();var tt=et(),{AbortError:sf,codes:Ub}=ae(),{ERR_INVALID_ARG_TYPE:Wb,ERR_STREAM_PREMATURE_CLOSE:Ql}=Ub,{kEmptyObject:fo,once:uo}=ne(),{validateAbortSignal:$b,validateFunction:Hb,validateObject:Gb,validateBoolean:Vb}=Ut(),{Promise:Kb,PromisePrototypeThen:zb,SymbolDispose:lf}=H(),{isClosed:Yb,isReadable:Zl,isReadableNodeStream:lo,isReadableStream:Jb,isReadableFinished:ef,isReadableErrored:tf,isWritable:rf,isWritableNodeStream:nf,isWritableStream:Xb,isWritableFinished:of,isWritableErrored:af,isNodeStream:Qb,willEmitClose:Zb,kIsClosedPromise:ew}=Me(),$t;function tw(t){return t.setHeader&&typeof t.abort==\"function\"}var co=()=>{};function ff(t,e,r){var n,i;if(arguments.length===2?(r=e,e=fo):e==null?e=fo:Gb(e,\"options\"),Hb(r,\"callback\"),$b(e.signal,\"options.signal\"),r=uo(r),Jb(t)||Xb(t))return rw(t,e,r);if(!Qb(t))throw new Wb(\"stream\",[\"ReadableStream\",\"WritableStream\",\"Stream\"],t);let o=(n=e.readable)!==null&&n!==void 0?n:lo(t),a=(i=e.writable)!==null&&i!==void 0?i:nf(t),s=t._writableState,l=t._readableState,f=()=>{t.writable||g()},c=Zb(t)&&lo(t)===o&&nf(t)===a,d=of(t,!1),g=()=>{d=!0,t.destroyed&&(c=!1),!(c&&(!t.readable||o))&&(!o||p)&&r.call(t)},p=ef(t,!1),E=()=>{p=!0,t.destroyed&&(c=!1),!(c&&(!t.writable||a))&&(!a||d)&&r.call(t)},m=I=>{r.call(t,I)},A=Yb(t),S=()=>{A=!0;let I=af(t)||tf(t);if(I&&typeof I!=\"boolean\")return r.call(t,I);if(o&&!p&&lo(t,!0)&&!ef(t,!1))return r.call(t,new Ql);if(a&&!d&&!of(t,!1))return r.call(t,new Ql);r.call(t)},R=()=>{A=!0;let I=af(t)||tf(t);if(I&&typeof I!=\"boolean\")return r.call(t,I);r.call(t)},k=()=>{t.req.on(\"finish\",g)};tw(t)?(t.on(\"complete\",g),c||t.on(\"abort\",S),t.req?k():t.on(\"request\",k)):a&&!s&&(t.on(\"end\",f),t.on(\"close\",f)),!c&&typeof t.aborted==\"boolean\"&&t.on(\"aborted\",S),t.on(\"end\",E),t.on(\"finish\",g),e.error!==!1&&t.on(\"error\",m),t.on(\"close\",S),A?tt.nextTick(S):s!=null&&s.errorEmitted||l!=null&&l.errorEmitted?c||tt.nextTick(R):(!o&&(!c||Zl(t))&&(d||rf(t)===!1)||!a&&(!c||rf(t))&&(p||Zl(t)===!1)||l&&t.req&&t.aborted)&&tt.nextTick(R);let v=()=>{r=co,t.removeListener(\"aborted\",S),t.removeListener(\"complete\",g),t.removeListener(\"abort\",S),t.removeListener(\"request\",k),t.req&&t.req.removeListener(\"finish\",g),t.removeListener(\"end\",f),t.removeListener(\"close\",f),t.removeListener(\"finish\",g),t.removeListener(\"end\",E),t.removeListener(\"error\",m),t.removeListener(\"close\",S)};if(e.signal&&!A){let I=()=>{let W=r;v(),W.call(t,new sf(void 0,{cause:e.signal.reason}))};if(e.signal.aborted)tt.nextTick(I);else{$t=$t||ne().addAbortListener;let W=$t(e.signal,I),D=r;r=uo((...X)=>{W[lf](),D.apply(t,X)})}}return v}function rw(t,e,r){let n=!1,i=co;if(e.signal)if(i=()=>{n=!0,r.call(t,new sf(void 0,{cause:e.signal.reason}))},e.signal.aborted)tt.nextTick(i);else{$t=$t||ne().addAbortListener;let a=$t(e.signal,i),s=r;r=uo((...l)=>{a[lf](),s.apply(t,l)})}let o=(...a)=>{n||tt.nextTick(()=>r.apply(t,a))};return zb(t[ew].promise,o,o),co}function nw(t,e){var r;let n=!1;return e===null&&(e=fo),(r=e)!==null&&r!==void 0&&r.cleanup&&(Vb(e.cleanup,\"cleanup\"),n=e.cleanup),new Kb((i,o)=>{let a=ff(t,e,s=>{n&&a(),s?o(s):i()})})}ho.exports=ff;ho.exports.finished=nw});var gt=_((o1,bf)=>{\"use strict\";u();var ke=et(),{aggregateTwoErrors:iw,codes:{ERR_MULTIPLE_CALLBACK:ow},AbortError:aw}=ae(),{Symbol:df}=H(),{kIsDestroyed:sw,isDestroyed:lw,isFinished:fw,isServerRequest:uw}=Me(),hf=df(\"kDestroy\"),po=df(\"kConstruct\");function pf(t,e,r){t&&(t.stack,e&&!e.errored&&(e.errored=t),r&&!r.errored&&(r.errored=t))}function cw(t,e){let r=this._readableState,n=this._writableState,i=n||r;return n!=null&&n.destroyed||r!=null&&r.destroyed?(typeof e==\"function\"&&e(),this):(pf(t,n,r),n&&(n.destroyed=!0),r&&(r.destroyed=!0),i.constructed?uf(this,t,e):this.once(hf,function(o){uf(this,iw(o,t),e)}),this)}function uf(t,e,r){let n=!1;function i(o){if(n)return;n=!0;let a=t._readableState,s=t._writableState;pf(o,s,a),s&&(s.closed=!0),a&&(a.closed=!0),typeof r==\"function\"&&r(o),o?ke.nextTick(dw,t,o):ke.nextTick(yf,t)}try{t._destroy(e||null,i)}catch(o){i(o)}}function dw(t,e){yo(t,e),yf(t)}function yf(t){let e=t._readableState,r=t._writableState;r&&(r.closeEmitted=!0),e&&(e.closeEmitted=!0),(r!=null&&r.emitClose||e!=null&&e.emitClose)&&t.emit(\"close\")}function yo(t,e){let r=t._readableState,n=t._writableState;n!=null&&n.errorEmitted||r!=null&&r.errorEmitted||(n&&(n.errorEmitted=!0),r&&(r.errorEmitted=!0),t.emit(\"error\",e))}function hw(){let t=this._readableState,e=this._writableState;t&&(t.constructed=!0,t.closed=!1,t.closeEmitted=!1,t.destroyed=!1,t.errored=null,t.errorEmitted=!1,t.reading=!1,t.ended=t.readable===!1,t.endEmitted=t.readable===!1),e&&(e.constructed=!0,e.destroyed=!1,e.closed=!1,e.closeEmitted=!1,e.errored=null,e.errorEmitted=!1,e.finalCalled=!1,e.prefinished=!1,e.ended=e.writable===!1,e.ending=e.writable===!1,e.finished=e.writable===!1)}function go(t,e,r){let n=t._readableState,i=t._writableState;if(i!=null&&i.destroyed||n!=null&&n.destroyed)return this;n!=null&&n.autoDestroy||i!=null&&i.autoDestroy?t.destroy(e):e&&(e.stack,i&&!i.errored&&(i.errored=e),n&&!n.errored&&(n.errored=e),r?ke.nextTick(yo,t,e):yo(t,e))}function pw(t,e){if(typeof t._construct!=\"function\")return;let r=t._readableState,n=t._writableState;r&&(r.constructed=!1),n&&(n.constructed=!1),t.once(po,e),!(t.listenerCount(po)>1)&&ke.nextTick(yw,t)}function yw(t){let e=!1;function r(n){if(e){go(t,n??new ow);return}e=!0;let i=t._readableState,o=t._writableState,a=o||i;i&&(i.constructed=!0),o&&(o.constructed=!0),a.destroyed?t.emit(hf,n):n?go(t,n,!0):ke.nextTick(gw,t)}try{t._construct(n=>{ke.nextTick(r,n)})}catch(n){ke.nextTick(r,n)}}function gw(t){t.emit(po)}function cf(t){return t?.setHeader&&typeof t.abort==\"function\"}function gf(t){t.emit(\"close\")}function bw(t,e){t.emit(\"error\",e),ke.nextTick(gf,t)}function ww(t,e){!t||lw(t)||(!e&&!fw(t)&&(e=new aw),uw(t)?(t.socket=null,t.destroy(e)):cf(t)?t.abort():cf(t.req)?t.req.abort():typeof t.destroy==\"function\"?t.destroy(e):typeof t.close==\"function\"?t.close():e?ke.nextTick(bw,t,e):ke.nextTick(gf,t),t.destroyed||(t[sw]=!0))}bf.exports={construct:pw,destroyer:ww,destroy:cw,undestroy:hw,errorOrDestroy:go}});var mn=_((s1,mf)=>{\"use strict\";u();var{ArrayIsArray:mw,ObjectSetPrototypeOf:wf}=H(),{EventEmitter:bn}=Ie();function wn(t){bn.call(this,t)}wf(wn.prototype,bn.prototype);wf(wn,bn);wn.prototype.pipe=function(t,e){let r=this;function n(c){t.writable&&t.write(c)===!1&&r.pause&&r.pause()}r.on(\"data\",n);function i(){r.readable&&r.resume&&r.resume()}t.on(\"drain\",i),!t._isStdio&&(!e||e.end!==!1)&&(r.on(\"end\",a),r.on(\"close\",s));let o=!1;function a(){o||(o=!0,t.end())}function s(){o||(o=!0,typeof t.destroy==\"function\"&&t.destroy())}function l(c){f(),bn.listenerCount(this,\"error\")===0&&this.emit(\"error\",c)}bo(r,\"error\",l),bo(t,\"error\",l);function f(){r.removeListener(\"data\",n),t.removeListener(\"drain\",i),r.removeListener(\"end\",a),r.removeListener(\"close\",s),r.removeListener(\"error\",l),t.removeListener(\"error\",l),r.removeListener(\"end\",f),r.removeListener(\"close\",f),t.removeListener(\"close\",f)}return r.on(\"end\",f),r.on(\"close\",f),t.on(\"close\",f),t.emit(\"pipe\",r),t};function bo(t,e,r){if(typeof t.prependListener==\"function\")return t.prependListener(e,r);!t._events||!t._events[e]?t.on(e,r):mw(t._events[e])?t._events[e].unshift(r):t._events[e]=[r,t._events[e]]}mf.exports={Stream:wn,prependListener:bo}});var Sr=_((f1,_n)=>{\"use strict\";u();var{SymbolDispose:_w}=H(),{AbortError:_f,codes:Ew}=ae(),{isNodeStream:Ef,isWebStream:Sw,kControllerErrorFunction:Aw}=Me(),vw=He(),{ERR_INVALID_ARG_TYPE:Sf}=Ew,wo,Rw=(t,e)=>{if(typeof t!=\"object\"||!(\"aborted\"in t))throw new Sf(e,\"AbortSignal\",t)};_n.exports.addAbortSignal=function(e,r){if(Rw(e,\"signal\"),!Ef(r)&&!Sw(r))throw new Sf(\"stream\",[\"ReadableStream\",\"WritableStream\",\"Stream\"],r);return _n.exports.addAbortSignalNoValidate(e,r)};_n.exports.addAbortSignalNoValidate=function(t,e){if(typeof t!=\"object\"||!(\"aborted\"in t))return e;let r=Ef(e)?()=>{e.destroy(new _f(void 0,{cause:t.reason}))}:()=>{e[Aw](new _f(void 0,{cause:t.reason}))};if(t.aborted)r();else{wo=wo||ne().addAbortListener;let n=wo(t,r);vw(e,n[_w])}return e}});var Rf=_((d1,vf)=>{\"use strict\";u();var{StringPrototypeSlice:Af,SymbolIterator:xw,TypedArrayPrototypeSet:En,Uint8Array:Tw}=H(),{Buffer:mo}=de(),{inspect:Iw}=ne();vf.exports=class{constructor(){this.head=null,this.tail=null,this.length=0}push(e){let r={data:e,next:null};this.length>0?this.tail.next=r:this.head=r,this.tail=r,++this.length}unshift(e){let r={data:e,next:this.head};this.length===0&&(this.tail=r),this.head=r,++this.length}shift(){if(this.length===0)return;let e=this.head.data;return this.length===1?this.head=this.tail=null:this.head=this.head.next,--this.length,e}clear(){this.head=this.tail=null,this.length=0}join(e){if(this.length===0)return\"\";let r=this.head,n=\"\"+r.data;for(;(r=r.next)!==null;)n+=e+r.data;return n}concat(e){if(this.length===0)return mo.alloc(0);let r=mo.allocUnsafe(e>>>0),n=this.head,i=0;for(;n;)En(r,n.data,i),i+=n.data.length,n=n.next;return r}consume(e,r){let n=this.head.data;if(e<n.length){let i=n.slice(0,e);return this.head.data=n.slice(e),i}return e===n.length?this.shift():r?this._getString(e):this._getBuffer(e)}first(){return this.head.data}*[xw](){for(let e=this.head;e;e=e.next)yield e.data}_getString(e){let r=\"\",n=this.head,i=0;do{let o=n.data;if(e>o.length)r+=o,e-=o.length;else{e===o.length?(r+=o,++i,n.next?this.head=n.next:this.head=this.tail=null):(r+=Af(o,0,e),this.head=n,n.data=Af(o,e));break}++i}while((n=n.next)!==null);return this.length-=i,r}_getBuffer(e){let r=mo.allocUnsafe(e),n=e,i=this.head,o=0;do{let a=i.data;if(e>a.length)En(r,a,n-e),e-=a.length;else{e===a.length?(En(r,a,n-e),++o,i.next?this.head=i.next:this.head=this.tail=null):(En(r,new Tw(a.buffer,a.byteOffset,e),n-e)
