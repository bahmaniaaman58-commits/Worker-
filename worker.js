// MEGA.nz relay Worker — recursive folder tree + file download + diagnostics
// Cloudflare Workers (ES modules)

const MEGA_HOSTS = [
  "https://g.api.mega.co.nz/cs",
  "https://eu.api.mega.co.nz/cs",
  "https://us.api.mega.co.nz/cs",
  "https://w.api.mega.co.nz/cs",
];
const MAX_FILES = 5000;

// --- base64 helpers ---------------------------------------------------------
function b64ToBytes(b64) {
  const bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function megaB64ToBytes(str) {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return b64ToBytes(s);
}
function bytesToMegaB64(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function concat(...arrs) {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
function u32le(n) {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}
function u64le(n) {
  const lo = Number(n & 0xffffffffn);
  const hi = Number((n >> 32n) & 0xffffffffn);
  return concat(u32le(lo), u32le(hi));
}

// --- link parsing -----------------------------------------------------------
function parseMegaLink(link) {
  let url;
  try { url = new URL(link); } catch { return null; }
  const parts = url.pathname.split("/").filter(Boolean);
  let kind = null, id = null;
  if (parts[0] === "file" && parts[1]) { kind = "file"; id = parts[1]; }
  else if (parts[0] === "folder" && parts[1]) { kind = "folder"; id = parts[1]; }
  else if (parts[0] === "embed" && parts[1] === "file" && parts[2]) { kind = "file"; id = parts[2]; }
  else return null;
  const hash = url.hash.startsWith("#") ? url.hash.slice(1) : url.hash;
  return { kind, id, key: hash };
}
function decodeKey(keyStr) {
  return megaB64ToBytes(keyStr);
}

// --- AES-CBC helpers --------------------------------------------------------
async function aesCbcDecrypt(keyBytes, data) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["decrypt"]);
  const out = await crypto.subtle.decrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, data);
  return new Uint8Array(out);
}

// --- decrypt attribute (filename) -------------------------------------------
async function decryptAttr(attrB64, aesKey) {
  if (!attrB64) return null;
  try {
    const ct = b64ToBytes(attrB64);
    const plain = await aesCbcDecrypt(aesKey.slice(0, 16), ct);
    let start = 0;
    if (plain[0] === 0x4d && plain[1] === 0x45 && plain[2] === 0x47 && plain[3] === 0x41) start = 4;
    const jsonStr = new TextDecoder().decode(plain.slice(start));
    const obj = JSON.parse(jsonStr);
    return obj.n || null;
  } catch {
    return null;
  }
}

// --- decrypt node key -------------------------------------------------------
async function decryptNodeKey(nodeK, parentKeyBytes) {
  if (!nodeK) return null;
  const idx = nodeK.indexOf(":");
  const keyB64 = idx >= 0 ? nodeK.slice(idx + 1) : nodeK;
  let raw;
  try { raw = megaB64ToBytes(keyB64); } catch { return null; }
  if (raw.length === 0) return null;
  try {
    const dec = await aesCbcDecrypt(parentKeyBytes.slice(0, 16), raw);
    if (dec.length >= 16) return dec;
  } catch { /* fall through */ }
  if (raw.length >= 16 && raw.length <= 32) return raw;
  return null;
}

// --- MEGA API with host rotation + diagnostics ------------------------------
async function apiRequest(body, diag) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Referer": "https://mega.nz/",
    "Origin": "https://mega.nz",
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
  };
  let lastErr = null;
  for (const host of MEGA_HOSTS) {
    try {
      const res = await fetch(`${host}?id=0`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      const text = await res.text();
      const clean = text.replace(/^\)\]\}'/, "");
      let parsed;
      try { parsed = JSON.parse(clean); }
      catch { lastErr = { host, status: res.status, rawText: text.slice(0, 500) }; continue; }
      // Check for MEGA error in first element
      const first = Array.isArray(parsed) ? parsed[0] : parsed;
      if (diag) {
        diag.attempts = diag.attempts || [];
        diag.attempts.push({ host, status: res.status, first });
      }
      if (first && first.e !== undefined && first.e !== 0) {
        lastErr = { host, status: res.status, first };
        continue;
      }
      return parsed;
    } catch (e) {
      lastErr = { host, error: String(e) };
    }
  }
  throw new Error("All MEGA hosts failed: " + JSON.stringify(lastErr));
}

async function getFileInfo(handle, diag) {
  const r = await apiRequest([{ a: "g", p: handle }], diag);
  const info = r[0];
  if (!info || info.e) throw new Error("MEGA g error: " + JSON.stringify(info));
  return info;
}

async function getFolderNodes(handle, diag) {
  const attempts = [];
  // Try n param first (documented), then p
  for (const param of ["n", "p"]) {
    try {
      const body = [{ a: "f", c: 1, r: 1, [param]: handle }];
      const r = await apiRequest(body, diag);
      const info = r[0];
      attempts.push({ param, info });
      if (info && !info.e && Array.isArray(info.f)) {
        return { info, attempts };
      }
    } catch (e) {
      attempts.push({ param, error: String(e) });
    }
  }
  return { info: null, attempts };
}

// --- recursive folder tree resolution --------------------------------------
async function resolveFolder(folderHandle, rootKeyBytes, diag) {
  const { info, attempts } = await getFolderNodes(folderHandle, diag);
  diag.folderAttempts = attempts;
  if (!info) {
    return { files: [], rawCount: 0, rootNodes: 0, childrenKeys: [], apiError: true };
  }
  const nodes = info.f || [];

  const childrenMap = new Map();
  for (const n of nodes) {
    const p = n.p || "";
    if (!childrenMap.has(p)) childrenMap.set(p, []);
    childrenMap.get(p).push(n);
  }

  let rootNodes = childrenMap.get(folderHandle) || [];
  if (rootNodes.length === 0) {
    const handles = new Set(nodes.map(n => n.h));
    rootNodes = nodes.filter(n => !n.p || !handles.has(n.p));
  }

  const files = [];
  async function walk(nodeList, parentKey, pathPrefix) {
    for (const n of nodeList) {
      if (files.length >= MAX_FILES) return;
      let nodeKey = null;
      try { nodeKey = await decryptNodeKey(n.k, parentKey); } catch { /* ignore */ }
      let name = n.h;
      if (n.a && nodeKey) {
        const nm = await decryptAttr(n.a, nodeKey);
        if (nm) name = nm;
      }
      if (n.t === 0) {
        const keyStr = nodeKey ? bytesToMegaB64(nodeKey) : "";
        files.push({
          handle: n.h,
          name,
          path: pathPrefix ? `${pathPrefix}/${name}` : name,
          size: n.s,
          key: keyStr,
          downloadUrl: `/dl/file?h=${n.h}&k=${encodeURIComponent(keyStr)}`,
        });
      } else if (n.t === 1 || n.t === 2) {
        const subKey = nodeKey || parentKey;
        const subChildren = childrenMap.get(n.h) || [];
        await walk(subChildren, subKey, pathPrefix ? `${pathPrefix}/${name}` : name);
      }
    }
  }
  await walk(rootNodes, rootKeyBytes, "");

  return { files, rawCount: nodes.length, rootNodes: rootNodes.length, childrenKeys: [...childrenMap.keys()] };
}

// --- resolve link -----------------------------------------------------------
async function resolveLink(link) {
  const parsed = parseMegaLink(link);
  if (!parsed) throw new Error("Unrecognised MEGA link");
  const diag = {};

  if (parsed.kind === "file") {
    const info = await getFileInfo(parsed.id, diag);
    const keyBytes = decodeKey(parsed.key);
    const name = info.at ? await decryptAttr(info.at, keyBytes) : null;
    return {
      kind: "file",
      id: parsed.id,
      size: info.s,
      name: name || parsed.id,
      downloadUrl: `/dl/file?h=${parsed.id}&k=${encodeURIComponent(parsed.key)}`,
    };
  }

  const rootKeyBytes = decodeKey(parsed.key);
  const result = await resolveFolder(parsed.id, rootKeyBytes, diag);
  return {
    kind: "folder",
    id: parsed.id,
    count: result.files.length,
    debug: {
      apiNodesReturned: result.rawCount,
      rootNodesFound: result.rootNodes,
      uniqueParents: result.childrenKeys.slice(0, 10),
      folderAttempts: diag.folderAttempts,
      apiAttempts: diag.attempts,
    },
    files: result.files,
  };
}

// --- worker routing ---------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "") {
      return new Response(LANDING_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    if (url.pathname === "/api/resolve") {
      const link = url.searchParams.get("link");
      if (!link) return json({ error: "missing link" }, 400);
      try { return json(await resolveLink(link)); }
      catch (e) { return json({ error: String(e.message || e) }, 500); }
    }

    if (url.pathname === "/api/debugfolder") {
      const handle = url.searchParams.get("h");
      if (!handle) return json({ error: "missing h" }, 400);
      try {
        const diag = {};
        const r = await getFolderNodes(handle, diag);
        return json({ handle, attempts: r.attempts, diag });
      } catch (e) { return json({ error: String(e.message || e) }, 500); }
    }

    if (url.pathname === "/dl/file") {
      const h = url.searchParams.get("h");
      const k = url.searchParams.get("k");
      if (!h || !k) return json({ error: "missing h or k" }, 400);
      try { return await handleDownload(request, `https://mega.nz/file/${h}#${k}`); }
      catch (e) { return new Response("Relay error: " + (e.message || e), { status: 502 }); }
    }

    if (url.pathname === "/dl") {
      const link = url.searchParams.get("link");
      if (!link) return json({ error: "missing link" }, 400);
      try { return await handleDownload(request, link); }
      catch (e) { return new Response("Relay error: " + (e.message || e), { status: 502 }); }
    }

    return new Response("Not found", { status: 404 });
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status, headers: { "Content-Type": "application/json" },
  });
}

// --- download handler -------------------------------------------------------
async function handleDownload(request, link) {
  const parsed = parseMegaLink(link);
  if (!parsed) throw new Error("Unrecognised MEGA link");
  if (parsed.kind !== "file") throw new Error("Folder link — resolve first");
  const info = await getFileInfo(parsed.id);
  const keyBytes = decodeKey(parsed.key);
  const aesKey = keyBytes.slice(0, 16);
  const nonce = keyBytes.length >= 24 ? keyBytes.slice(16, 24) : new Uint8Array(8);
  const total = info.s;
  let start = 0, end = total - 1, status = 200;
  const headers = new Headers();
  headers.set("Content-Type", "application/octet-stream");
  headers.set("Accept-Ranges", "bytes");
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Content-Disposition", `attachment; filename="${parsed.id}.bin"`);
  const rangeHeader = request.headers.get("Range");
  if (rangeHeader) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
    if (m) {
      if (m[1] === "" && m[2] !== "") {
        const suffix = parseInt(m[2], 10);
        start = Math.max(0, total - suffix); end = total - 1;
      } else {
        start = m[1] ? parseInt(m[1], 10) : 0;
        end = m[2] ? parseInt(m[2], 10) : total - 1;
      }
      if (start < 0) start = 0;
      if (end >= total) end = total - 1;
      if (start > end) return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${total}` } });
      status = 206;
      headers.set("Content-Range", `bytes ${start}-${end}/${total}`);
    }
  }
  headers.set("Content-Length", String(end - start + 1));
  const megaRes = await fetch(info.g, { headers: { Range: `bytes=${start}-${end}` } });
  if (!megaRes.ok && megaRes.status !== 206) throw new Error(`MEGA download failed: ${megaRes.status}`);
  return decryptAndStream(megaRes, aesKey, nonce, start, end, headers, status, total);
}

// --- CTR keystream + chunk decrypt ------------------------------------------
const _ksCache = new Map();
function keystreamBlock(aes, nonce, blockIdx) {
  const key = blockIdx + ":" + bytesToB64(nonce);
  const cached = _ksCache.get(key);
  if (cached) return cached;
  const input = concat(nonce, u64le(BigInt(blockIdx)));
  const ks = aes.encryptBlock(input);
  _ksCache.set(key, ks);
  if (_ksCache.size > 8192) _ksCache.clear();
  return ks;
}
async function decryptChunk(cipher, fileOffset, aesKey, nonce) {
  const aes = new AES128(aesKey);
  const out = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    const absPos = fileOffset + i;
    const blockIdx = Math.floor(absPos / 16);
    const inBlock = absPos % 16;
    const ks = keystreamBlock(aes, nonce, blockIdx);
    out[i] = cipher[i] ^ ks[inBlock];
  }
  return out;
}
async function decryptAndStream(megaRes, aesKey, nonce, start, end, headers, status, total) {
  const body = megaRes.body;
  if (!body) throw new Error("MEGA response has no body");
  const reader = body.getReader();
  let filePos = start;
  let pending = new Uint8Array(0);
  const outStream = new ReadableStream({
    async pull(controller) {
      while (pending.length < 1 << 16) {
        const { value, done } = await reader.read();
        if (done) break;
        pending = concat(pending, value);
      }
      if (pending.length === 0) { controller.close(); return; }
      const toProcess = pending.slice(0, Math.min(pending.length, 1 << 16));
      pending = pending.slice(toProcess.length);
      const plain = await decryptChunk(toProcess, filePos, aesKey, nonce);
      filePos += toProcess.length;
      controller.enqueue(plain);
    },
    cancel() { reader.cancel(); },
  });
  return new Response(outStream, { status, headers });
}

// --- AES-128 block cipher ---------------------------------------------------
class AES128 {
  constructor(keyBytes) {
    if (keyBytes.length !== 16) throw new Error("AES128 needs 16-byte key");
    this.roundKeys = AES128.expandKey(keyBytes);
  }
  encryptBlock(block) {
    const state = new Uint8Array(block);
    AES128.addRoundKey(state, this.roundKeys, 0);
    for (let round = 1; round < 10; round++) {
      AES128.subBytes(state); AES128.shiftRows(state); AES128.mixColumns(state);
      AES128.addRoundKey(state, this.roundKeys, round);
    }
    AES128.subBytes(state); AES128.shiftRows(state);
    AES128.addRoundKey(state, this.roundKeys, 10);
    return state;
  }
  static sbox = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
  ]);
  static rcon = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];
  static expandKey(key) {
    const w = new Uint8Array(176);
    w.set(key, 0);
    let bytesGenerated = 16;
    let rconIdx = 0;
    const temp = new Uint8Array(4);
    while (bytesGenerated < 176) {
      temp.set(w.subarray(bytesGenerated - 4, bytesGenerated));
      if (bytesGenerated % 16 === 0) {
        const t = temp[0]; temp[0] = temp[1]; temp[1] = temp[2]; temp[2] = temp[3]; temp[3] = t;
        for (let i = 0; i < 4; i++) temp[i] = AES128.sbox[temp[i]];
        temp[0] ^= AES128.rcon[rconIdx++];
      }
      for (let i = 0; i < 4; i++) { w[bytesGenerated] = w[bytesGenerated - 16] ^ temp[i]; bytesGenerated++; }
    }
    return w;
  }
  static addRoundKey(state, roundKeys, round) {
    const off = round * 16;
    for (let i = 0; i < 16; i++) state[i] ^= roundKeys[off + i];
  }
  static subBytes(state) { for (let i = 0; i < 16; i++) state[i] = AES128.sbox[state[i]]; }
  static shiftRows(s) {
    const t = new Uint8Array(16); t.set(s);
    s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
  }
  static xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
  static mixColumns(s) {
    for (let c = 0; c < 4; c++) {
      const i = c * 4;
      const a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
      const t = a0 ^ a1 ^ a2 ^ a3;
      s[i] = a0 ^ t ^ AES128.xtime(a0 ^ a1);
      s[i + 1] = a1 ^ t ^ AES128.xtime(a1 ^ a2);
      s[i + 2] = a2 ^ t ^ AES128.xtime(a2 ^ a3);
      s[i + 3] = a3 ^ t ^ AES128.xtime(a3 ^ a0);
    }
  }
}

// --- landing page -----------------------------------------------------------
const LANDING_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MEGA Relay</title>
<style>
  :root { color-scheme: dark; }
  body { font-family: system-ui, sans-serif; background: #0b0d10; color: #e6e9ef; margin: 0; padding: 16px; }
  .card { max-width: 900px; margin: 16px auto; background: #14181d; border: 1px solid #232a33; border-radius: 14px; padding: 20px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  p { color: #8b94a3; margin: 0 0 18px; font-size: 14px; }
  input { width: 100%; box-sizing: border-box; padding: 12px 14px; font-size: 14px; background: #0e1216; color: #e6e9ef; border: 1px solid #2a323d; border-radius: 10px; }
  button { margin-top: 12px; padding: 11px 16px; font-size: 14px; font-weight: 600; background: #4f8cff; color: #fff; border: 0; border-radius: 10px; cursor: pointer; }
  button.dl { background: #2e7d32; margin-top: 0; padding: 6px 10px; font-size: 12px; }
  button.all { background: #b26a00; }
  .row { display: flex; gap: 8px; align-items: center; padding: 8px 0; border-bottom: 1px solid #1e242c; }
  .row .name { flex: 1; font-size: 12px; word-break: break-all; color: #cfd6e0; }
  .row .size { color: #8b94a3; font-size: 11px; white-space: nowrap; }
  .dbg { margin-top: 12px; font-size: 11px; color: #6e7887; }
  pre { background: #0e1216; border: 1px solid #232a33; border-radius: 10px; padding: 10px; overflow: auto; font-size: 11px; color: #a9b3c2; max-height: 260px; }
</style>
</head>
<body>
  <div class="card">
    <h1>MEGA Relay</h1>
    <p>Paste a MEGA file or folder link. Nested folders supported.</p>
    <input id="link" placeholder="https://mega.nz/folder/XXXX#YYYY  or  /file/XXXX#YYYY">
    <button id="go">Resolve</button>
    <div id="out"></div>
  </div>
<script>
  const $ = (id) => document.getElementById(id);
  function fmt(n){ if(!n && n!==0) return "?"; const u=["B","KB","MB","GB","TB"]; let i=0; let x=n; while(x>=1024&&i<u.length-1){x/=1024;i++;} return x.toFixed(1)+" "+u[i]; }
  function esc(s){ return String(s).replace(/[&<>"']/g, c=>({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }
  $("go").addEventListener("click", async () => {
    const link = $("link").value.trim();
    if (!link) return;
    $("out").innerHTML = "Resolving…";
    try {
      const r = await fetch("/api/resolve?link=" + encodeURIComponent(link));
      const j = await r.json();
      if (j.error) { $("out").textContent = "Error: " + j.error; return; }
      if (j.kind === "file") {
        $("out").innerHTML = '<div class="row"><div class="name">'+esc(j.name)+'</div><div class="size">'+fmt(j.size)+'</div><a href="'+j.downloadUrl+'"><button class="dl">Download</button></a></div>';
      } else {
        let html = '<div class="row"><div class="name">'+j.count+' files</div><button class="dl all" id="dlall">Download All</button></div>';
        (j.files || []).forEach((f) => {
          html += '<div class="row"><div class="name">'+esc(f.path || f.name)+'</div><div class="size">'+fmt(f.size)+'</div><a href="'+f.downloadUrl+'"><button class="dl">Download</button></a></div>';
        });
        if (j.debug) {
          html += '<div class="dbg">debug: apiNodes='+j.debug.apiNodesReturned+' roots='+j.debug.rootNodesFound+'</div><pre>'+esc(JSON.stringify(j.debug, null, 2))+'</pre>';
        }
        $("out").innerHTML = html;
        if ($("dlall")) $("dlall").addEventListener("click", () => (j.files || []).forEach((f, i) => setTimeout(() => window.open(f.downloadUrl, "_blank"), i * 400)));
      }
    } catch (e) { $("out").textContent = "Request failed: " + e; }
  });
</script>
</body>
</html>`;
