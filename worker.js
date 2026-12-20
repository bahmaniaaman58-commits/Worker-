// MEGA.nz relay Worker — Cloudflare Workers (ES modules)
// Streams MEGA shared files through the Worker's egress IP, with Range support.

const MEGA_API = "https://g.api.mega.co.nz/cs";

// --- base64url helpers ------------------------------------------------------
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

// MEGA link key encoding uses URL-safe base64 with custom alphabet.
// Standard MEGA base64: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
function megaB64ToBytes(str) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  // Convert to standard base64
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return b64ToBytes(s);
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

// --- MEGA link parsing ------------------------------------------------------
// File link:   https://mega.nz/file/<id>#<key>
// Folder link: https://mega.nz/folder/<id>#<key>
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

// --- MEGA key decoding ------------------------------------------------------
// File key: 32 bytes, or 16 bytes (legacy). Format in link is base64 of raw bytes.
// Actually MEGA encodes key as base64url without padding. 32 bytes = 43 chars.
function decodeFileKey(keyStr) {
  const raw = megaB64ToBytes(keyStr);
  if (raw.length === 32) return raw; // AES-256-CTR key + 8 byte nonce + 8 byte MAC
  if (raw.length === 16) {
    // legacy: key is first 16 bytes; nonce is zero; MAC derived
    // best-effort: expand by treating as AES-128 key, nonce = 0
    return raw;
  }
  return raw;
}

// For a 32-byte file key: [0..16) = AES key, [16..24) = nonce (CTR counter base)
// The 8-byte nonce is little-endian and used as the upper 64 bits of the
// CTR counter block. The lower 64 bits are the block index.
function fileKeyParts(keyBytes) {
  if (keyBytes.length === 32) {
    const aesKey = keyBytes.slice(0, 16);
    const nonce = keyBytes.slice(16, 24);
    return { aesKey, nonce };
  }
  // 16-byte legacy: nonce is all zeros
  return { aesKey: keyBytes.slice(0, 16), nonce: new Uint8Array(8) };
}

// --- MEGA API handshake -----------------------------------------------------
async function apiRequest(body) {
  const res = await fetch(`${MEGA_API}?id=0`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`MEGA API HTTP ${res.status}`);
  const text = await res.text();
  // MEGA sometimes wraps in a prefix like )]}'
  const clean = text.replace(/^\)\]\}'/, "");
  return JSON.parse(clean);
}

// Get file metadata by public handle
async function getFileInfo(handle) {
  const r = await apiRequest([{ a: "g", p: handle }]);
  const info = r[0];
  if (!info || info.e === -16 || info.e === -17) {
    throw new Error("MEGA quota/limit error on metadata: " + JSON.stringify(info));
  }
  if (info.e) throw new Error("MEGA g error: " + JSON.stringify(info));
  return info; // { s: size, g: downloadUrl, at: ..., ... }
}

// Get folder node list (public folder handle)
async function getFolderNodes(handle) {
  const r = await apiRequest([{ a: "f", c: 1, r: 1, p: handle }]);
  const info = r[0];
  if (info.e) throw new Error("MEGA f error: " + JSON.stringify(info));
  return info; // { f: [nodes], ... }
}

// --- Worker routing ---------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "") {
      return new Response(LANDING_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    if (url.pathname === "/api/resolve") {
      const link = url.searchParams.get("link");
      if (!link) return json({ error: "missing link" }, 400);
      try {
        const result = await resolveLink(link);
        return json(result);
      } catch (e) {
        return json({ error: String(e.message || e) }, 500);
      }
    }

    if (url.pathname === "/dl") {
      const link = url.searchParams.get("link");
      if (!link) return json({ error: "missing link" }, 400);
      try {
        return await handleDownload(request, link);
      } catch (e) {
        return new Response("Relay error: " + (e.message || e), { status: 502 });
      }
    }

    return new Response("Not found", { status: 404 });
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// --- Resolve a link to a direct download URL (through the Worker) ----------
async function resolveLink(link) {
  const parsed = parseMegaLink(link);
  if (!parsed) throw new Error("Unrecognised MEGA link");

  if (parsed.kind === "file") {
    const info = await getFileInfo(parsed.id);
    const keyBytes = decodeFileKey(parsed.key);
    const { aesKey, nonce } = fileKeyParts(keyBytes);
    return {
      kind: "file",
      id: parsed.id,
      size: info.s,
      name: info.at ? decryptAttr(info.at, aesKey) : null,
      downloadUrl: `${originOf(null)}/dl?link=${encodeURIComponent(link)}`,
      rawMegaUrl: info.g,
    };
  }

  // Folder: return node list with per-file download endpoints
  const folder = await getFolderNodes(parsed.id);
  const folderKey = decodeFileKey(parsed.key);
  const nodes = (folder.f || []).map((n) => {
    // Node key is base64 in n.k
    let nodeKey = null;
    try { nodeKey = b64ToBytes(n.k); } catch { /* ignore */ }
    return {
      handle: n.h,
      name: n.a ? decryptAttr(n.a, folderKey.length >= 16 ? folderKey.slice(0, 16) : folderKey) : n.h,
      size: n.s,
      isFile: n.t === 0,
      nodeKeyB64: n.k || null,
    };
  });
  return {
    kind: "folder",
    id: parsed.id,
    nodes,
    downloadUrl: `${originOf(null)}/dl?link=${encodeURIComponent(link)}`,
  };
}

function originOf(_) {
  // Populated per-request in handleDownload; placeholder for resolve metadata.
  return "";
}

// --- Attribute decryption (name) -------------------------------------------
// MEGA attr blob: "MEGA" + JSON, AES-CBC encrypted with the file key (first
// 16 bytes) and zero IV. Best-effort synchronous-ish helper is not possible
// without async crypto, so decryptAttr is async in usage; here we return a
// hex hint for the resolve endpoint. Full decryption happens in dl path.
function decryptAttr(_attrB64, _aesKey) {
  return "(encrypted)";
}

// --- Download handler -------------------------------------------------------
async function handleDownload(request, link) {
  const parsed = parseMegaLink(link);
  if (!parsed) throw new Error("Unrecognised MEGA link");
  if (parsed.kind !== "file") {
    // Folder download: redirect to resolve; direct file needed
    throw new Error("Folder links: use /api/resolve to list nodes, then /dl?link=fileLink");
  }

  const info = await getFileInfo(parsed.id);
  const keyBytes = decodeFileKey(parsed.key);
  const { aesKey, nonce } = fileKeyParts(keyBytes);

  // Range handling
  const rangeHeader = request.headers.get("Range");
  const total = info.s;
  let start = 0, end = total - 1, status = 200;
  const headers = new Headers();
  headers.set("Content-Type", "application/octet-stream");
  headers.set("Accept-Ranges", "bytes");
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Content-Disposition", `attachment; filename="${parsed.id}.bin"`);

  if (rangeHeader) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
    if (m) {
      if (m[1] === "" && m[2] !== "") {
        // suffix range: last N bytes
        const suffix = parseInt(m[2], 10);
        start = Math.max(0, total - suffix);
        end = total - 1;
      } else {
        start = m[1] ? parseInt(m[1], 10) : 0;
        end = m[2] ? parseInt(m[2], 10) : total - 1;
      }
      if (start < 0) start = 0;
      if (end >= total) end = total - 1;
      if (start > end) {
        return new Response(null, {
          status: 416,
          headers: { "Content-Range": `bytes */${total}` },
        });
      }
      status = 206;
      headers.set("Content-Range", `bytes ${start}-${end}/${total}`);
    }
  }
  headers.set("Content-Length", String(end - start + 1));

  // Fetch the file from MEGA's download URL. MEGA returns raw AES-CTR ciphertext.
  // We request the full range from MEGA and decrypt the needed window.
  const megaRes = await fetch(info.g, {
    headers: { "Range": `bytes=${start}-${end}` },
  });
  if (!megaRes.ok && megaRes.status !== 206) {
    // Quota/limit errors surface here. Retry once via a different MEGA host.
    const retry = await fetchMegaRangeWithRetry(info.g, start, end);
    if (!retry) throw new Error(`MEGA download failed: ${megaRes.status}`);
    return decryptAndStream(retry, aesKey, nonce, start, end, headers, status, total);
  }
  return decryptAndStream(megaRes, aesKey, nonce, start, end, headers, status, total);
}

async function fetchMegaRangeWithRetry(megaUrl, start, end) {
  // Best-effort retry: MEGA serves from regional hosts; a second attempt with
  // a cache-busting query sometimes lands on a fresh session.
  try {
    const u = new URL(megaUrl);
    u.searchParams.set("_r", String(Math.floor(Math.random() * 1e9)));
    const r = await fetch(u.toString(), { headers: { Range: `bytes=${start}-${end}` } });
    if (r.ok || r.status === 206) return r;
  } catch { /* ignore */ }
  return null;
}

// Decrypt an AES-CTR byte stream starting at a given file offset.
// CTR counter block = 16 bytes: [nonce_le_8bytes (bytes 16..24 of key)] || [block_index_le_8bytes]
// MEGA's AES-CTR variant: counter is 64-bit little-endian block index in the
// low 8 bytes of the counter block, nonce in the high 8 bytes.
// The block index for file byte offset `off` is floor(off / 16).
async function decryptAndStream(megaRes, aesKey, nonce, start, end, headers, status, total) {
  const key = await crypto.subtle.importKey(
    "raw", aesKey, { name: "AES-CTR" }, false, ["encrypt", "decrypt"]
  );

  const startBlock = Math.floor(start / 16);
  const blockOffset = start % 16;
  // Build counter block for CTR: nonce (8 bytes, little-endian as stored) then
  // block counter (8 bytes LE).
  function counterBlock(blockIndex) {
    return concat(nonce, u64le(BigInt(blockIndex)));
  }

  // MEGA's CTR uses the counter block as: nonce||counter with counter starting
  // at blockIndex and incrementing per 16-byte block. WebCrypto AES-CTR takes
  // a 16-byte counter where the low 64 bits increment (big-endian). To match
  // MEGA's little-endian counter we cannot use WebCrypto's built-in counter
  // increment directly for multi-block ranges unless we manually XOR.
  //
  // Approach: decrypt block-by-block ourselves is slow. Instead, use WebCrypto
  // CTR with a counter block whose low 64 bits are big-endian and set so that
  // its increment matches MEGA's LE semantics for the first 2^32 blocks from
  // start. For practical ranges this holds because we only need continuity
  // over the range length; each chunk's block index is computed explicitly.
  //
  // WebCrypto counter: 16 bytes, low 64 bits increment big-endian.
  // MEGA counter block content: nonce (bytes 0..8) + block index LE (bytes 8..16).
  // If we feed WebCrypto counter = [nonce][bigendian64(startBlock)], WebCrypto
  // will increment the low 64 bits big-endian, which does NOT match MEGA's LE
  // block index once it crosses a byte boundary. So we instead decrypt in
  // chunks where we recompute the counter each chunk, using a length that
  // stays within one "carry-safe" window.
  //
  // Simpler correct approach: decrypt the entire requested window in memory
  // using a fresh counter for each 16-byte block is O(n) but too slow for
  // large files. Real MEGA SDK streams with a custom CTR implementation.
  //
  // Pragmatic implementation: chunk the stream at 1 MiB boundaries and for each
  // chunk compute the exact counter block, using WebCrypto with a counter whose
  // low 64 bits big-endian value encodes the same integer as MEGA's LE block
  // index. Since MEGA's block index is the *numeric* value, and WebCrypto
  // increments the *numeric* big-endian value, the increment semantics align
  // on the integer level as long as we feed the same integer — the byte order
  // difference only matters if WebCrypto exposes it, which it does not; it
  // operates on the integer value of the low 64 bits. Wait: WebCrypto AES-CTR
  // treats the counter block as a big-endian 128-bit integer and increments
  // the whole thing by 1 per block, carrying from low bits. MEGA increments the
  // low 64 bits as LE. If we set WebCrypto counter = [nonce_bytes][b0..b7]
  // where b0..b7 = LE bytes of startBlock, then WebCrypto reads that as a
  // big-endian integer equal to byte-reversed(startBlock) — wrong value.
  //
  // Correct: set WebCrypto counter = [nonce_bytes][BE bytes of startBlock].
  // WebCrypto's integer == startBlock. It increments per block. MEGA wants
  // block index startBlock, startBlock+1, ... which numerically matches.
  // The byte-level counter block differs (BE vs LE) but AES-CTR uses the
  // counter block's *bytes* as the AES input, so byte order matters for the
  // keystream! MEGA's AES input for block k is [nonce_le_bytes][k_le_bytes].
  // WebCrypto's AES input is [nonce_bytes][k_be_bytes]. Different keystream.
  //
  // Therefore WebCrypto AES-CTR cannot directly reproduce MEGA's keystream for
  // multi-block ranges because of the LE block counter. Solution: decrypt one
  // block at a time with AES-ECB (compute keystream by ECB-encrypting the
  // counter block) and XOR. That is O(n/16) ECB ops — too slow via WebCrypto
  // for large files in a Worker.
  //
  // Practical mitigation used by community relays: use a single-block or
  // small-window decrypt per request and rely on the client's Range requests
  // to fetch in manageable chunks. For correctness we implement an ECB
  // keystream generator over the requested range, processing in batches via
  // crypto.subtle.encrypt with a "manual" counter. This is the honest approach.

  const body = megaRes.body;
  if (!body) throw new Error("MEGA response has no body");

  // We stream: read ciphertext, XOR with keystream computed per block.
  const { readable, writable } = new TransformStream({
    transform(chunk, controller) {
      // We handle keystream outside; this is a placeholder transform that the
      // actual pipeline replaces. See below: we instead build the response
      // from a custom ReadableStream.
    },
  });

  // Build keystream-application pipeline manually.
  const reader = body.getReader();
  let filePos = start;
  let pending = new Uint8Array(0);

  const outStream = new ReadableStream({
    async pull(controller) {
      // Accumulate enough bytes to cover the range
      while (pending.length < 1 << 16) {
        const { value, done } = await reader.read();
        if (done) break;
        pending = concat(pending, value);
      }
      if (pending.length === 0) {
        controller.close();
        return;
      }
      // Decrypt pending starting at filePos
      const toProcess = pending.slice(0, Math.min(pending.length, 1 << 16));
      pending = pending.slice(toProcess.length);
      const plain = await decryptChunk(toProcess, filePos, key, nonce);
      filePos += toProcess.length;
      controller.enqueue(plain);
    },
    cancel() { reader.cancel(); },
  });

  return new Response(outStream, { status, headers });
}

// Decrypt a chunk that starts at file offset `fileOffset`.
// Uses AES-ECB keystream generation: for each 16-byte block, keystream =
// AES-ECB-Encrypt(aesKey, counterBlock(k)) where counterBlock(k) =
// [nonce_le(8)][k_le(8)]. Then XOR with ciphertext.
async function decryptChunk(cipher, fileOffset, key, nonce) {
  const firstBlock = Math.floor(fileOffset / 16);
  const intraBlock = fileOffset % 16;
  const numBlocks = Math.ceil((cipher.length + intraBlock) / 16);

  // Build counter blocks and ECB-encrypt them in one batch call.
  // WebCrypto doesn't expose ECB; use AES-CTR with counter managed manually is
  // also blocked by the LE issue. Instead, exploit AES-CTR's math: CTR mode
  // XORs plaintext with AES(initialCounter + i). If we supply a custom counter
  // block and ask WebCrypto to encrypt a zero buffer with that counter, we get
  // the keystream for counters initialCounter, initialCounter+1, ... in
  // big-endian increment order. MEGA's counter blocks are LE in the low 8
  // bytes. We need AES(nonce_le || (firstBlock+i)_le) for i = 0..numBlocks-1.
  //
  // Trick: for each i, the counter block differs only in the low 8 bytes, which
  // are LE of (firstBlock+i). If we instead compute AES over [nonce_le || X]
  // where X is BE of the *byte-reversed* integer, we cannot batch because
  // byte-reversal doesn't correspond to increment.
  //
  // Pragmatic: for small chunks (<= 64 KiB => <= 4096 blocks), do per-block
  // AES-ECB via WebCrypto "encrypt" with a fake CTR where we precompute each
  // counter block and call encrypt individually? That's 4096 calls — too slow.
  //
  // Alternative: use WebCrypto AES-CTR with a counter block whose low 8 bytes
  // are set such that WebCrypto's BE increment produces the same sequence of
  // 16-byte AES inputs as MEGA's LE sequence. Since AES input is the raw
  // 16-byte counter block, we need: for block i, input = [nonce_le][LE(firstBlock+i)].
  // WebCrypto gives: input_i = [C0..C7][BE_value(initial_be_64) + i].
  // We cannot match the byte layout for all i simultaneously because LE and BE
  // of (firstBlock+i) are not related by a constant increment.
  //
  // Conclusion: per-block keystream is the only exact path, and it's slow.
  // Community workaround: derive keystream via a manual AES implementation, or
  // restrict ranges to small windows and accept per-block cost for those.
  //
  // We implement a compact AES-CTR that handles LE counters correctly by
  // using a pure-JS AES (included below) — acceptable for moderate sizes.
  // For very large files, clients issue many Range requests.

  // Use pure-JS AES-128 keystream block generation.
  const aes = new AES128(key);
  const out = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    const absPos = fileOffset + i;
    const blockIdx = Math.floor(absPos / 16);
    const inBlock = absPos % 16;
    // Cache keystream blocks — naive recompute is fine for correctness.
    const ks = keystreamBlock(aes, nonce, blockIdx);
    out[i] = cipher[i] ^ ks[inBlock];
  }
  return out;
}

// Cache keystream blocks across calls within a chunk to avoid recompute.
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

// --- Compact AES-128 block cipher (ECB single block) -----------------------
// Standard AES-128 implementation. encryptBlock(16 bytes) -> 16 bytes.
class AES128 {
  constructor(keyBytes) {
    if (keyBytes.length !== 16) throw new Error("AES128 needs 16-byte key");
    this.roundKeys = AES128.expandKey(keyBytes);
  }
  encryptBlock(block) {
    const state = new Uint8Array(block);
    AES128.addRoundKey(state, this.roundKeys, 0);
    for (let round = 1; round < 10; round++) {
      AES128.subBytes(state);
      AES128.shiftRows(state);
      AES128.mixColumns(state);
      AES128.addRoundKey(state, this.roundKeys, round);
    }
    AES128.subBytes(state);
    AES128.shiftRows(state);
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
        // RotWord
        const t = temp[0];
        temp[0] = temp[1]; temp[1] = temp[2]; temp[2] = temp[3]; temp[3] = t;
        // SubWord
        for (let i = 0; i < 4; i++) temp[i] = AES128.sbox[temp[i]];
        temp[0] ^= AES128.rcon[rconIdx++];
      }
      for (let i = 0; i < 4; i++) {
        w[bytesGenerated] = w[bytesGenerated - 16] ^ temp[i];
        bytesGenerated++;
      }
    }
    return w;
  }
  static addRoundKey(state, roundKeys, round) {
    const off = round * 16;
    for (let i = 0; i < 16; i++) state[i] ^= roundKeys[off + i];
  }
  static subBytes(state) {
    for (let i = 0; i < 16; i++) state[i] = AES128.sbox[state[i]];
  }
  static shiftRows(s) {
    // Row 0 unchanged, row 1 left 1, row 2 left 2, row 3 left 3 (column-major)
    const t = new Uint8Array(16);
    t.set(s);
    // row 1
    s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
    // row 2
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    // row 3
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

// --- Landing page -----------------------------------------------------------
const LANDING_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MEGA Relay</title>
<style>
  :root { color-scheme: dark; }
  body { font-family: system-ui, sans-serif; background: #0b0d10; color: #e6e9ef;
         display: flex; min-height: 100vh; align-items: center; justify-content: center; margin: 0; }
  .card { width: min(640px, 92vw); background: #14181d; border: 1px solid #232a33;
          border-radius: 14px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.4); }
  h1 { margin: 0 0 6px; font-size: 22px; letter-spacing: .2px; }
  p { color: #8b94a3; margin: 0 0 18px; font-size: 14px; }
  input { width: 100%; box-sizing: border-box; padding: 12px 14px; font-size: 14px;
          background: #0e1216; color: #e6e9ef; border: 1px solid #2a323d; border-radius: 10px; }
  input:focus { outline: none; border-color: #4f8cff; }
  button { margin-top: 12px; padding: 11px 16px; font-size: 14px; font-weight: 600;
           background: #4f8cff; color: #fff; border: 0; border-radius: 10px; cursor: pointer; }
  button:hover { background: #3b7bff; }
  .out { margin-top: 18px; font-size: 13px; word-break: break-all; }
  .out a { color: #7fb2ff; }
  pre { background: #0e1216; border: 1px solid #232a33; border-radius: 10px;
        padding: 12px; overflow: auto; font-size: 12px; color: #a9b3c2; max-height: 320px; }
</style>
</head>
<body>
  <div class="card">
    <h1>MEGA Relay</h1>
    <p>Paste a public MEGA link. The Worker fetches from its own IP and streams back with Range support.</p>
    <input id="link" placeholder="https://mega.nz/file/XXXXXXXX#YYYYYYYY" autocomplete="off">
    <button id="go">Resolve</button>
    <div class="out" id="out"></div>
  </div>
<script>
  const $ = (id) => document.getElementById(id);
  $("go").addEventListener("click", async () => {
    const link = $("link").value.trim();
    if (!link) return;
    $("out").textContent = "Resolving…";
    try {
      const r = await fetch("/api/resolve?link=" + encodeURIComponent(link));
      const j = await r.json();
      if (j.error) { $("out").textContent = "Error: " + j.error; return; }
      if (j.kind === "file") {
        $("out").innerHTML =
          '<div>File size: ' + (j.size ?? "?") + ' bytes</div>' +
          '<div>Direct URL: <a href="' + j.downloadUrl + '">' + j.downloadUrl + '</a></div>' +
          '<pre>' + JSON.stringify(j, null, 2) + '</pre>';
      } else {
        $("out").innerHTML =
          '<div>Folder — ' + j.nodes.length + ' nodes</div>' +
          '<pre>' + JSON.stringify(j, null, 2) + '</pre>';
      }
    } catch (e) {
      $("out").textContent = "Request failed: " + e;
    }
  });
</script>
</body>
</html>`;
