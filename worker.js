// MEGA Folder Browser & Relay — Cloudflare Workers (ES modules)
// Single-file, no build step. Streams files and ZIPs.

// ============================================================================
// CONSTANTS
// ============================================================================
const MEGA_API = "https://g.api.mega.co.nz/cs";
const VIDEO_EXT = new Set(["mp4","mkv","avi","mov","wmv","flv","webm","m4v","ts","3gp"]);
const PIC_EXT = new Set(["jpg","jpeg","png","gif","webp","bmp","tiff","heic","raw"]);
const MAX_FILES = 5000;

// ============================================================================
// UTILITIES
// ============================================================================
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
function u32be(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
function u64le(n) {
  const lo = Number(n & 0xffffffffn);
  const hi = Number((n >> 32n) & 0xffffffffn);
  return concat(u32le(lo), u32le(hi));
}
function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
function extOf(name) {
  const i = name.lastIndexOf(".");
  if (i < 0) return "";
  return name.slice(i + 1).toLowerCase();
}
function sanitizeName(name) {
  return String(name || "file").replace(/[\/\\:*?"<>|]/g, "_").slice(0, 200);
}

// ============================================================================
// AES-CBC (WebCrypto) & AES-CTR (pure JS, LE counter)
// ============================================================================
async function aesCbcDecrypt(keyBytes, data) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["decrypt"]);
  const out = await crypto.subtle.decrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, data);
  return new Uint8Array(out);
}

// Compact AES-128 block encryption for CTR keystream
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
        const t = temp[0];
        temp[0] = temp[1]; temp[1] = temp[2]; temp[2] = temp[3]; temp[3] = t;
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
    const t = new Uint8Array(16);
    t.set(s);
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
function decryptBytesCTR(cipher, fileOffset, aesKey, nonce) {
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

// ============================================================================
// MEGA KEY & LINK PARSING
// ============================================================================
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

// MEGA public folder key is base64url of 32 bytes:
//   bytes 0..16  = AES key
//   bytes 16..24 = nonce (unused for folder)
//   bytes 24..32 = MAC
// For file links, same 32-byte structure.
function decodeKeyBytes(keyStr) {
  return megaB64ToBytes(keyStr);
}

// MEGA's "unfold" key operation for folder-shared keys.
// When a key is shared via public link, MEGA XORs 32-bit word pairs:
//   p1 ^ p3, p2 ^ p4  (each 4 bytes, little-endian)
// This is applied to the 32-byte key to derive the "unfolded" key.
// Best-effort per MEGA SDK: aes_key_unfold().
function unfoldKey(keyBytes) {
  if (keyBytes.length !== 32) return keyBytes;
  const out = new Uint8Array(32);
  const dv = new DataView(keyBytes.buffer, keyBytes.byteOffset, 32);
  const w0 = dv.getUint32(0, true);
  const w1 = dv.getUint32(4, true);
  const w2 = dv.getUint32(8, true);
  const w3 = dv.getUint32(12, true);
  const w4 = dv.getUint32(16, true);
  const w5 = dv.getUint32(20, true);
  const w6 = dv.getUint32(24, true);
  const w7 = dv.getUint32(28, true);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, w0 ^ w4, true);
  odv.setUint32(4, w1 ^ w5, true);
  odv.setUint32(8, w2 ^ w6, true);
  odv.setUint32(12, w3 ^ w7, true);
  odv.setUint32(16, w4, true);
  odv.setUint32(20, w5, true);
  odv.setUint32(24, w6, true);
  odv.setUint32(28, w7, true);
  return out;
}

// ============================================================================
// MEGA API CALLS
// ============================================================================
async function megaApi(body) {
  const res = await fetch(`${MEGA_API}?id=0`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
      "Referer": "https://mega.nz/",
      "Origin": "https://mega.nz",
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error("MEGA API HTTP " + res.status);
  const text = await res.text();
  const clean = text.replace(/^\)\]\}'/, "");
  return JSON.parse(clean);
}

async function fetchFolderNodes(handle) {
  // Public folder: a=f, c=1, ca=1, r=1, n=handle. ca=1 returns nodes with
  // attributes; r=1 returns the whole tree. The n param is the folder handle.
  const r = await megaApi([{ a: "f", c: 1, ca: 1, r: 1, n: handle }]);
  const info = r[0];
  if (info && info.e !== undefined && info.e !== 0) {
    throw new Error("MEGA folder error: " + info.e);
  }
  if (!info || !Array.isArray(info.f)) {
    throw new Error("MEGA folder response has no nodes: " + JSON.stringify(info).slice(0, 200));
  }
  return info;
}

async function fetchFileDownloadUrl(handle) {
  const r = await megaApi([{ a: "g", p: handle }]);
  const info = r[0];
  if (info && info.e !== undefined && info.e !== 0) {
    throw new Error("MEGA file error: " + info.e);
  }
  if (!info || !info.g) throw new Error("MEGA file has no download URL");
  return info; // { g: url, s: size, at: attr, ... }
}

// ============================================================================
// NODE KEY & ATTR DECRYPTION
// ============================================================================
// Node key field `k` = "<handle>:<base64key>"
// The base64key is AES-CBC encrypted (zero IV) with the parent folder's
// AES key (first 16 bytes). Decrypted result is the node's 32-byte key
// (16 aes + 8 nonce + 8 mac) for files, or 16/32-byte key for subfolders.
async function decryptNodeKey(nodeK, parentKeyBytes) {
  if (!nodeK) return null;
  const idx = nodeK.indexOf(":");
  const keyB64 = idx >= 0 ? nodeK.slice(idx + 1) : nodeK;
  let raw;
  try { raw = megaB64ToBytes(keyB64); } catch { return null; }
  if (raw.length === 0) return null;
  try {
    const dec = await aesCbcDecrypt(parentKeyBytes.slice(0, 16), raw);
    if (dec.length >= 16) {
      // For files, decrypted key is 32 bytes. For folders, 16 or 32.
      return dec;
    }
  } catch { /* fall through */ }
  if (raw.length >= 16 && raw.length <= 32) return raw;
  return null;
}

// Attribute blob `a` is base64 of AES-CBC (zero IV) encrypted "MEGA" + JSON.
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

// ============================================================================
// FOLDER TREE RESOLUTION
// ============================================================================
async function scanFolder(folderHandle, rootKeyBytes) {
  const info = await fetchFolderNodes(folderHandle);
  const nodes = info.f || [];

  // Build parent -> children map
  const childrenMap = new Map();
  for (const n of nodes) {
    const p = n.p || "";
    if (!childrenMap.has(p)) childrenMap.set(p, []);
    childrenMap.get(p).push(n);
  }

  // Root nodes: parent == folderHandle, or nodes whose parent isn't in the set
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
        // file
        const keyStr = nodeKey ? bytesToMegaB64(nodeKey) : "";
        const fname = name || (n.h + ".bin");
        const ext = extOf(fname);
        let group = "other";
        if (VIDEO_EXT.has(ext)) group = "video";
        else if (PIC_EXT.has(ext)) group = "pic";
        files.push({
          handle: n.h,
          name: fname,
          path: pathPrefix ? `${pathPrefix}/${fname}` : fname,
          size: n.s || 0,
          key: keyStr,
          ext,
          group,
          downloadUrl: `/api/file?h=${encodeURIComponent(n.h)}&k=${encodeURIComponent(keyStr)}&n=${encodeURIComponent(fname)}`,
        });
      } else if (n.t === 1 || n.t === 2) {
        // folder
        const subKey = nodeKey || parentKey;
        const subChildren = childrenMap.get(n.h) || [];
        await walk(subChildren, subKey, pathPrefix ? `${pathPrefix}/${sanitizeName(name)}` : sanitizeName(name));
      }
    }
  }
  await walk(rootNodes, rootKeyBytes, "");

  return {
    folderHandle,
    totalNodes: nodes.length,
    files,
  };
}

// ============================================================================
// STREAMING FILE DOWNLOAD WITH RANGE
// ============================================================================
async function streamFile(request, handle, keyStr, filename) {
  const info = await fetchFileDownloadUrl(handle);
  const keyBytes = decodeKeyBytes(keyStr);
  const aesKey = keyBytes.slice(0, 16);
  const nonce = keyBytes.length >= 24 ? keyBytes.slice(16, 24) : new Uint8Array(8);

  const total = info.s;
  let start = 0, end = total - 1, status = 200;
  const headers = new Headers();
  headers.set("Content-Type", "application/octet-stream");
  headers.set("Accept-Ranges", "bytes");
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Content-Disposition", `attachment; filename="${sanitizeName(filename || handle)}"`);

  const rangeHeader = request.headers.get("Range");
  if (rangeHeader) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
    if (m) {
      if (m[1] === "" && m[2] !== "") {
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
        return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${total}` } });
      }
      status = 206;
      headers.set("Content-Range", `bytes ${start}-${end}/${total}`);
    }
  }
  headers.set("Content-Length", String(end - start + 1));

  const megaRes = await fetch(info.g, { headers: { Range: `bytes=${start}-${end}` } });
  if (!megaRes.ok && megaRes.status !== 206) {
    throw new Error(`MEGA download failed: ${megaRes.status}`);
  }
  if (!megaRes.body) throw new Error("MEGA response has no body");

  const reader = megaRes.body.getReader();
  let filePos = start;
  let pending = new Uint8Array(0);

  const outStream = new ReadableStream({
    async pull(controller) {
      while (pending.length < (1 << 16)) {
        const { value, done } = await reader.read();
        if (done) break;
        pending = concat(pending, value);
      }
      if (pending.length === 0) { controller.close(); return; }
      const toProcess = pending.slice(0, Math.min(pending.length, 1 << 16));
      pending = pending.slice(toProcess.length);
      const plain = decryptBytesCTR(toProcess, filePos, aesKey, nonce);
      filePos += toProcess.length;
      controller.enqueue(plain);
    },
    cancel() { reader.cancel(); },
  });

  return new Response(outStream, { status, headers });
}

// ============================================================================
// STREAMING ZIP WRITER (store method, data descriptors)
// ============================================================================
class CRC32 {
  constructor() {
    this.crc = 0xffffffff;
  }
  update(bytes) {
    let crc = this.crc;
    for (let i = 0; i < bytes.length; i++) {
      crc ^= bytes[i];
      for (let j = 0; j < 8; j++) {
        crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
      }
    }
    this.crc = crc;
    return this;
  }
  finalize() {
    return (this.crc ^ 0xffffffff) >>> 0;
  }
}

function dosDateTime(d) {
  const year = d.getFullYear();
  const month = d.getMonth() + 1;
  const day = d.getDate();
  const hours = d.getHours();
  const minutes = d.getMinutes();
  const seconds = d.getSeconds() >> 1;
  const dosTime = (hours << 11) | (minutes << 5) | seconds;
  const dosDate = ((year - 1980) << 9) | (month << 5) | day;
  return { dosTime, dosDate };
}

// Minimal streaming ZIP writer. Each entry is stored (no compression).
// Uses data descriptor (flag bit 3) so CRC/size can be written after data.
class ZipStreamWriter {
  constructor() {
    this.entries = []; // { name, crc, size, offset }
    this.offset = 0;
    this.controller = null;
    this.now = dosDateTime(new Date());
  }

  start(controller) {
    this.controller = controller;
  }

  _emit(bytes) {
    this.offset += bytes.length;
    this.controller.enqueue(bytes);
  }

  // Begin a file entry. Returns an object with { write(bytes), close() }.
  beginEntry(name) {
    const nameBytes = new TextEncoder().encode(name);
    const crc = new CRC32();
    let size = 0;
    const writer = this;
    const entry = {
      name,
      nameBytes,
      crc: 0,
      size: 0,
      offset: writer.offset,
    };

    // Local file header (with data descriptor flag bit 3 set)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const dv = new DataView(localHeader.buffer);
    dv.setUint32(0, 0x04034b50, true); // signature
    dv.setUint16(4, 20, true);          // version needed
    dv.setUint16(6, 0x0808, true);      // flags: bit 3 (data descriptor) + bit 11 (UTF-8)
    dv.setUint16(8, 0, true);           // compression: store
    dv.setUint16(10, writer.now.dosTime, true);
    dv.setUint16(12, writer.now.dosDate, true);
    dv.setUint32(14, 0, true);          // crc32 (0 for data descriptor)
    dv.setUint32(18, 0, true);          // compressed size (0)
    dv.setUint32(22, 0, true);          // uncompressed size (0)
    dv.setUint16(26, nameBytes.length, true);
    dv.setUint16(28, 0, true);          // extra length
    localHeader.set(nameBytes, 30);
    writer._emit(localHeader);

    const dataOffset = writer.offset;

    return {
      write: (bytes) => {
        if (bytes.length === 0) return;
        crc.update(bytes);
        size += bytes.length;
        writer._emit(bytes);
      },
      close: () => {
        const crcVal = crc.finalize();
        entry.crc = crcVal;
        entry.size = size;

        // Data descriptor (signature 0x08074b50 + crc + compSize + uncompSize)
        const dd = new Uint8Array(16);
        const ddv = new DataView(dd.buffer);
        ddv.setUint32(0, 0x08074b50, true);
        ddv.setUint32(4, crcVal, true);
        ddv.setUint32(8, size, true);
        ddv.setUint32(12, size, true);
        writer._emit(dd);

        entry.dataOffset = dataOffset;
        writer.entries.push(entry);
      },
    };
  }

  finish() {
    // Central directory
    const centralStart = this.offset;
    for (const e of this.entries) {
      const central = new Uint8Array(46 + e.nameBytes.length);
      const dv = new DataView(central.buffer);
      dv.setUint32(0, 0x02014b50, true);  // signature
      dv.setUint16(4, 20, true);          // version made by
      dv.setUint16(6, 20, true);          // version needed
      dv.setUint16(8, 0x0808, true);      // flags
      dv.setUint16(10, 0, true);          // compression
      dv.setUint16(12, this.now.dosTime, true);
      dv.setUint16(14, this.now.dosDate, true);
      dv.setUint32(16, e.crc, true);
      dv.setUint32(20, e.size, true);     // compressed
      dv.setUint32(24, e.size, true);     // uncompressed
      dv.setUint16(28, e.nameBytes.length, true);
      dv.setUint16(30, 0, true);          // extra
      dv.setUint16(32, 0, true);          // comment
      dv.setUint16(34, 0, true);          // disk number
      dv.setUint16(36, 0, true);          // internal attrs
      dv.setUint32(38, 0, true);          // external attrs
      dv.setUint32(42, e.offset, true);   // local header offset
      central.set(e.nameBytes, 46);
      this._emit(central);
    }
    const centralSize = this.offset - centralStart;
    const numEntries = this.entries.length;

    // End of central directory
    const eocd = new Uint8Array(22);
    const dv = new DataView(eocd.buffer);
    dv.setUint32(0, 0x06054b50, true);
    dv.setUint16(4, 0, true);
    dv.setUint16(6, 0, true);
    dv.setUint16(8, numEntries, true);
    dv.setUint16(10, numEntries, true);
    dv.setUint32(12, centralSize, true);
    dv.setUint32(16, centralStart, true);
    dv.setUint16(20, 0, true);
    this._emit(eocd);

    this.controller.close();
  }
}

// Stream a ZIP of multiple files (each fetched & decrypted from MEGA).
// This uses `ctx.waitUntil` semantics? No — it's a direct streaming response.
// CPU cost: pure-JS AES-CTR + CRC32. Keep file count/size modest on free tier.
async function streamZip(files) {
  const zip = new ZipStreamWriter();
  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    async start(controller) {
      zip.start(controller);
    },
    async pull(controller) {
      // The actual pumping is done in the background; we just wait.
      await new Promise(r => setTimeout(r, 50));
    },
  });

  // We drive the zip writer asynchronously, enqueuing chunks.
  const work = (async () => {
    try {
      // Wait for zip to be initialized
      await new Promise(r => setTimeout(r, 10));
      for (const f of files) {
        const info = await fetchFileDownloadUrl(f.handle);
        const keyBytes = decodeKeyBytes(f.key);
        const aesKey = keyBytes.slice(0, 16);
        const nonce = keyBytes.length >= 24 ? keyBytes.slice(16, 24) : new Uint8Array(8);
        const total = info.s || 0;
        const entry = zip.beginEntry(f.path || f.name);
        const megaRes = await fetch(info.g, { headers: { Range: `bytes=0-${total - 1}` } });
        if (!megaRes.body) { entry.close(); continue; }
        const reader = megaRes.body.getReader();
        let filePos = 0;
        let pending = new Uint8Array(0);
        while (true) {
          while (pending.length < (1 << 15)) {
            const { value, done } = await reader.read();
            if (done) break;
            pending = concat(pending, value);
          }
          if (pending.length === 0) break;
          const toProcess = pending.slice(0, Math.min(pending.length, 1 << 15));
          pending = pending.slice(toProcess.length);
          const plain = decryptBytesCTR(toProcess, filePos, aesKey, nonce);
          filePos += toProcess.length;
          entry.write(plain);
        }
        entry.close();
      }
      zip.finish();
    } catch (e) {
      // best-effort: close stream
      try { controller.close(); } catch { /* ignore */ }
      throw e;
    }
  })();

  // We need controller reference inside work. Rebuild:
  let ctrl = null;
  const stream2 = new ReadableStream({
    start(controller) {
      ctrl = controller;
      zip.start(controller);
    },
  });

  // Actually simpler: create stream with a custom source that pulls from
  // the work queue. Let's restructure.

  const chunks = [];
  let waiting = null;
  let done = false;

  // Override zip._emit to push to chunks queue
  const zip2 = new ZipStreamWriter();
  zip2.start({
    enqueue: (chunk) => {
      if (waiting) { const w = waiting; waiting = null; w(); }
      chunks.push(chunk);
    },
    close: () => { done = true; if (waiting) { const w = waiting; waiting = null; w(); } },
  });

  const work2 = (async () => {
    try {
      for (const f of files) {
        const info = await fetchFileDownloadUrl(f.handle);
        const keyBytes = decodeKeyBytes(f.key);
        const aesKey = keyBytes.slice(0, 16);
        const nonce = keyBytes.length >= 24 ? keyBytes.slice(16, 24) : new Uint8Array(8);
        const total = info.s || 0;
        const entry = zip2.beginEntry(f.path || f.name);
        const megaRes = await fetch(info.g, { headers: { Range: `bytes=0-${Math.max(0, total - 1)}` } });
        if (!megaRes.body) { entry.close(); continue; }
        const reader = megaRes.body.getReader();
        let filePos = 0;
        let pending = new Uint8Array(0);
        while (true) {
          while (pending.length < (1 << 15)) {
            const { value, done: rdone } = await reader.read();
            if (rdone) break;
            pending = concat(pending, value);
          }
          if (pending.length === 0) break;
          const toProcess = pending.slice(0, Math.min(pending.length, 1 << 15));
          pending = pending.slice(toProcess.length);
          const plain = decryptBytesCTR(toProcess, filePos, aesKey, nonce);
          filePos += toProcess.length;
          entry.write(plain);
        }
        entry.close();
      }
      zip2.finish();
    } catch (e) {
      done = true;
      if (waiting) { const w = waiting; waiting = null; w(); }
    }
  })();

  const stream3 = new ReadableStream({
    async pull(controller) {
      while (chunks.length === 0 && !done) {
        await new Promise(r => { waiting = r; });
      }
      if (chunks.length > 0) {
        controller.enqueue(chunks.shift());
      } else if (done) {
        controller.close();
      }
    },
  });

  return new Response(stream3, {
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="mega-folder.zip"`,
      "Access-Control-Allow-Origin": "*",
    },
  });
}

// ============================================================================
// LANDING PAGE
// ============================================================================
const LANDING_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MEGA Folder Browser</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b0d10; color: #e6e9ef; margin: 0; padding: 16px; }
  .card { max-width: 1000px; margin: 0 auto 16px; background: #14181d; border: 1px solid #232a33; border-radius: 14px; padding: 20px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  p { color: #8b94a3; margin: 0 0 16px; font-size: 14px; }
  input { width: 100%; padding: 12px 14px; font-size: 14px; background: #0e1216; color: #e6e9ef; border: 1px solid #2a323d; border-radius: 10px; }
  input:focus { outline: none; border-color: #4f8cff; }
  .btns { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  button { padding: 11px 16px; font-size: 14px; font-weight: 600; background: #4f8cff; color: #fff; border: 0; border-radius: 10px; cursor: pointer; }
  button:disabled { opacity: .5; cursor: not-allowed; }
  button.vid { background: #b26a00; }
  button.pic { background: #2e7d32; }
  button.all { background: #6a3fb2; }
  button.dl { background: #2e7d32; padding: 5px 10px; font-size: 12px; margin: 0; }
  .section { margin-top: 18px; }
  .section h2 { font-size: 15px; margin: 0 0 8px; color: #cfd6e0; border-bottom: 1px solid #1e242c; padding-bottom: 6px; }
  .row { display: flex; gap: 8px; align-items: center; padding: 8px 0; border-bottom: 1px solid #1a2028; }
  .row .name { flex: 1; font-size: 12px; word-break: break-all; color: #cfd6e0; }
  .row .size { color: #8b94a3; font-size: 11px; white-space: nowrap; }
  .empty { color: #6e7887; font-size: 12px; padding: 8px 0; }
  .status { color: #8b94a3; font-size: 13px; margin-top: 10px; }
  .err { color: #ff6b6b; font-size: 13px; margin-top: 10px; white-space: pre-wrap; }
  pre { background: #0e1216; border: 1px solid #232a33; border-radius: 10px; padding: 10px; overflow: auto; font-size: 11px; color: #a9b3c2; max-height: 240px; }
</style>
</head>
<body>
  <div class="card">
    <h1>MEGA Folder Browser</h1>
    <p>Paste a public MEGA folder or file link. Everything is decrypted in-Worker.</p>
    <input id="link" placeholder="https://mega.nz/folder/XXXXXXXX#YYYYYYYY">
    <div class="btns">
      <button id="scan">SCAN</button>
    </div>
    <div id="status"></div>
    <div id="result"></div>
  </div>
<script>
  const $ = (id) => document.getElementById(id);
  function fmt(n){ if(!n && n!==0) return "?"; const u=["B","KB","MB","GB","TB"]; let i=0; let x=n; while(x>=1024&&i<u.length-1){x/=1024;i++;} return x.toFixed(1)+" "+u[i]; }
  function esc(s){ return String(s).replace(/[&<>"']/g, c=>({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }

  let currentData = null;
  let currentUrl = null;

  function renderGroup(title, files, cls) {
    if (!files.length) return '<div class="section"><h2>'+title+' (0)</h2><div class="empty">none</div></div>';
    let h = '<div class="section"><h2>'+title+' ('+files.length+')</h2>';
    for (const f of files) {
      h += '<div class="row"><div class="name">'+esc(f.path||f.name)+'</div>'+
           '<div class="size">'+fmt(f.size)+'</div>'+
           '<a href="'+f.downloadUrl+'"><button class="dl">DOWNLOAD</button></a></div>';
    }
    h += '</div>';
    return h;
  }

  $("scan").addEventListener("click", async () => {
    const url = $("link").value.trim();
    if (!url) return;
    currentUrl = url;
    $("status").textContent = "Scanning folder…";
    $("result").innerHTML = "";
    $("scan").disabled = true;
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const j = await res.json();
      if (j.error) {
        $("status").textContent = "";
        $("result").innerHTML = '<div class="err">'+esc(j.error)+'</div>';
        return;
      }
      currentData = j;
      $("status").textContent = "Found " + j.files.length + " files (" + j.totalNodes + " nodes total)";
      const vids = j.files.filter(f => f.group === "video");
      const pics = j.files.filter(f => f.group === "pic");
      const others = j.files.filter(f => f.group === "other");
      let html = '<div class="btns">' +
        '<a href="/api/zip?url=' + encodeURIComponent(url) + '&type=all"><button class="all">DOWNLOAD FULL FOLDER (ZIP)</button></a>' +
        '<a href="/api/zip?url=' + encodeURIComponent(url) + '&type=video"><button class="vid">DOWNLOAD ALL VIDEOS (' + vids.length + ')</button></a>' +
        '<a href="/api/zip?url=' + encodeURIComponent(url) + '&type=pic"><button class="pic">DOWNLOAD ALL PICS (' + pics.length + ')</button></a>' +
        '</div>';
      html += renderGroup("VIDEOS", vids, "vid");
      html += renderGroup("PICS", pics, "pic");
      html += renderGroup("OTHER", others, "other");
      $("result").innerHTML = html;
    } catch (e) {
      $("status").textContent = "";
      $("result").innerHTML = '<div class="err">Request failed: '+esc(String(e))+'</div>';
    } finally {
      $("scan").disabled = false;
    }
  });
</script>
</body>
</html>`;

// ============================================================================
// ROUTING
// ============================================================================
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Landing page
    if (url.pathname === "/" || url.pathname === "") {
      return new Response(LANDING_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // POST /api/scan
    if (url.pathname === "/api/scan" && request.method === "POST") {
      try {
        const body = await request.json();
        const link = body.url;
        if (!link) return json({ error: "missing url" }, 400);
        const parsed = parseMegaLink(link);
        if (!parsed) return json({ error: "invalid MEGA link" }, 400);
        if (parsed.kind === "file") {
          // Single file: return as a one-file listing
          const info = await fetchFileDownloadUrl(parsed.id);
          const keyBytes = decodeKeyBytes(parsed.key);
          const name = info.at ? (await decryptAttr(info.at, keyBytes)) || parsed.id : parsed.id;
          const ext = extOf(name);
          let group = "other";
          if (VIDEO_EXT.has(ext)) group = "video";
          else if (PIC_EXT.has(ext)) group = "pic";
          return json({
            folderHandle: parsed.id,
            totalNodes: 1,
            files: [{
              handle: parsed.id,
              name,
              path: name,
              size: info.s || 0,
              key: parsed.key,
              ext,
              group,
              downloadUrl: `/api/file?h=${encodeURIComponent(parsed.id)}&k=${encodeURIComponent(parsed.key)}&n=${encodeURIComponent(name)}`,
            }],
          });
        }
        const rootKeyBytes = decodeKeyBytes(parsed.key);
        const result = await scanFolder(parsed.id, rootKeyBytes);
        return json({
          folderHandle: result.folderHandle,
          totalNodes: result.totalNodes,
          files: result.files,
        });
      } catch (e) {
        return json({ error: String(e.message || e) }, 500);
      }
    }

    // GET /api/file?h=...&k=...&n=...
    if (url.pathname === "/api/file") {
      const h = url.searchParams.get("h");
      const k = url.searchParams.get("k");
      const n = url.searchParams.get("n") || h;
      if (!h || !k) return json({ error: "missing h or k" }, 400);
      try {
        return await streamFile(request, h, k, n);
      } catch (e) {
        return new Response("File error: " + (e.message || e), { status: 502 });
      }
    }

    // GET /api/zip?url=...&type=all|video|pic
    if (url.pathname === "/api/zip") {
      const link = url.searchParams.get("url");
      const type = url.searchParams.get("type") || "all";
      if (!link) return json({ error: "missing url" }, 400);
      try {
        const parsed = parseMegaLink(link);
        if (!parsed) return json({ error: "invalid MEGA link" }, 400);
        if (parsed.kind !== "folder") return json({ error: "ZIP requires a folder link" }, 400);
        const rootKeyBytes = decodeKeyBytes(parsed.key);
        const result = await scanFolder(parsed.id, rootKeyBytes);
        let files = result.files;
        if (type === "video") files = files.filter(f => f.group === "video");
        else if (type === "pic") files = files.filter(f => f.group === "pic");
        if (files.length === 0) return json({ error: "no files match type " + type }, 404);
        return await streamZip(files);
      } catch (e) {
        return new Response("ZIP error: " + (e.message || e), { status: 502 });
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
