import { tg } from "./state.js";

export function base64UrlToUint8Array(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const binStr = atob(b64);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    bytes[i] = binStr.charCodeAt(i);
  }
  return bytes;
}

export function uint8ArrayToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function hexToBytes(hexStr) {
  const s = String(hexStr || "").trim();
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function constantTimeEqualHex(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  let diff = sa.length ^ sb.length;
  const maxLen = Math.max(sa.length, sb.length);
  for (let i = 0; i < maxLen; i++) {
    const ca = i < sa.length ? sa.charCodeAt(i) : 0;
    const cb = i < sb.length ? sb.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

export async function decompressGzipBytes(compressedBytes, maxBytes = 262144) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("gzip");
    const writer = ds.writable.getWriter();
    writer.write(compressedBytes).catch(() => {});
    writer.close().catch(() => {});
    const reader = ds.readable.getReader();
    const chunks = [];
    let totalBytes = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          try {
            await reader.cancel();
          } catch (_) {}
          throw new Error("Превышен допустимый размер ответа");
        }
        chunks.push(value);
      }
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder("utf-8").decode(merged);
  }
  throw new Error("Ваш браузер не поддерживает распаковку gzip (DecompressionStream)");
}

export async function decodeStateToken(token) {
  if (!token) return null;
  if (token.startsWith("j.")) {
    const bytes = base64UrlToUint8Array(token.slice(2));
    const text = new TextDecoder("utf-8").decode(bytes);
    return JSON.parse(text);
  }
  if (token.startsWith("z.")) {
    const compressed = base64UrlToUint8Array(token.slice(2));
    const text = await decompressGzipBytes(compressed);
    return JSON.parse(text);
  }
  return null;
}

export function extractHashStateToken() {
  if (typeof window !== "undefined" && window.__TMA_BOOTSTRAP_STATE__) {
    return String(window.__TMA_BOOTSTRAP_STATE__);
  }

  const rawHash = window.location.hash.replace(/^#/, "");
  if (!rawHash) return null;
  const segments = rawHash.split("#").filter(Boolean);
  for (const seg of segments) {
    const params = new URLSearchParams(seg);
    const hState = params.get("state");
    if (hState) {
      return hState.split("#")[0];
    }
  }
  return null;
}

export function resolveTelegramContext() {
  let user = tg && tg.initDataUnsafe && tg.initDataUnsafe.user ? tg.initDataUnsafe.user : null;
  let platform = tg && tg.platform ? tg.platform : "unknown";

  if (!user && window.location.hash.includes("tgWebAppData=")) {
    const segments = window.location.hash.split("#").filter(Boolean);
    for (const seg of segments) {
      const p = new URLSearchParams(seg);
      if (p.get("tgWebAppPlatform") && platform === "unknown") {
        platform = p.get("tgWebAppPlatform");
      }
      const rawWebAppData = p.get("tgWebAppData");
      if (rawWebAppData) {
        const innerParams = new URLSearchParams(rawWebAppData);
        const userJson = innerParams.get("user");
        if (userJson) {
          try {
            user = JSON.parse(userJson);
          } catch (_) {}
        }
      }
    }
  }

  const isInsideTelegram = Boolean(
    (user && user.id) || (platform && platform !== "unknown")
  );
  return { user, platform, isInsideTelegram };
}

export function detectInitialApp() {
  const validTabs = ["home", "network", "dtek", "admin"];
  const normalizeTab = (t) => (t === "unifi" ? "network" : t);

  const path = normalizeTab(window.location.pathname.replace(/^\/+|\/+$/g, ""));
  if (validTabs.includes(path)) {
    return path;
  }

  const params = new URLSearchParams(window.location.search);
  const qApp = normalizeTab(params.get("app") || params.get("mode") || params.get("tab"));
  if (validTabs.includes(qApp)) {
    return qApp;
  }

  // Handle multi-segment hashes (#app=network#tgWebAppData=...) cleanly
  const firstHashSeg = window.location.hash.replace(/^#/, "").split("#")[0];
  const hashParams = new URLSearchParams(firstHashSeg);
  const hApp = normalizeTab(hashParams.get("app"));
  if (validTabs.includes(hApp)) {
    return hApp;
  }

  const startParam = normalizeTab(tg && tg.initDataUnsafe && tg.initDataUnsafe.start_param);
  if (validTabs.includes(startParam)) {
    return startParam;
  }
  return "home";
}

export async function sha256Bytes(uint8Arr) {
  const hashBuf = await crypto.subtle.digest("SHA-256", uint8Arr);
  return new Uint8Array(hashBuf);
}

export async function hmacSha256Bytes(keyStr, dataBytes) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(keyStr),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", cryptoKey, dataBytes);
  return new Uint8Array(sigBuf);
}

export function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function xorKeystream(dataBytes, keyStr, nonceStr) {
  const out = new Uint8Array(dataBytes.length);
  const blockCount = Math.ceil(dataBytes.length / 32);
  const enc = new TextEncoder();
  for (let i = 0; i < blockCount; i++) {
    const seed = enc.encode(`${keyStr}:${nonceStr}:${i}`);
    const ks = await sha256Bytes(seed);
    const start = i * 32;
    const end = Math.min(start + 32, dataBytes.length);
    for (let j = start; j < end; j++) {
      out[j] = dataBytes[j] ^ ks[j - start];
    }
  }
  return out;
}

export async function encryptLegacyRpcPacket(innerText, keyStr) {
  const rand = new Uint8Array(8);
  crypto.getRandomValues(rand);
  const nonceStr = bytesToHex(rand);
  const enc = new TextEncoder();
  const plainBytes = enc.encode(innerText);
  const cipherBytes = await xorKeystream(plainBytes, keyStr, nonceStr);
  const prefixBytes = enc.encode(`${keyStr}:${nonceStr}:mac:`);
  const macInput = new Uint8Array(prefixBytes.length + cipherBytes.length);
  macInput.set(prefixBytes, 0);
  macInput.set(cipherBytes, prefixBytes.length);
  const macHash = await sha256Bytes(macInput);
  const macHex = bytesToHex(macHash).slice(0, 24);
  return `e1.${nonceStr}.${macHex}.${uint8ArrayToBase64Url(cipherBytes)}`;
}

export async function encryptRpcPacket(innerText, keyStr, uid) {
  const cleanUid = Math.trunc(Number(uid));
  if (!Number.isFinite(cleanUid) || cleanUid <= 0) {
    throw new Error("Missing RPC user ID");
  }
  const rand = new Uint8Array(8);
  crypto.getRandomValues(rand);
  const nonceStr = bytesToHex(rand);
  const enc = new TextEncoder();
  const plainBytes = enc.encode(innerText);
  const cipherBytes = await xorKeystream(plainBytes, keyStr, nonceStr);
  const prefixBytes = enc.encode(`${keyStr}:${cleanUid}:${nonceStr}:mac:`);
  const macInput = new Uint8Array(prefixBytes.length + cipherBytes.length);
  macInput.set(prefixBytes, 0);
  macInput.set(cipherBytes, prefixBytes.length);
  const macBytes = await hmacSha256Bytes(keyStr, macInput);
  const macHex = bytesToHex(macBytes).slice(0, 32);
  return `u2.${cleanUid}.${nonceStr}.${macHex}.${uint8ArrayToBase64Url(cipherBytes)}`;
}

export async function encryptRpcPacketAead(innerText, keyStr, uid) {
  const cleanUid = Math.trunc(Number(uid));
  if (!Number.isFinite(cleanUid) || cleanUid <= 0) {
    throw new Error("Missing RPC user ID");
  }
  if (!/^[0-9a-fA-F]{64}$/.test(String(keyStr || ""))) {
    throw new Error("Invalid AES-256 key");
  }
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ivHex = bytesToHex(iv);
  const enc = new TextEncoder();
  const aad = enc.encode(`u3:${cleanUid}:${ivHex}`);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    hexToBytes(keyStr),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    cryptoKey,
    enc.encode(innerText)
  );
  return `u3.${cleanUid}.${ivHex}.${uint8ArrayToBase64Url(new Uint8Array(ctBuf))}`;
}

export async function decodeRpcReplyPacket(packet, keyStr) {
  try {
    const parts = String(packet || "").trim().split(".");
    if (parts[0] === "e3") {
      if (parts.length !== 3 || !/^[0-9a-fA-F]{24}$/.test(parts[1])) return null;
      if (!/^[0-9a-fA-F]{64}$/.test(String(keyStr || ""))) return null;
      const [, ivHex, b64Cipher] = parts;
      const iv = hexToBytes(ivHex);
      const ct = base64UrlToUint8Array(b64Cipher);
      const enc = new TextEncoder();
      const aad = enc.encode(`e3:${ivHex}`);
      const cryptoKey = await crypto.subtle.importKey(
        "raw",
        hexToBytes(keyStr),
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );
      const plainBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        cryptoKey,
        ct
      );
      const plainBytes = new Uint8Array(plainBuf);
      const isGzip = plainBytes.length >= 2 && plainBytes[0] === 0x1f && plainBytes[1] === 0x8b;
      const jsonText = isGzip
        ? await decompressGzipBytes(plainBytes)
        : new TextDecoder("utf-8").decode(plainBytes);
      return JSON.parse(jsonText);
    }

    if (parts.length !== 4 || (parts[0] !== "e1" && parts[0] !== "e2")) return null;
    const [ver, nonceStr, macHex, b64Cipher] = parts;
    const cipherBytes = base64UrlToUint8Array(b64Cipher);
    const enc = new TextEncoder();
    const prefixBytes = enc.encode(`${keyStr}:${nonceStr}:mac:`);
    const macInput = new Uint8Array(prefixBytes.length + cipherBytes.length);
    macInput.set(prefixBytes, 0);
    macInput.set(cipherBytes, prefixBytes.length);
    const macHash = await sha256Bytes(macInput);
    const expectedMac = bytesToHex(macHash).slice(0, 24);
    if (!constantTimeEqualHex(macHex.toLowerCase(), expectedMac)) return null;
    const plainBytes = await xorKeystream(cipherBytes, keyStr, nonceStr);
    if (ver === "e2") {
      const isGzip = plainBytes.length >= 2 && plainBytes[0] === 0x1f && plainBytes[1] === 0x8b;
      const jsonText = isGzip
        ? await decompressGzipBytes(plainBytes)
        : new TextDecoder("utf-8").decode(plainBytes);
      return JSON.parse(jsonText);
    }
    const innerToken = new TextDecoder("utf-8").decode(plainBytes);
    return await decodeStateToken(innerToken);
  } catch (_) {
    return null;
  }
}
