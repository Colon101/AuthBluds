import { SECURITY_LIMITS } from "./limits.js";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOOKUP = new Map([...BASE32_ALPHABET].map((c, i) => [c, i]));
const KEY_CACHE = new Map();

function hashName(algorithm) {
  const normalized = String(algorithm || "SHA1").toUpperCase();
  if (normalized === "SHA256") return "SHA-256";
  if (normalized === "SHA512") return "SHA-512";
  return "SHA-1";
}

export function normalizeBase32(secret) {
  if (!secret) return "";
  return String(secret).toUpperCase().replace(/[^A-Z2-7]/g, "");
}

export function base32ToBytes(secret) {
  const clean = normalizeBase32(secret);
  if (!clean) {
    throw new Error("Secret is empty.");
  }

  let bits = 0;
  let value = 0;
  const out = [];

  for (const char of clean) {
    const idx = BASE32_LOOKUP.get(char);
    if (idx === undefined) {
      throw new Error("Invalid Base32 secret.");
    }

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(out);
}

export function bytesToBase32(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

function formatCode(code) {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function counterToBytes(counter) {
  let n = BigInt(counter);
  if (n < 0n) n = 0n;
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

async function getCryptoKey(secret, algorithm) {
  const normalized = normalizeBase32(secret);
  const cacheKey = `${algorithm}:${normalized}`;

  if (KEY_CACHE.has(cacheKey)) {
    return KEY_CACHE.get(cacheKey);
  }

  if (KEY_CACHE.size >= SECURITY_LIMITS.maxCachedKeys) {
    KEY_CACHE.delete(KEY_CACHE.keys().next().value);
  }

  const bytes = base32ToBytes(normalized);
  const promise = crypto.subtle.importKey(
    "raw",
    bytes,
    {
      name: "HMAC",
      hash: hashName(algorithm)
    },
    false,
    ["sign"]
  );

  KEY_CACHE.set(cacheKey, promise);
  promise.catch(() => KEY_CACHE.delete(cacheKey));
  return promise;
}

async function hotpCode(secret, algorithm, digits, counter) {
  const key = await getCryptoKey(secret, algorithm);
  const msg = counterToBytes(counter);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));

  const offset = digest[digest.length - 1] & 0x0f;
  const binCode =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const modulo = 10 ** Number(digits || 6);
  const code = String(binCode % modulo).padStart(Number(digits || 6), "0");

  return formatCode(code);
}

export function secondsRemaining(period = 30, now = Date.now()) {
  const p = Math.max(5, Number(period || 30));
  const total = Math.floor(now / 1000);
  const elapsed = total % p;
  return p - elapsed;
}

export async function generateHotpSnapshot(entry) {
  const counter = Number(entry.counter ?? 0);
  if (!Number.isSafeInteger(counter) || counter < 0) {
    throw new Error("HOTP counter must be a safe nonnegative integer.");
  }
  const code = await hotpCode(entry.secret, entry.algorithm, entry.digits, counter);
  return {
    code,
    counter
  };
}

export async function generateTotpSnapshot(entry, now = Date.now()) {
  const period = Number(entry.period ?? 30);
  if (!Number.isSafeInteger(period) || period < SECURITY_LIMITS.minPeriod || period > SECURITY_LIMITS.maxPeriod) {
    throw new Error("TOTP period is outside the supported range.");
  }
  const counter = Math.floor(now / 1000 / period);
  const remaining = secondsRemaining(period, now);

  const [current, next] = await Promise.all([
    hotpCode(entry.secret, entry.algorithm, entry.digits, counter),
    hotpCode(entry.secret, entry.algorithm, entry.digits, counter + 1)
  ]);

  return {
    code: current,
    nextCode: next,
    counter,
    remaining,
    period
  };
}

export function revealSecret(secret, hide = true) {
  const clean = normalizeBase32(secret);
  if (!clean) return "";
  if (!hide) return clean;
  if (clean.length <= 4) return "*".repeat(clean.length);
  return `${clean.slice(0, 2)}${"*".repeat(clean.length - 4)}${clean.slice(-2)}`;
}
