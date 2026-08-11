import { base32ToBytes, normalizeBase32 } from "./otp.js";
import { SECURITY_LIMITS } from "./limits.js";
import { normalizeHttpsHostname } from "./site.js";

const SUPPORTED_ALGORITHMS = new Set(["SHA1", "SHA256", "SHA512"]);
const SUPPORTED_DIGITS = new Set([6, 8]);
const SUPPORTED_TYPES = new Set(["totp", "hotp"]);

export function assertUtf8ByteLength(value, maximum, label) {
  const text = String(value ?? "");
  if (text.length > maximum || new TextEncoder().encode(text).length > maximum) {
    throw new Error(`${label} exceeds the ${maximum}-byte limit.`);
  }
  return text;
}

function boundedString(value, fallback, maximum, label, { required = false } = {}) {
  if (value === undefined || value === null || value === "") {
    value = fallback;
  }
  if (typeof value !== "string") {
    throw new Error(`${label} must be a string.`);
  }
  const result = assertUtf8ByteLength(value.trim(), maximum, label);
  if (required && !result) {
    throw new Error(`${label} is required.`);
  }
  return result;
}

function decimalNumber(value, fallback, label) {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value === "string" && !/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(value.trim())) {
    throw new Error(`${label} must be a decimal number.`);
  }
  const result = Number(value);
  if (!Number.isFinite(result)) {
    throw new Error(`${label} must be finite.`);
  }
  return result;
}

function boundedInteger(value, fallback, minimum, maximum, label) {
  const result = decimalNumber(value, fallback, label);
  if (!Number.isSafeInteger(result) || result < minimum || result > maximum) {
    throw new Error(`${label} must be an integer between ${minimum} and ${maximum}.`);
  }
  return result;
}

function normalizeSecret(value) {
  if (typeof value !== "string") {
    throw new Error("Secret must be a string.");
  }
  if (value.length > SECURITY_LIMITS.maxSecretChars * 4) {
    throw new Error("Secret is too long.");
  }

  const compact = value.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[A-Z2-7]+={0,6}$/.test(compact)) {
    throw new Error("Secret must be valid Base32.");
  }
  const padding = compact.match(/=+$/)?.[0].length || 0;
  const encoded = compact.slice(0, compact.length - padding);
  const remainder = encoded.length % 8;
  const expectedPadding = new Map([[0, 0], [2, 6], [4, 4], [5, 3], [7, 1]]);
  if (!expectedPadding.has(remainder) || (padding && (compact.length % 8 !== 0 || padding !== expectedPadding.get(remainder)))) {
    throw new Error("Secret has an invalid Base32 length or padding.");
  }

  const unusedBits = new Map([[2, 2], [4, 4], [5, 1], [7, 3]]).get(remainder) || 0;
  const lastValue = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(encoded.at(-1));
  if (unusedBits && (lastValue & ((1 << unusedBits) - 1)) !== 0) {
    throw new Error("Secret has nonzero unused Base32 bits.");
  }

  const secret = normalizeBase32(encoded);
  if (!secret || secret.length > SECURITY_LIMITS.maxSecretChars) {
    throw new Error("Secret is empty or too long.");
  }
  if (base32ToBytes(secret).length === 0) {
    throw new Error("Secret does not contain a complete Base32 byte.");
  }
  return secret;
}

function normalizeBindings(value) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new Error("Host bindings must be an array.");
  }
  if (value.length > SECURITY_LIMITS.maxHostBindings) {
    throw new Error(`At most ${SECURITY_LIMITS.maxHostBindings} host bindings are allowed.`);
  }
  return [...new Set(value.map(normalizeHttpsHostname))];
}

export function validateEntry(entry = {}, { now = Date.now() } = {}) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    throw new Error("Entry must be an object.");
  }

  const type = boundedString(entry.type, "totp", 8, "Type").toLowerCase();
  if (!SUPPORTED_TYPES.has(type)) throw new Error(`Unsupported OTP type: ${type}`);

  const algorithm = boundedString(entry.algorithm, "SHA1", 8, "Algorithm").toUpperCase();
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) {
    throw new Error(`Unsupported OTP algorithm: ${algorithm}`);
  }

  const digits = boundedInteger(entry.digits, 6, 6, 8, "Digits");
  if (!SUPPORTED_DIGITS.has(digits)) throw new Error("Digits must be 6 or 8.");

  const period = type === "totp"
    ? boundedInteger(entry.period, 30, SECURITY_LIMITS.minPeriod, SECURITY_LIMITS.maxPeriod, "Period")
    : 30;
  const counter = type === "hotp"
    ? boundedInteger(entry.counter, 0, 0, Number.MAX_SAFE_INTEGER, "Counter")
    : 0;

  const createdAt = boundedInteger(entry.createdAt, now, 0, Number.MAX_SAFE_INTEGER, "createdAt");
  const updatedAt = boundedInteger(entry.updatedAt, now, 0, Number.MAX_SAFE_INTEGER, "updatedAt");
  if (entry.favorite !== undefined && typeof entry.favorite !== "boolean") {
    throw new Error("Favorite must be a boolean.");
  }

  return {
    id: boundedString(entry.id, crypto.randomUUID(), SECURITY_LIMITS.maxIdBytes, "ID", { required: true }),
    issuer: boundedString(entry.issuer, "Unknown Issuer", SECURITY_LIMITS.maxIssuerBytes, "Issuer", { required: true }),
    account: boundedString(entry.account, "Unknown Account", SECURITY_LIMITS.maxAccountBytes, "Account", { required: true }),
    secret: normalizeSecret(entry.secret),
    type,
    algorithm,
    digits,
    period,
    counter,
    favorite: entry.favorite ?? false,
    notes: boundedString(entry.notes, "", SECURITY_LIMITS.maxNotesBytes, "Notes"),
    hostBindings: normalizeBindings(entry.hostBindings),
    createdAt,
    updatedAt
  };
}

export function validateEntries(entries = []) {
  if (!Array.isArray(entries)) throw new Error("Entries must be an array.");
  if (entries.length > SECURITY_LIMITS.maxEntries) {
    throw new Error(`At most ${SECURITY_LIMITS.maxEntries} entries are allowed.`);
  }

  const seenIds = new Set();
  return entries.map((entry) => {
    const normalized = validateEntry(entry);
    if (seenIds.has(normalized.id)) {
      throw new Error(`Duplicate entry ID: ${normalized.id}`);
    }
    seenIds.add(normalized.id);
    return normalized;
  });
}

export function partitionEntries(entries) {
  const valid = [];
  const invalid = [];
  const seenIds = new Set();
  const source = Array.isArray(entries) ? entries : [];

  source.forEach((entry, index) => {
    if (valid.length >= SECURITY_LIMITS.maxEntries) {
      invalid.push({ index, error: `Entry limit of ${SECURITY_LIMITS.maxEntries} exceeded.` });
      return;
    }
    try {
      const normalized = validateEntry(entry);
      if (seenIds.has(normalized.id)) throw new Error(`Duplicate entry ID: ${normalized.id}`);
      seenIds.add(normalized.id);
      valid.push(normalized);
    } catch (error) {
      invalid.push({ index, error: error instanceof Error ? error.message : String(error) });
    }
  });

  if (!Array.isArray(entries) && entries !== undefined) {
    invalid.push({ index: -1, error: "Stored entries value was not an array." });
  }
  return { valid, invalid };
}

export async function mapWithConcurrency(items, limit, mapper) {
  const input = Array.from(items);
  const results = new Array(input.length);
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, limit), input.length);

  async function worker() {
    while (nextIndex < input.length) {
      const index = nextIndex;
      nextIndex += 1;
      results[index] = await mapper(input[index], index);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}
