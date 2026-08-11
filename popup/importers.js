import { bytesToBase32 } from "./otp.js";
import { SECURITY_LIMITS } from "./limits.js";
import { assertUtf8ByteLength, validateEntry } from "./security.js";

function decodeBase64Url(input) {
  if (typeof input !== "string" || input.length > SECURITY_LIMITS.maxMigrationBase64Chars) {
    throw new Error("Migration payload exceeds the Base64 input limit.");
  }
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(input)) {
    throw new Error("Migration payload is not valid Base64URL.");
  }
  const estimatedBytes = Math.floor((input.replace(/=+$/, "").length * 3) / 4);
  if (estimatedBytes > SECURITY_LIMITS.maxMigrationDecodedBytes) {
    throw new Error("Migration payload exceeds the decoded byte limit.");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(input.length / 4) * 4, "=");
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new Error("Migration payload is not valid Base64URL.");
  }
  if (binary.length > SECURITY_LIMITS.maxMigrationDecodedBytes) {
    throw new Error("Migration payload exceeds the decoded byte limit.");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function utf8(bytes) {
  return new TextDecoder().decode(bytes);
}

function readVarint(bytes, offset) {
  let value = 0n;
  let shift = 0n;
  let pos = offset;

  while (pos < bytes.length) {
    const byte = bytes[pos];
    pos += 1;

    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return {
        value,
        offset: pos
      };
    }

    shift += 7n;
    if (shift > 70n) {
      throw new Error("Malformed varint in migration payload.");
    }
  }

  throw new Error("Unexpected end of migration payload.");
}

function readLenDelimited(bytes, offset) {
  const lengthVar = readVarint(bytes, offset);
  const remaining = BigInt(bytes.length - lengthVar.offset);
  if (lengthVar.value > remaining || lengthVar.value > BigInt(SECURITY_LIMITS.maxMigrationDecodedBytes)) {
    throw new Error("Invalid length-delimited field in migration payload.");
  }
  const length = Number(lengthVar.value);
  const start = lengthVar.offset;
  const end = start + length;

  if (length < 0 || end > bytes.length) {
    throw new Error("Invalid length-delimited field in migration payload.");
  }

  return {
    bytes: bytes.slice(start, end),
    offset: end
  };
}

function skipField(bytes, offset, wireType) {
  if (wireType === 0) {
    return readVarint(bytes, offset).offset;
  }
  if (wireType === 1) {
    if (offset + 8 > bytes.length) throw new Error("Unexpected end of migration payload.");
    return offset + 8;
  }
  if (wireType === 2) {
    return readLenDelimited(bytes, offset).offset;
  }
  if (wireType === 5) {
    if (offset + 4 > bytes.length) throw new Error("Unexpected end of migration payload.");
    return offset + 4;
  }
  throw new Error(`Unsupported wire type ${wireType} in migration payload.`);
}

function toSafeNumber(value) {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Migration payload contains an unsupported large integer.");
  }
  return Number(value);
}

function parseOtpParameters(bytes) {
  let offset = 0;
  const out = {
    secret: new Uint8Array(),
    name: "",
    issuer: "",
    algorithm: 1,
    digits: 1,
    type: 2,
    counter: 0
  };

  while (offset < bytes.length) {
    const key = readVarint(bytes, offset);
    offset = key.offset;

    const field = Number(key.value >> 3n);
    const wireType = Number(key.value & 0x07n);

    if (field === 1 && wireType === 2) {
      const secret = readLenDelimited(bytes, offset);
      out.secret = secret.bytes;
      offset = secret.offset;
      continue;
    }

    if (field === 2 && wireType === 2) {
      const name = readLenDelimited(bytes, offset);
      out.name = utf8(name.bytes);
      offset = name.offset;
      continue;
    }

    if (field === 3 && wireType === 2) {
      const issuer = readLenDelimited(bytes, offset);
      out.issuer = utf8(issuer.bytes);
      offset = issuer.offset;
      continue;
    }

    if (field === 4 && wireType === 0) {
      const algo = readVarint(bytes, offset);
      out.algorithm = toSafeNumber(algo.value);
      offset = algo.offset;
      continue;
    }

    if (field === 5 && wireType === 0) {
      const digits = readVarint(bytes, offset);
      out.digits = toSafeNumber(digits.value);
      offset = digits.offset;
      continue;
    }

    if (field === 6 && wireType === 0) {
      const type = readVarint(bytes, offset);
      out.type = toSafeNumber(type.value);
      offset = type.offset;
      continue;
    }

    if (field === 7 && wireType === 0) {
      const counter = readVarint(bytes, offset);
      out.counter = toSafeNumber(counter.value);
      offset = counter.offset;
      continue;
    }

    offset = skipField(bytes, offset, wireType);
  }

  return out;
}

function parseMigrationPayload(bytes) {
  let offset = 0;
  const out = {
    otpParameters: []
  };

  while (offset < bytes.length) {
    const key = readVarint(bytes, offset);
    offset = key.offset;

    const field = Number(key.value >> 3n);
    const wireType = Number(key.value & 0x07n);

    if (field === 1 && wireType === 2) {
      if (out.otpParameters.length >= SECURITY_LIMITS.maxEntries) {
        throw new Error(`Migration payload exceeds the ${SECURITY_LIMITS.maxEntries}-entry limit.`);
      }
      const block = readLenDelimited(bytes, offset);
      out.otpParameters.push(parseOtpParameters(block.bytes));
      offset = block.offset;
      continue;
    }

    offset = skipField(bytes, offset, wireType);
  }

  return out;
}

function normalizeAlgo(enumValue) {
  if (enumValue === 1) return "SHA1";
  if (enumValue === 2) return "SHA256";
  if (enumValue === 3) return "SHA512";
  throw new Error(`Unsupported migration algorithm: ${enumValue}`);
}

function normalizeDigits(enumValue) {
  if (enumValue === 1) return 6;
  if (enumValue === 2) return 8;
  throw new Error(`Unsupported migration digit count: ${enumValue}`);
}

function normalizeType(enumValue) {
  if (enumValue === 1) return "hotp";
  if (enumValue === 2) return "totp";
  throw new Error(`Unsupported migration OTP type: ${enumValue}`);
}

function makeEntryFromParsed(data) {
  const issuer = String(data.issuer || "").trim();
  const account = String(data.account || "").trim();

  return validateEntry({
    id: crypto.randomUUID(),
    issuer: issuer || "Unknown Issuer",
    account: account || "Unknown Account",
    secret: data.secret,
    type: data.type ?? "totp",
    algorithm: data.algorithm ?? "SHA1",
    digits: data.digits ?? 6,
    period: data.period ?? 30,
    counter: data.counter ?? 0,
    favorite: false,
    notes: "",
    hostBindings: [],
    createdAt: Date.now(),
    updatedAt: Date.now()
  });
}

export function parseOtpAuthUri(uri) {
  const raw = String(uri || "");
  assertUtf8ByteLength(raw, SECURITY_LIMITS.maxImportTextBytes, "Import payload");
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("Empty import payload.");

  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error("Invalid URI payload.");
  }

  if (url.protocol !== "otpauth:") {
    throw new Error("Not an otpauth URI.");
  }

  const type = url.hostname.toLowerCase();
  if (type !== "totp" && type !== "hotp") {
    throw new Error(`Unsupported OTP type: ${type}`);
  }

  let labelRaw;
  try {
    labelRaw = decodeURIComponent(url.pathname.replace(/^\//, "")).trim();
  } catch {
    throw new Error("otpauth URI label is malformed.");
  }
  let issuerFromLabel = "";
  let account = labelRaw;

  if (labelRaw.includes(":")) {
    const [issuerCandidate, ...rest] = labelRaw.split(":");
    issuerFromLabel = issuerCandidate.trim();
    account = rest.join(":").trim();
  }

  const secret = url.searchParams.get("secret") || "";
  if (!secret) {
    throw new Error("otpauth URI is missing a secret.");
  }

  const issuer = (url.searchParams.get("issuer") || issuerFromLabel || "Unknown Issuer").trim();
  const algorithm = (url.searchParams.get("algorithm") || "SHA1").toUpperCase();
  const digits = url.searchParams.get("digits") || "6";
  const period = url.searchParams.get("period") || "30";
  const counter = url.searchParams.get("counter") || "0";

  return makeEntryFromParsed({
    issuer,
    account: account || "Unknown Account",
    secret,
    type,
    algorithm,
    digits,
    period,
    counter
  });
}

export function parseMigrationUri(uri) {
  const raw = String(uri || "");
  assertUtf8ByteLength(raw, SECURITY_LIMITS.maxImportTextBytes, "Migration URI");
  const trimmed = raw.trim();
  if (!trimmed.startsWith("otpauth-migration://")) {
    throw new Error("Not a migration URI.");
  }

  const url = new URL(trimmed);
  const data = url.searchParams.get("data");

  if (!data) {
    throw new Error("Migration URI missing data parameter.");
  }

  const bytes = decodeBase64Url(data);
  const payload = parseMigrationPayload(bytes);

  if (!payload.otpParameters.length) {
    throw new Error("Migration payload has no accounts.");
  }

  return payload.otpParameters
    .map((item) =>
      makeEntryFromParsed({
        issuer: item.issuer,
        account: item.name,
        secret: bytesToBase32(item.secret),
        type: normalizeType(item.type),
        algorithm: normalizeAlgo(item.algorithm),
        digits: normalizeDigits(item.digits),
        period: 30,
        counter: item.counter
      })
    );
}

export function parseImportText(text) {
  const raw = String(text || "");
  assertUtf8ByteLength(raw, SECURITY_LIMITS.maxImportTextBytes, "Import text");
  const value = raw.trim();
  if (!value) return [];

  const lines = value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) return [];

  const out = [];
  for (const line of lines) {
    if (line.startsWith("otpauth-migration://")) {
      const parsed = parseMigrationUri(line);
      if (out.length + parsed.length > SECURITY_LIMITS.maxEntries) {
        throw new Error(`Import exceeds the ${SECURITY_LIMITS.maxEntries}-entry limit.`);
      }
      out.push(...parsed);
      continue;
    }
    if (line.startsWith("otpauth://")) {
      if (out.length >= SECURITY_LIMITS.maxEntries) {
        throw new Error(`Import exceeds the ${SECURITY_LIMITS.maxEntries}-entry limit.`);
      }
      out.push(parseOtpAuthUri(line));
      continue;
    }
    throw new Error("Unsupported import line. Use otpauth:// or otpauth-migration:// payloads.");
  }

  return out;
}
