import { bytesToBase32, normalizeBase32 } from "./otp.js";

function decodeBase64Url(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(input.length / 4) * 4, "=");
  const binary = atob(padded);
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
    return offset + 8;
  }
  if (wireType === 2) {
    return readLenDelimited(bytes, offset).offset;
  }
  if (wireType === 5) {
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
  if (enumValue === 2) return "SHA256";
  if (enumValue === 3) return "SHA512";
  return "SHA1";
}

function normalizeDigits(enumValue) {
  if (enumValue === 2) return 8;
  return 6;
}

function normalizeType(enumValue) {
  if (enumValue === 1) return "hotp";
  return "totp";
}

function makeEntryFromParsed(data) {
  const issuer = String(data.issuer || "").trim();
  const account = String(data.account || "").trim();

  return {
    id: crypto.randomUUID(),
    issuer: issuer || "Unknown Issuer",
    account: account || "Unknown Account",
    secret: normalizeBase32(data.secret),
    type: data.type || "totp",
    algorithm: data.algorithm || "SHA1",
    digits: Number(data.digits || 6),
    period: Math.max(5, Number(data.period || 30)),
    counter: Math.max(0, Number(data.counter || 0)),
    favorite: false,
    notes: "",
    createdAt: Date.now(),
    updatedAt: Date.now()
  };
}

export function parseOtpAuthUri(uri) {
  const trimmed = String(uri || "").trim();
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

  const labelRaw = decodeURIComponent(url.pathname.replace(/^\//, "")).trim();
  let issuerFromLabel = "";
  let account = labelRaw;

  if (labelRaw.includes(":")) {
    const [issuerCandidate, ...rest] = labelRaw.split(":");
    issuerFromLabel = issuerCandidate.trim();
    account = rest.join(":").trim();
  }

  const secret = normalizeBase32(url.searchParams.get("secret") || "");
  if (!secret) {
    throw new Error("otpauth URI is missing a secret.");
  }

  const issuer = (url.searchParams.get("issuer") || issuerFromLabel || "Unknown Issuer").trim();
  const algorithm = (url.searchParams.get("algorithm") || "SHA1").toUpperCase();
  const digits = Number(url.searchParams.get("digits") || "6");
  const period = Number(url.searchParams.get("period") || "30");
  const counter = Number(url.searchParams.get("counter") || "0");

  return makeEntryFromParsed({
    issuer,
    account: account || "Unknown Account",
    secret,
    type,
    algorithm,
    digits,
    period: Number.isFinite(period) ? period : 30,
    counter: Number.isFinite(counter) ? counter : 0
  });
}

export function parseMigrationUri(uri) {
  const trimmed = String(uri || "").trim();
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
    .filter((item) => item.secret?.length)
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
  const value = String(text || "").trim();
  if (!value) return [];

  const lines = value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) return [];

  const out = [];
  for (const line of lines) {
    if (line.startsWith("otpauth-migration://")) {
      out.push(...parseMigrationUri(line));
      continue;
    }
    if (line.startsWith("otpauth://")) {
      out.push(parseOtpAuthUri(line));
      continue;
    }
    throw new Error("Unsupported import line. Use otpauth:// or otpauth-migration:// payloads.");
  }

  return out;
}
