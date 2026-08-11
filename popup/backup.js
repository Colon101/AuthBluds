import { SECURITY_LIMITS } from "./limits.js";
import { assertUtf8ByteLength, validateEntries } from "./security.js";

export const ENCRYPTED_BACKUP_FORMAT = "authbluds-encrypted-backup";
export const ENCRYPTED_BACKUP_VERSION = 2;

const PAYLOAD_FORMAT = "authbluds-backup";
const PAYLOAD_VERSION = 1;
const PBKDF2_ITERATIONS = 310_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const encoder = new TextEncoder();

function encodeBase64(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < data.length; offset += chunkSize) {
    binary += String.fromCharCode(...data.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function decodeBase64(value, expectedBytes, label) {
  if (typeof value !== "string" || value.length > Math.ceil(expectedBytes / 3) * 4 + 4) {
    throw new Error(`${label} has an invalid length.`);
  }
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`${label} is not valid Base64.`);
  }
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new Error(`${label} is not valid Base64.`);
  }
  if (binary.length !== expectedBytes) {
    throw new Error(`${label} has an invalid length.`);
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function decodeCiphertext(value) {
  const maximumBytes = SECURITY_LIMITS.maxBackupPlaintextBytes + 16;
  if (typeof value !== "string" || value.length > Math.ceil(maximumBytes / 3) * 4 + 4) {
    throw new Error("Encrypted backup payload is too large.");
  }
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error("Encrypted backup payload is not valid Base64.");
  }
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new Error("Encrypted backup payload is not valid Base64.");
  }
  if (binary.length < 16 || binary.length > maximumBytes) {
    throw new Error("Encrypted backup payload has an invalid length.");
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function validatePassphrase(passphrase) {
  if (typeof passphrase !== "string") throw new Error("Backup passphrase is required.");
  assertUtf8ByteLength(passphrase, SECURITY_LIMITS.maxPassphraseBytes, "Backup passphrase");
  if (passphrase.length < SECURITY_LIMITS.minPassphraseChars) {
    throw new Error(`Backup passphrase must be at least ${SECURITY_LIMITS.minPassphraseChars} characters.`);
  }
  return passphrase;
}

function additionalData() {
  return encoder.encode(
    `${ENCRYPTED_BACKUP_FORMAT}|${ENCRYPTED_BACKUP_VERSION}|PBKDF2|SHA-256|${PBKDF2_ITERATIONS}|AES-GCM|256`
  );
}

async function deriveKey(passphrase, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(validatePassphrase(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", iterations: PBKDF2_ITERATIONS, salt },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function assertExactEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("Backup document must be an object.");
  }
  if (envelope.format !== ENCRYPTED_BACKUP_FORMAT || envelope.version !== ENCRYPTED_BACKUP_VERSION) {
    throw new Error("Unsupported encrypted backup format or version.");
  }
  if (
    envelope.kdf?.name !== "PBKDF2" ||
    envelope.kdf?.hash !== "SHA-256" ||
    envelope.kdf?.iterations !== PBKDF2_ITERATIONS ||
    envelope.cipher?.name !== "AES-GCM" ||
    envelope.cipher?.keyLength !== 256
  ) {
    throw new Error("Unsupported encrypted backup algorithms.");
  }
}

export function isEncryptedBackupDocument(document) {
  return document?.format === ENCRYPTED_BACKUP_FORMAT;
}

export async function createEncryptedBackupDocument(entries, passphrase) {
  const normalized = validateEntries(entries);
  const payload = {
    format: PAYLOAD_FORMAT,
    version: PAYLOAD_VERSION,
    exportedAt: new Date().toISOString(),
    entries: normalized
  };
  const plaintext = encoder.encode(JSON.stringify(payload));
  if (plaintext.length > SECURITY_LIMITS.maxBackupPlaintextBytes) {
    throw new Error("Backup payload is too large.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(passphrase, salt);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: additionalData(), tagLength: 128 },
    key,
    plaintext
  );

  return {
    format: ENCRYPTED_BACKUP_FORMAT,
    version: ENCRYPTED_BACKUP_VERSION,
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: PBKDF2_ITERATIONS,
      salt: encodeBase64(salt)
    },
    cipher: {
      name: "AES-GCM",
      keyLength: 256,
      iv: encodeBase64(iv)
    },
    ciphertext: encodeBase64(new Uint8Array(encrypted))
  };
}

export async function decodeBackupDocument(document, passphrase, { allowLegacyPlaintext = false } = {}) {
  if (!isEncryptedBackupDocument(document)) {
    if (!allowLegacyPlaintext) {
      throw new Error("Plaintext legacy backups are disabled. Explicitly enable legacy import if you trust this file.");
    }
    const entries = Array.isArray(document) ? document : document?.entries;
    if (!Array.isArray(entries)) throw new Error("Legacy backup must contain an entries array.");
    return validateEntries(entries);
  }

  assertExactEnvelope(document);
  const salt = decodeBase64(document.kdf.salt, SALT_BYTES, "KDF salt");
  const iv = decodeBase64(document.cipher.iv, IV_BYTES, "Cipher IV");
  const ciphertext = decodeCiphertext(document.ciphertext);
  const key = await deriveKey(passphrase, salt);

  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: additionalData(), tagLength: 128 },
      key,
      ciphertext
    );
  } catch {
    throw new Error("Backup decryption failed. The passphrase is wrong or the file was modified.");
  }
  if (plaintext.byteLength > SECURITY_LIMITS.maxBackupPlaintextBytes) {
    throw new Error("Decrypted backup payload is too large.");
  }

  let payload;
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } catch {
    throw new Error("Decrypted backup payload is invalid.");
  }
  if (payload?.format !== PAYLOAD_FORMAT || payload?.version !== PAYLOAD_VERSION || !Array.isArray(payload.entries)) {
    throw new Error("Decrypted backup payload has an unsupported format.");
  }
  return validateEntries(payload.entries);
}
