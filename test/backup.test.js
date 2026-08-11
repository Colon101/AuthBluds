import test from "node:test";
import assert from "node:assert/strict";

import {
  createEncryptedBackupDocument,
  decodeBackupDocument,
  ENCRYPTED_BACKUP_FORMAT,
  ENCRYPTED_BACKUP_VERSION
} from "../popup/backup.js";

const PASSPHRASE = "correct horse battery staple";
const SECRET = "JBSWY3DPEHPK3PXP";
const ENTRY = {
  id: "backup-entry",
  issuer: "Example",
  account: "person@example.com",
  secret: SECRET,
  type: "totp",
  algorithm: "SHA1",
  digits: 6,
  period: 30,
  counter: 0,
  favorite: false,
  notes: "",
  hostBindings: ["example.com"],
  createdAt: 1,
  updatedAt: 1
};

test("default backup is a versioned authenticated-encryption envelope", async () => {
  const encrypted = await createEncryptedBackupDocument([ENTRY], PASSPHRASE);
  const serialized = JSON.stringify(encrypted);
  assert.equal(encrypted.format, ENCRYPTED_BACKUP_FORMAT);
  assert.equal(encrypted.version, ENCRYPTED_BACKUP_VERSION);
  assert.equal(encrypted.cipher.name, "AES-GCM");
  assert.equal(encrypted.kdf.name, "PBKDF2");
  assert.equal(serialized.includes(SECRET), false);
  assert.equal("entries" in encrypted, false);

  const decoded = await decodeBackupDocument(encrypted, PASSPHRASE);
  assert.deepEqual(decoded, [ENTRY]);
});

test("wrong passphrases and ciphertext tampering fail before import", async () => {
  const encrypted = await createEncryptedBackupDocument([ENTRY], PASSPHRASE);
  await assert.rejects(() => decodeBackupDocument(encrypted, "a different long passphrase"), /wrong or the file was modified/);

  const tampered = structuredClone(encrypted);
  tampered.ciphertext = `${tampered.ciphertext[0] === "A" ? "B" : "A"}${tampered.ciphertext.slice(1)}`;
  await assert.rejects(() => decodeBackupDocument(tampered, PASSPHRASE), /wrong or the file was modified/);
});

test("unsupported envelope parameters are rejected rather than attacker-controlled", async () => {
  const encrypted = await createEncryptedBackupDocument([ENTRY], PASSPHRASE);
  encrypted.kdf.iterations += 1;
  await assert.rejects(() => decodeBackupDocument(encrypted, PASSPHRASE), /Unsupported encrypted backup algorithms/);
});

test("plaintext legacy import requires an explicit compatibility opt-in", async () => {
  const legacy = { version: 1, entries: [ENTRY] };
  await assert.rejects(() => decodeBackupDocument(legacy, PASSPHRASE), /Plaintext legacy backups are disabled/);
  assert.deepEqual(await decodeBackupDocument(legacy, "", { allowLegacyPlaintext: true }), [ENTRY]);
});

test("backup passphrases are required and bounded", async () => {
  await assert.rejects(() => createEncryptedBackupDocument([ENTRY], "short"), /at least 12/);
});
