import test from "node:test";
import assert from "node:assert/strict";

import { parseImportText, parseMigrationUri, parseOtpAuthUri } from "../popup/importers.js";
import { SECURITY_LIMITS } from "../popup/limits.js";
import { assertQrDimensions, assertQrFileAllowed } from "../popup/qr.js";
import { mapWithConcurrency, partitionEntries, validateEntries, validateEntry } from "../popup/security.js";
import {
  hostnameFromActiveUrl,
  isEntryBoundToHostname,
  normalizeHttpsHostname,
  parseHostBindingsText
} from "../popup/site.js";
import { snapshotGenerationKey } from "../popup/snapshots.js";

function entry(overrides = {}) {
  return {
    id: "entry-1",
    issuer: "Example",
    account: "person@example.com",
    secret: "JBSWY3DPEHPK3PXP",
    type: "totp",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    counter: 0,
    favorite: false,
    notes: "",
    hostBindings: [],
    createdAt: 1,
    updatedAt: 1,
    ...overrides
  };
}

function migrationUri({ algorithm = 1, digits = 1, type = 2, counter = 0 } = {}) {
  const secret = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
  const text = (field, value) => {
    const bytes = [...new TextEncoder().encode(value)];
    return [(field << 3) | 2, bytes.length, ...bytes];
  };
  const block = [
    0x0a, secret.length, ...secret,
    ...text(2, "person@example.com"),
    ...text(3, "Example"),
    0x20, algorithm,
    0x28, digits,
    0x30, type,
    0x38, counter
  ];
  const payload = Uint8Array.from([0x0a, block.length, ...block]);
  const encoded = Buffer.from(payload).toString("base64url");
  return `otpauth-migration://offline?data=${encoded}`;
}

test("strict validator accepts canonical TOTP and HOTP entries", () => {
  assert.equal(validateEntry(entry()).secret, "JBSWY3DPEHPK3PXP");
  assert.equal(validateEntry(entry({ type: "hotp", counter: "42" })).counter, 42);
});

test("strict validator rejects malformed security-sensitive scalars", () => {
  const invalid = [
    { secret: "" },
    { secret: "JBSWY3DP!" },
    { secret: "A" },
    { algorithm: "MD5" },
    { digits: 7 },
    { period: 30.5 },
    { period: Infinity },
    { period: SECURITY_LIMITS.maxPeriod + 1 },
    { type: "hotp", counter: 0.5 },
    { type: "hotp", counter: -1 },
    { type: "hotp", counter: Number.MAX_SAFE_INTEGER + 1 },
    { issuer: "x".repeat(SECURITY_LIMITS.maxIssuerBytes + 1) },
    { hostBindings: ["http://example.com"] }
  ];
  for (const overrides of invalid) {
    assert.throws(() => validateEntry(entry(overrides)));
  }
});

test("invalid preexisting entries are isolated without hiding valid entries", () => {
  const { valid, invalid } = partitionEntries([entry(), entry({ id: "bad", counter: 1.5, type: "hotp" })]);
  assert.equal(valid.length, 1);
  assert.equal(valid[0].id, "entry-1");
  assert.equal(invalid.length, 1);
  assert.match(invalid[0].error, /integer/);
});

test("entry collection has a hard cap and unique IDs", () => {
  const entries = Array.from({ length: SECURITY_LIMITS.maxEntries }, (_, index) => entry({ id: `entry-${index}` }));
  assert.equal(validateEntries(entries).length, SECURITY_LIMITS.maxEntries);
  assert.throws(() => validateEntries([...entries, entry({ id: "overflow" })]), /At most/);
  assert.throws(() => validateEntries([entry(), entry()]), /Duplicate entry ID/);
});

test("otpauth imports reject fractional counters instead of persisting them", () => {
  assert.throws(
    () => parseOtpAuthUri("otpauth://hotp/Example:test?secret=JBSWY3DPEHPK3PXP&counter=1.5"),
    /Counter must be an integer/
  );
  assert.throws(
    () => parseOtpAuthUri("otpauth://totp/Example:test?secret=JBSWY3DP!&period=30"),
    /Base32/
  );
});

test("standard migration payload imports and unsupported enums fail", () => {
  const imported = parseMigrationUri(migrationUri());
  assert.equal(imported.length, 1);
  assert.equal(imported[0].issuer, "Example");
  assert.throws(() => parseMigrationUri(migrationUri({ algorithm: 4 })), /Unsupported migration algorithm/);
});

test("text and Base64 migration limits are enforced before decoding", () => {
  assert.throws(() => parseImportText("x".repeat(SECURITY_LIMITS.maxImportTextBytes + 1)), /byte limit/);
  assert.throws(
    () => parseMigrationUri(`otpauth-migration://offline?data=${"A".repeat(SECURITY_LIMITS.maxMigrationBase64Chars + 1)}`),
    /Base64 input limit/
  );
});

test("crypto work helper enforces bounded concurrency", async () => {
  let active = 0;
  let maximum = 0;
  const results = await mapWithConcurrency(Array.from({ length: 24 }, (_, index) => index), 4, async (value) => {
    active += 1;
    maximum = Math.max(maximum, active);
    await new Promise((resolve) => setImmediate(resolve));
    active -= 1;
    return value * 2;
  });
  assert.equal(maximum, 4);
  assert.deepEqual(results, Array.from({ length: 24 }, (_, index) => index * 2));
});

test("TOTP generation key is stable within a period and changes at the boundary", () => {
  const value = entry({ period: 30 });
  assert.equal(snapshotGenerationKey(value, 30_001), snapshotGenerationKey(value, 59_999));
  assert.notEqual(snapshotGenerationKey(value, 59_999), snapshotGenerationKey(value, 60_000));
});

test("site promotion requires an exact explicit HTTPS hostname binding", () => {
  const bound = entry({ hostBindings: parseHostBindingsText("https://github.com\nlogin.example.com") });
  assert.equal(hostnameFromActiveUrl("https://github.com/settings"), "github.com");
  assert.equal(hostnameFromActiveUrl("http://github.com/settings"), "");
  assert.equal(isEntryBoundToHostname(bound, "github.com"), true);
  assert.equal(isEntryBoundToHostname(bound, "attacker.github.io"), false);
  assert.equal(isEntryBoundToHostname(bound, "github.example"), false);
  assert.throws(() => normalizeHttpsHostname("https://github.com:8443"), /only an HTTPS hostname/);
});

test("QR imports reject compressed-size and decoded-pixel excess", () => {
  assert.doesNotThrow(() => assertQrFileAllowed({ size: 1024, type: "image/png" }));
  assert.throws(() => assertQrFileAllowed({ size: SECURITY_LIMITS.maxQrFileBytes + 1, type: "image/png" }), /file limit/);
  assert.throws(() => assertQrFileAllowed({ size: 1024, type: "application/octet-stream" }), /image file/);
  assert.doesNotThrow(() => assertQrDimensions(1024, 1024));
  assert.throws(() => assertQrDimensions(SECURITY_LIMITS.maxQrSide + 1, 1), /side/);
  assert.throws(() => assertQrDimensions(2048, 2049), /side/);
});
