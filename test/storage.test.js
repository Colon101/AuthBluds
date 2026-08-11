import test from "node:test";
import assert from "node:assert/strict";

const STORAGE_KEY = "authbluds.v1";
let stored = {};
let setCalls = 0;

globalThis.browser = {
  storage: {
    local: {
      async get() {
        return structuredClone(stored);
      },
      async set(value) {
        setCalls += 1;
        stored = structuredClone(value);
      }
    }
  },
  runtime: {}
};

const { loadState, mergeEntries, saveState } = await import("../popup/storage.js");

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

test("load isolates one invalid legacy entry and keeps valid entries usable", async () => {
  stored = {
    [STORAGE_KEY]: {
      entries: [entry(), entry({ id: "bad", type: "hotp", counter: 1.5 })],
      settings: { hideSecrets: true, sortByActiveSite: true }
    }
  };
  const state = await loadState();
  assert.equal(state.entries.length, 1);
  assert.equal(state.entries[0].id, "entry-1");
  assert.equal(state.invalidEntries.length, 1);
});

test("save validates before persistent mutation", async () => {
  setCalls = 0;
  await assert.rejects(
    () => saveState({ entries: [entry({ type: "hotp", counter: 1.5 })], settings: {} }),
    /integer/
  );
  assert.equal(setCalls, 0);
  await saveState({ entries: [entry()], settings: {} });
  assert.equal(setCalls, 1);
});

test("merge stages validated entries without mutating the current collection", () => {
  const existing = [entry()];
  const incoming = [entry({ id: "entry-2", issuer: "Other", account: "other@example.com" })];
  const merged = mergeEntries(existing, incoming);
  assert.equal(existing.length, 1);
  assert.equal(merged.length, 2);
  assert.throws(
    () => mergeEntries(existing, [entry({ id: "bad", issuer: "Other", account: "other@example.com", type: "hotp", counter: 2.5 })]),
    /integer/
  );
  assert.equal(existing.length, 1);
});
