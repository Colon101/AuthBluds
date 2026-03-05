import { normalizeBase32 } from "./otp.js";
const STORAGE_KEY = "authbluds.v1";

const ext = globalThis.browser ?? globalThis.chrome;

function callStorage(method, ...args) {
  if (!ext?.storage?.local) {
    throw new Error("Browser storage API is unavailable.");
  }

  const fn = ext.storage.local[method].bind(ext.storage.local);

  if (fn.length <= args.length) {
    const out = fn(...args);
    if (out && typeof out.then === "function") return out;
  }

  return new Promise((resolve, reject) => {
    fn(...args, (result) => {
      const lastError = ext.runtime?.lastError;
      if (lastError) {
        reject(new Error(lastError.message || String(lastError)));
        return;
      }
      resolve(result);
    });
  });
}

export const defaultState = {
  entries: [],
  settings: {
    hideSecrets: true,
    sortByActiveSite: true
  }
};

function normalizeEntry(entry = {}) {
  const now = Date.now();
  const type = String(entry.type || "totp").toLowerCase() === "hotp" ? "hotp" : "totp";
  const digits = Number(entry.digits || 6) === 8 ? 8 : 6;
  const algorithm = ["SHA1", "SHA256", "SHA512"].includes(String(entry.algorithm || "SHA1").toUpperCase())
    ? String(entry.algorithm || "SHA1").toUpperCase()
    : "SHA1";

  return {
    id: entry.id || crypto.randomUUID(),
    issuer: String(entry.issuer || "Unknown Issuer").trim(),
    account: String(entry.account || "Unknown Account").trim(),
    secret: normalizeBase32(entry.secret || ""),
    type,
    algorithm,
    digits,
    period: type === "totp" ? Math.max(5, Number(entry.period || 30)) : 30,
    counter: type === "hotp" ? Math.max(0, Number(entry.counter || 0)) : 0,
    favorite: Boolean(entry.favorite),
    notes: String(entry.notes || "").trim(),
    createdAt: Number(entry.createdAt || now),
    updatedAt: Number(entry.updatedAt || now)
  };
}

export function normalizeEntries(entries = []) {
  return entries.map((entry) => normalizeEntry(entry));
}

export async function loadState() {
  const data = await callStorage("get", STORAGE_KEY);
  const raw = data?.[STORAGE_KEY];

  if (!raw) {
    return structuredClone(defaultState);
  }

  return {
    entries: normalizeEntries(raw.entries || []),
    settings: {
      hideSecrets: typeof raw.settings?.hideSecrets === "boolean" ? raw.settings.hideSecrets : true,
      sortByActiveSite: typeof raw.settings?.sortByActiveSite === "boolean" ? raw.settings.sortByActiveSite : true
    }
  };
}

export async function saveState(state) {
  const normalized = {
    entries: normalizeEntries(state.entries || []),
    settings: {
      hideSecrets: Boolean(state.settings?.hideSecrets),
      sortByActiveSite: state.settings?.sortByActiveSite !== false
    }
  };

  await callStorage("set", {
    [STORAGE_KEY]: normalized
  });

  return normalized;
}

export function mergeEntries(existingEntries, incomingEntries) {
  const seen = new Set(
    existingEntries.map((entry) =>
      `${entry.type}|${entry.issuer.toLowerCase()}|${entry.account.toLowerCase()}|${entry.secret.toUpperCase()}`
    )
  );

  const accepted = [];
  for (const item of incomingEntries) {
    const normalized = normalizeEntry(item);
    const fingerprint = `${normalized.type}|${normalized.issuer.toLowerCase()}|${normalized.account.toLowerCase()}|${normalized.secret.toUpperCase()}`;
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    accepted.push(normalized);
  }

  return [...existingEntries, ...accepted];
}
