import { SECURITY_LIMITS } from "./limits.js";
import { partitionEntries, validateEntries } from "./security.js";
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
  invalidEntries: [],
  settings: {
    hideSecrets: true,
    sortByActiveSite: true
  }
};

export function normalizeEntries(entries = []) {
  return validateEntries(entries);
}

export async function loadState() {
  const data = await callStorage("get", STORAGE_KEY);
  const raw = data?.[STORAGE_KEY];

  if (!raw) {
    return structuredClone(defaultState);
  }

  const partitioned = partitionEntries(raw.entries);
  return {
    entries: partitioned.valid,
    invalidEntries: partitioned.invalid,
    settings: {
      hideSecrets: typeof raw.settings?.hideSecrets === "boolean" ? raw.settings.hideSecrets : true,
      sortByActiveSite: typeof raw.settings?.sortByActiveSite === "boolean" ? raw.settings.sortByActiveSite : true
    }
  };
}

export async function saveState(state) {
  const normalized = {
    entries: validateEntries(state.entries || []),
    invalidEntries: [],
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
  const existing = validateEntries(existingEntries);
  const incoming = validateEntries(incomingEntries);
  const seen = new Set(
    existing.map((entry) =>
      `${entry.type}|${entry.issuer.toLowerCase()}|${entry.account.toLowerCase()}|${entry.secret.toUpperCase()}`
    )
  );
  const seenIds = new Set(existing.map((entry) => entry.id));

  const accepted = [];
  for (const normalized of incoming) {
    const fingerprint = `${normalized.type}|${normalized.issuer.toLowerCase()}|${normalized.account.toLowerCase()}|${normalized.secret.toUpperCase()}`;
    if (seen.has(fingerprint)) continue;
    if (seenIds.has(normalized.id)) {
      throw new Error(`Imported entry ID conflicts with an existing entry: ${normalized.id}`);
    }
    if (existing.length + accepted.length >= SECURITY_LIMITS.maxEntries) {
      throw new Error(`Import would exceed the ${SECURITY_LIMITS.maxEntries}-entry limit.`);
    }
    seen.add(fingerprint);
    seenIds.add(normalized.id);
    accepted.push(normalized);
  }

  return [...existing, ...accepted];
}
