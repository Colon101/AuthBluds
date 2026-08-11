import { generateHotpSnapshot, generateTotpSnapshot, secondsRemaining } from "./otp.js";
import { SECURITY_LIMITS } from "./limits.js";
import { mapWithConcurrency } from "./security.js";

export function snapshotGenerationKey(entry, now = Date.now()) {
  if (entry.type === "hotp") return `hotp:${entry.counter}`;
  return `totp:${Math.floor(now / 1000 / entry.period)}`;
}

async function generate(entry, now) {
  const generationKey = snapshotGenerationKey(entry, now);
  if (entry.type === "hotp") {
    return { ...(await generateHotpSnapshot(entry)), type: "hotp", generationKey };
  }
  return { ...(await generateTotpSnapshot(entry, now)), type: "totp", generationKey };
}

export async function buildSnapshotMap(entries, now = Date.now()) {
  const snapshots = await mapWithConcurrency(entries, SECURITY_LIMITS.cryptoConcurrency, (entry) => generate(entry, now));
  return new Map(entries.map((entry, index) => [entry.id, snapshots[index]]));
}

export async function refreshSnapshotMap(entries, current, { now = Date.now(), onError = () => {} } = {}) {
  const next = new Map();
  await mapWithConcurrency(entries, SECURITY_LIMITS.cryptoConcurrency, async (entry) => {
    const existing = current.get(entry.id);
    const generationKey = snapshotGenerationKey(entry, now);
    if (existing?.generationKey === generationKey) {
      next.set(entry.id, entry.type === "totp"
        ? { ...existing, remaining: secondsRemaining(entry.period, now) }
        : existing);
      return;
    }
    try {
      next.set(entry.id, await generate(entry, now));
    } catch (error) {
      onError(entry, error);
      if (existing) next.set(entry.id, existing);
    }
  });
  return next;
}
