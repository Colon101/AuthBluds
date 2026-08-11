import { SECURITY_LIMITS } from "./limits.js";

function utf8Length(value) {
  return new TextEncoder().encode(value).length;
}

export function normalizeHttpsHostname(value) {
  const raw = String(value || "").trim();
  if (!raw) {
    throw new Error("Host binding is empty.");
  }

  let url;
  try {
    url = new URL(raw.includes("://") ? raw : `https://${raw}`);
  } catch {
    throw new Error(`Invalid HTTPS host binding: ${raw}`);
  }

  if (url.protocol !== "https:") {
    throw new Error("Host bindings must use HTTPS.");
  }
  if (url.username || url.password || url.port || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Host bindings must contain only an HTTPS hostname.");
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || utf8Length(hostname) > SECURITY_LIMITS.maxHostnameBytes) {
    throw new Error("Host binding is empty or too long.");
  }
  return hostname;
}

export function hostnameFromActiveUrl(value) {
  if (!value || typeof value !== "string") return "";
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") return "";
    return normalizeHttpsHostname(`https://${url.hostname}`);
  } catch {
    return "";
  }
}

export function parseHostBindingsText(value) {
  const parts = String(value || "")
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);

  if (parts.length > SECURITY_LIMITS.maxHostBindings) {
    throw new Error(`At most ${SECURITY_LIMITS.maxHostBindings} host bindings are allowed.`);
  }
  return [...new Set(parts.map(normalizeHttpsHostname))];
}

export function isEntryBoundToHostname(entry, hostname) {
  if (!hostname) return false;
  return Array.isArray(entry?.hostBindings) && entry.hostBindings.includes(hostname);
}
