import { generateHotpSnapshot, generateTotpSnapshot } from "./otp.js";
import { loadState, saveState } from "./storage.js";

const ext = globalThis.browser ?? globalThis.chrome;
const snapshots = new Map();
const cardRefs = new Map();

const ui = {};
let state = {
  entries: [],
  settings: {
    hideSecrets: true,
    sortByActiveSite: true
  }
};
let refreshBusy = false;
let refreshTimer = 0;
let timerAnimationFrame = 0;
let renderedOrderKey = "";
let activeSite = {
  hostname: "",
  rootDomain: "",
  label: "",
  hints: []
};

const KNOWN_2ND_LEVEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.il"
]);

async function queryTabs(queryInfo) {
  if (globalThis.browser?.tabs?.query) {
    return globalThis.browser.tabs.query(queryInfo);
  }

  if (!globalThis.chrome?.tabs?.query) {
    return [];
  }

  return new Promise((resolve, reject) => {
    globalThis.chrome.tabs.query(queryInfo, (tabs) => {
      const lastError = globalThis.chrome.runtime?.lastError;
      if (lastError) {
        reject(new Error(lastError.message || String(lastError)));
        return;
      }
      resolve(tabs || []);
    });
  });
}

async function createTab(tabInfo) {
  if (globalThis.browser?.tabs?.create) {
    return globalThis.browser.tabs.create(tabInfo);
  }

  if (!globalThis.chrome?.tabs?.create) {
    throw new Error("tabs.create API unavailable");
  }

  return new Promise((resolve, reject) => {
    globalThis.chrome.tabs.create(tabInfo, (tab) => {
      const lastError = globalThis.chrome.runtime?.lastError;
      if (lastError) {
        reject(new Error(lastError.message || String(lastError)));
        return;
      }
      resolve(tab);
    });
  });
}

function unique(items) {
  return [...new Set(items.filter(Boolean))];
}

function rootDomain(hostname) {
  const parts = String(hostname || "")
    .toLowerCase()
    .split(".")
    .filter(Boolean);

  if (parts.length <= 2) {
    return parts.join(".");
  }

  const last2 = parts.slice(-2).join(".");
  if (KNOWN_2ND_LEVEL_SUFFIXES.has(last2) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }

  return last2;
}

function parseHostname(url) {
  if (!url || typeof url !== "string") return "";

  try {
    const parsed = new URL(url);
    if (!/^https?:$/i.test(parsed.protocol)) return "";
    return parsed.hostname.toLowerCase();
  } catch {
    return "";
  }
}

function buildSiteContext(hostname) {
  const root = rootDomain(hostname);
  const label = root ? root.split(".")[0] : "";

  return {
    hostname,
    rootDomain: root,
    label,
    hints: unique([hostname, root, label])
  };
}

async function detectActiveSite() {
  if (!ext?.tabs?.query) {
    activeSite = buildSiteContext("");
    return;
  }

  try {
    const tabs = await queryTabs({
      active: true,
      currentWindow: true
    });

    const hostname = parseHostname(tabs?.[0]?.url || "");
    activeSite = buildSiteContext(hostname);
  } catch {
    activeSite = buildSiteContext("");
  }
}

function entrySiteScore(entry) {
  if (!state.settings.sortByActiveSite || !activeSite.hints.length) {
    return 0;
  }

  const haystack = `${entry.issuer} ${entry.account} ${entry.notes}`.toLowerCase();
  let score = 0;

  if (activeSite.hostname && haystack.includes(activeSite.hostname)) score += 5;
  if (activeSite.rootDomain && haystack.includes(activeSite.rootDomain)) score += 3;
  if (activeSite.label && haystack.includes(activeSite.label)) score += 2;

  return score;
}

function sortedEntries() {
  return [...state.entries].sort((a, b) => {
    const siteA = entrySiteScore(a);
    const siteB = entrySiteScore(b);
    if (siteA !== siteB) return siteB - siteA;

    if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;

    const issuerCompare = a.issuer.localeCompare(b.issuer);
    if (issuerCompare !== 0) return issuerCompare;

    return a.account.localeCompare(b.account);
  });
}

function orderKey(items) {
  return items.map((entry) => entry.id).join("|");
}

function nodeOffsetWithinParent(node) {
  let offset = 0;
  let current = node;
  while (current?.previousSibling) {
    offset += 1;
    current = current.previousSibling;
  }
  return offset;
}

function nodePath(root, node) {
  const path = [];
  let current = node;

  while (current && current !== root) {
    const parent = current.parentNode;
    if (!parent) return null;
    path.push(nodeOffsetWithinParent(current));
    current = parent;
  }

  if (current !== root) return null;
  path.reverse();
  return path;
}

function nodeFromPath(root, path) {
  let current = root;
  for (const index of path) {
    current = current?.childNodes?.[index];
    if (!current) return null;
  }
  return current;
}

function clampOffset(node, offset) {
  if (node.nodeType === Node.TEXT_NODE) {
    return Math.max(0, Math.min(Number(offset), node.nodeValue?.length ?? 0));
  }

  return Math.max(0, Math.min(Number(offset), node.childNodes?.length ?? 0));
}

function captureSelectionState(root = document.body) {
  const selection = globalThis.getSelection?.();
  if (!selection || selection.rangeCount === 0) {
    return null;
  }

  const anchorPath = nodePath(root, selection.anchorNode);
  const focusPath = nodePath(root, selection.focusNode);
  if (!anchorPath || !focusPath) {
    return null;
  }

  return {
    anchorPath,
    anchorOffset: selection.anchorOffset,
    focusPath,
    focusOffset: selection.focusOffset
  };
}

function restoreSelectionState(state, root = document.body) {
  if (!state) return;

  const selection = globalThis.getSelection?.();
  if (!selection) return;

  const anchorNode = nodeFromPath(root, state.anchorPath);
  const focusNode = nodeFromPath(root, state.focusPath);
  if (!anchorNode || !focusNode) return;

  const anchorOffset = clampOffset(anchorNode, state.anchorOffset);
  const focusOffset = clampOffset(focusNode, state.focusOffset);

  selection.removeAllRanges();

  try {
    selection.setBaseAndExtent(anchorNode, anchorOffset, focusNode, focusOffset);
    return;
  } catch {
    // Fall through to range-based restoration if setBaseAndExtent is unavailable.
  }

  const range = document.createRange();
  try {
    range.setStart(anchorNode, anchorOffset);
    range.setEnd(focusNode, focusOffset);
  } catch {
    try {
      range.setStart(focusNode, focusOffset);
      range.setEnd(anchorNode, anchorOffset);
    } catch {
      return;
    }
  }

  selection.addRange(range);
}

function setTextIfChanged(node, text) {
  if (!node) return;
  if (node.textContent === text) {
    return;
  }

  if (
    node.firstChild &&
    node.firstChild === node.lastChild &&
    node.firstChild.nodeType === Node.TEXT_NODE
  ) {
    node.firstChild.nodeValue = text;
    return;
  }

  node.textContent = text;
}

function renderSiteLabel() {
  let labelText = "";

  if (!state.settings.sortByActiveSite) {
    labelText = "Site-aware sort: off";
  } else if (!activeSite.hostname) {
    labelText = "Site-aware sort: no active website detected";
  } else {
    labelText = `Sorted for ${activeSite.rootDomain || activeSite.hostname}`;
  }

  setTextIfChanged(ui.siteLabel, labelText);
}

function pickGlobalTimer(now = Date.now()) {
  let active = null;

  for (const entry of state.entries) {
    if (entry.type !== "totp") continue;

    const snapshot = snapshots.get(entry.id);
    const period = Math.max(5, Number(snapshot?.period || entry.period || 30));
    const periodMs = period * 1000;
    const elapsedMs = now % periodMs;
    const remainingMs = elapsedMs === 0 ? periodMs : periodMs - elapsedMs;

    if (!active || remainingMs < active.remainingMs) {
      active = {
        periodMs,
        remainingMs
      };
    }
  }

  return active;
}

function renderGlobalTimer(now = Date.now()) {
  const active = pickGlobalTimer(now);
  if (!active) {
    if (ui.globalTimerRing.style.strokeDashoffset !== "100") {
      ui.globalTimerRing.style.strokeDashoffset = "100";
    }
    if (ui.globalTimer.title !== "No active TOTP timer") {
      ui.globalTimer.title = "No active TOTP timer";
    }
    return;
  }

  const progress = active.remainingMs / active.periodMs;
  const offset = (1 - progress) * 100;
  const remainingSeconds = Math.ceil(active.remainingMs / 1000);
  const offsetText = offset.toFixed(2);
  const titleText = `${remainingSeconds}s remaining`;

  if (ui.globalTimerRing.style.strokeDashoffset !== offsetText) {
    ui.globalTimerRing.style.strokeDashoffset = offsetText;
  }
  if (ui.globalTimer.title !== titleText) {
    ui.globalTimer.title = titleText;
  }
}

function animateGlobalTimer() {
  renderGlobalTimer(Date.now());
  timerAnimationFrame = globalThis.requestAnimationFrame(animateGlobalTimer);
}

function startGlobalTimerAnimation() {
  if (timerAnimationFrame) return;
  timerAnimationFrame = globalThis.requestAnimationFrame(animateGlobalTimer);
}

function rebuildCards(items) {
  const fragment = document.createDocumentFragment();
  cardRefs.clear();

  for (const entry of items) {
    const node = ui.entryTemplate.content.firstElementChild.cloneNode(true);
    node.dataset.id = entry.id;
    setTextIfChanged(node.querySelector(".issuer"), entry.issuer);
    setTextIfChanged(node.querySelector(".account"), entry.account);

    const refs = {
      codeEl: node.querySelector(".otp-code"),
      nextWrapEl: node.querySelector(".next-wrap"),
      nextCodeEl: node.querySelector(".next-code"),
      nextBtnEl: node.querySelector(".next-btn")
    };

    cardRefs.set(entry.id, refs);
    fragment.appendChild(node);
  }

  ui.entryList.replaceChildren(fragment);
  ui.emptyState.classList.toggle("hidden", items.length > 0);
  renderedOrderKey = orderKey(items);
}

function updateCards(items) {
  for (const entry of items) {
    const refs = cardRefs.get(entry.id);
    if (!refs) continue;

    const snapshot = snapshots.get(entry.id);
    const code = snapshot?.code || "------";
    setTextIfChanged(refs.codeEl, code);

    if (entry.type === "totp") {
      refs.nextWrapEl.classList.remove("hidden");
      const nextCode = snapshot?.nextCode || "------";
      setTextIfChanged(refs.nextCodeEl, nextCode);
      refs.nextBtnEl.classList.add("hidden");
      continue;
    }

    refs.nextWrapEl.classList.add("hidden");
    setTextIfChanged(refs.nextCodeEl, "");
    refs.nextBtnEl.classList.remove("hidden");
  }
}

function render({ forceRebuild = false } = {}) {
  const selectionState = captureSelectionState();
  const items = sortedEntries();
  const key = orderKey(items);

  if (forceRebuild || key !== renderedOrderKey || cardRefs.size !== items.length) {
    rebuildCards(items);
  }

  renderSiteLabel();
  updateCards(items);
  renderGlobalTimer();
  restoreSelectionState(selectionState);
}

async function refreshSnapshots() {
  if (refreshBusy) return;
  refreshBusy = true;

  try {
    const now = Date.now();
    await Promise.all(
      state.entries.map(async (entry) => {
        if (entry.type === "hotp") {
          snapshots.set(entry.id, {
            ...(await generateHotpSnapshot(entry)),
            type: "hotp"
          });
          return;
        }

        snapshots.set(entry.id, {
          ...(await generateTotpSnapshot(entry, now)),
          type: "totp"
        });
      })
    );

  } finally {
    refreshBusy = false;
  }
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(String(text || ""));
    return true;
  } catch {
    const area = document.createElement("textarea");
    area.value = String(text || "");
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  }
}

async function openManagerPage() {
  const manageUrl = ext?.runtime?.getURL ? ext.runtime.getURL("popup/manage.html") : "./manage.html";

  if (!ext?.tabs?.create) {
    window.open(manageUrl, "_blank", "noopener");
    return;
  }

  try {
    await createTab({ url: manageUrl });
  } catch {
    window.open(manageUrl, "_blank", "noopener");
  }
}

async function onEntryListClick(event) {
  const target = event.target;
  const card = target.closest(".entry-card");
  if (!card) return;

  const entry = state.entries.find((item) => item.id === card.dataset.id);
  if (!entry) return;

  if (target.closest(".copy-btn")) {
    const code = String(snapshots.get(entry.id)?.code || "").replace(/\s+/g, "");
    if (code) {
      await copyText(code);
    }
    return;
  }

  if (target.closest(".next-btn") && entry.type === "hotp") {
    entry.counter = Number(entry.counter || 0) + 1;
    entry.updatedAt = Date.now();
    state = await saveState(state);
    await refreshSnapshots();
    render();
  }
}

async function init() {
  ui.siteLabel = document.getElementById("siteLabel");
  ui.globalTimer = document.getElementById("globalTimer");
  ui.globalTimerRing = document.getElementById("globalTimerRing");
  ui.openManageBtn = document.getElementById("openManageBtn");
  ui.entryList = document.getElementById("entryList");
  ui.emptyState = document.getElementById("emptyState");
  ui.entryTemplate = document.getElementById("entryTemplate");

  state = await loadState();
  await detectActiveSite();
  await refreshSnapshots();
  render({ forceRebuild: true });
  startGlobalTimerAnimation();

  ui.openManageBtn.addEventListener("click", async () => {
    await openManagerPage();
  });

  ui.entryList.addEventListener("click", async (event) => {
    await onEntryListClick(event);
  });

  refreshTimer = window.setInterval(async () => {
    await refreshSnapshots();
    render();
  }, 1000);

  window.addEventListener("unload", () => {
    window.clearInterval(refreshTimer);
    if (timerAnimationFrame) {
      globalThis.cancelAnimationFrame(timerAnimationFrame);
      timerAnimationFrame = 0;
    }
  });
}

init().catch((error) => {
  console.error(error);
});
