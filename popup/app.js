import {
  generateHotpSnapshot,
  generateTotpSnapshot,
  normalizeBase32
} from "./otp.js";
import { parseImportText } from "./importers.js";
import { loadState, mergeEntries, normalizeEntries, saveState } from "./storage.js";
import { QrScanner, qrSupportStatus } from "./qr.js";

const ui = {};
const snapshots = new Map();
let state = {
  entries: [],
  settings: {
    hideSecrets: true
  }
};
let refreshBusy = false;
let refreshTimer = 0;

const qrScanner = new QrScanner({
  onDetect: async (payload) => {
    await importPayload(payload, ui.qrStatus, { closeQrOnSuccess: true });
  },
  onError: (message) => setStatus(ui.qrStatus, message, "error")
});

function setStatus(element, message, kind = "info") {
  element.textContent = message || "";
  element.dataset.kind = kind;
  element.classList.remove("text-slate-500", "text-rose-600", "text-emerald-700");
  if (kind === "error") {
    element.classList.add("text-rose-600");
    return;
  }
  if (kind === "success") {
    element.classList.add("text-emerald-700");
    return;
  }
  element.classList.add("text-slate-500");
}

function toggleVisibility(element, visible) {
  element.classList.toggle("hidden", !visible);
}

function formatDatePart(date = new Date()) {
  const yyyy = String(date.getFullYear());
  const mm = String(date.getMonth() + 1).padStart(2, "0");
  const dd = String(date.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

async function saveAndRefresh({ shouldRender = true } = {}) {
  state = await saveState(state);
  await refreshSnapshots(shouldRender);
}

function sortedFilteredEntries() {
  const search = ui.searchInput.value.trim().toLowerCase();
  const favoritesOnly = ui.favoritesOnlyToggle.checked;

  return [...state.entries]
    .filter((entry) => {
      if (favoritesOnly && !entry.favorite) return false;
      if (!search) return true;

      const haystack = `${entry.issuer} ${entry.account} ${entry.notes}`.toLowerCase();
      return haystack.includes(search);
    })
    .sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      const issuerCompare = a.issuer.localeCompare(b.issuer);
      if (issuerCompare !== 0) return issuerCompare;
      return a.account.localeCompare(b.account);
    });
}

async function refreshSnapshots(renderAfter = true) {
  if (refreshBusy) return;
  refreshBusy = true;

  try {
    const now = Date.now();
    const jobs = state.entries.map(async (entry) => {
      if (entry.type === "hotp") {
        const snapshot = await generateHotpSnapshot(entry);
        snapshots.set(entry.id, {
          ...snapshot,
          type: "hotp"
        });
      } else {
        const snapshot = await generateTotpSnapshot(entry, now);
        snapshots.set(entry.id, {
          ...snapshot,
          type: "totp"
        });
      }
    });

    await Promise.all(jobs);

    if (renderAfter) {
      render();
    }
  } catch (error) {
    console.error(error);
    setStatus(ui.importStatus, `Refresh error: ${error instanceof Error ? error.message : String(error)}`, "error");
  } finally {
    refreshBusy = false;
  }
}

function renderGlobalTimer() {
  const remainings = state.entries
    .filter((entry) => entry.type === "totp")
    .map((entry) => snapshots.get(entry.id)?.remaining)
    .filter((value) => Number.isFinite(value));

  if (!remainings.length) {
    ui.globalTimer.textContent = "--s";
    return;
  }

  const next = Math.min(...remainings);
  ui.globalTimer.textContent = `${next}s`;
}

function render() {
  const items = sortedFilteredEntries();
  ui.entryList.replaceChildren();

  renderGlobalTimer();
  toggleVisibility(ui.emptyState, items.length === 0);

  for (const entry of items) {
    const node = ui.entryTemplate.content.firstElementChild.cloneNode(true);
    node.dataset.id = entry.id;

    const snapshot = snapshots.get(entry.id);

    node.querySelector(".issuer").textContent = entry.issuer;
    node.querySelector(".account").textContent = entry.account;
    node.querySelector(".otp-code").textContent = snapshot?.code || "------";

    const nextCodeEl = node.querySelector(".next-code");
    const timerEl = node.querySelector(".timer");
    const nextHotpBtn = node.querySelector(".next-btn");

    if (entry.type === "totp") {
      nextCodeEl.classList.remove("hidden");
      nextCodeEl.textContent = `Next: ${snapshot?.nextCode || "------"}`;
      timerEl.textContent = `${snapshot?.remaining ?? "--"}s left`;
      nextHotpBtn.classList.add("hidden");
    } else {
      nextCodeEl.classList.add("hidden");
      nextCodeEl.textContent = "";
      timerEl.textContent = `Counter: ${entry.counter}`;
      nextHotpBtn.classList.remove("hidden");
    }

    node.querySelector(".type-pill").textContent = `${entry.type.toUpperCase()} · ${entry.algorithm} · ${entry.digits}d`;
    const notesEl = node.querySelector(".notes");
    if (entry.notes) {
      notesEl.textContent = entry.notes;
      notesEl.classList.remove("hidden");
    } else {
      notesEl.classList.add("hidden");
    }

    const favoriteBtn = node.querySelector(".favorite-btn");
    favoriteBtn.textContent = entry.favorite ? "★" : "☆";
    if (entry.favorite) {
      favoriteBtn.classList.remove("border-slate-200", "bg-white", "text-slate-400");
      favoriteBtn.classList.add("border-slate-400", "bg-slate-100", "text-slate-700");
    } else {
      favoriteBtn.classList.remove("border-slate-400", "bg-slate-100", "text-slate-700");
      favoriteBtn.classList.add("border-slate-200", "bg-white", "text-slate-400");
    }

    ui.entryList.appendChild(node);
  }
}

function openEntryModal(entry = null) {
  const editing = Boolean(entry);
  ui.entryModalTitle.textContent = editing ? "Edit Account" : "Add Account";
  ui.entryId.value = entry?.id || "";
  ui.issuerInput.value = entry?.issuer || "";
  ui.accountInput.value = entry?.account || "";
  ui.secretInput.value = entry?.secret || "";
  ui.typeInput.value = entry?.type || "totp";
  ui.algorithmInput.value = entry?.algorithm || "SHA1";
  ui.digitsInput.value = String(entry?.digits || 6);
  ui.periodInput.value = String(entry?.period || 30);
  ui.counterInput.value = String(entry?.counter || 0);
  ui.notesInput.value = entry?.notes || "";

  syncTypeVisibility();
  toggleVisibility(ui.entryModal, true);
}

function closeEntryModal() {
  toggleVisibility(ui.entryModal, false);
  ui.entryForm.reset();
}

function syncTypeVisibility() {
  const type = ui.typeInput.value;
  toggleVisibility(ui.totpFields, type === "totp");
  toggleVisibility(ui.hotpFields, type === "hotp");
}

function openQrModal() {
  toggleVisibility(ui.qrModal, true);
  ui.qrFallbackText.value = "";

  const support = qrSupportStatus();
  if (!support.supported) {
    setStatus(ui.qrStatus, `${support.reason} Use image/text fallback.`, "error");
  } else {
    setStatus(ui.qrStatus, "Ready to scan.");
  }
}

function closeQrModal() {
  qrScanner.stop();
  toggleVisibility(ui.qrModal, false);
}

async function copyText(text) {
  const payload = String(text || "");

  try {
    await navigator.clipboard.writeText(payload);
    return true;
  } catch {
    const area = document.createElement("textarea");
    area.value = payload;
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  }
}

async function importPayload(payload, statusEl, { closeQrOnSuccess = false } = {}) {
  try {
    const incoming = parseImportText(payload);
    if (!incoming.length) {
      setStatus(statusEl, "No entries detected in payload.", "error");
      return;
    }

    const before = state.entries.length;
    state.entries = mergeEntries(state.entries, incoming);
    const added = state.entries.length - before;

    if (added <= 0) {
      setStatus(statusEl, "All imported entries were duplicates.", "info");
      return;
    }

    await saveAndRefresh();
    setStatus(statusEl, `Imported ${added} account${added > 1 ? "s" : ""}.`, "success");
    ui.importText.value = "";

    if (closeQrOnSuccess) {
      closeQrModal();
    }
  } catch (error) {
    setStatus(statusEl, error instanceof Error ? error.message : String(error), "error");
  }
}

function getClipboardImageFromEvent(event) {
  const items = event.clipboardData?.items;
  if (!items) return null;

  for (const item of items) {
    if (item.kind === "file" && item.type.startsWith("image/")) {
      const file = item.getAsFile();
      if (file) return file;
    }
  }

  return null;
}

async function importFromImageFile(file, statusEl, { closeQrOnSuccess = false } = {}) {
  try {
    setStatus(statusEl, "Decoding QR image...", "info");
    const payload = await qrScanner.scanImage(file);
    await importPayload(payload, statusEl, { closeQrOnSuccess });
  } catch (error) {
    setStatus(statusEl, error instanceof Error ? error.message : String(error), "error");
  }
}

async function handleBackupImport(file) {
  try {
    const text = await file.text();
    const json = JSON.parse(text);
    const incomingRaw = Array.isArray(json) ? json : json.entries;

    if (!Array.isArray(incomingRaw)) {
      throw new Error("Backup must contain an entries array.");
    }

    const incoming = normalizeEntries(incomingRaw);
    const before = state.entries.length;
    state.entries = mergeEntries(state.entries, incoming);
    const added = state.entries.length - before;

    await saveAndRefresh();
    setStatus(ui.importStatus, `Backup imported. Added ${added} new account${added === 1 ? "" : "s"}.`, "success");
  } catch (error) {
    setStatus(ui.importStatus, `Backup import failed: ${error instanceof Error ? error.message : String(error)}`, "error");
  }
}

function exportBackup() {
  const payload = {
    version: 1,
    exportedAt: new Date().toISOString(),
    entries: state.entries
  };

  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: "application/json"
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `authbluds-backup-${formatDatePart()}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);

  setStatus(ui.importStatus, "Backup exported.", "success");
}

function findEntry(id) {
  return state.entries.find((entry) => entry.id === id);
}

async function onEntryListClick(event) {
  const target = event.target;
  const card = target.closest(".entry-card");
  if (!card) return;

  const id = card.dataset.id;
  const entry = findEntry(id);
  if (!entry) return;

  if (target.closest(".copy-btn")) {
    const snapshot = snapshots.get(id);
    const raw = String(snapshot?.code || "").replace(/\s+/g, "");
    if (!raw) return;

    const ok = await copyText(raw);
    setStatus(ui.importStatus, ok ? `Copied code for ${entry.issuer}.` : "Copy failed.", ok ? "success" : "error");
    return;
  }

  if (target.closest(".favorite-btn")) {
    entry.favorite = !entry.favorite;
    entry.updatedAt = Date.now();
    await saveAndRefresh();
    return;
  }

  if (target.closest(".next-btn")) {
    if (entry.type !== "hotp") return;
    entry.counter = Number(entry.counter || 0) + 1;
    entry.updatedAt = Date.now();
    await saveAndRefresh();
    return;
  }

  if (target.closest(".edit-btn")) {
    openEntryModal(entry);
    return;
  }

  if (target.closest(".delete-btn")) {
    const ok = confirm(`Delete ${entry.issuer} (${entry.account})?`);
    if (!ok) return;

    state.entries = state.entries.filter((item) => item.id !== id);
    snapshots.delete(id);
    await saveAndRefresh();
    setStatus(ui.importStatus, "Entry deleted.", "success");
  }
}

function collectFormEntry() {
  const id = ui.entryId.value.trim();
  const type = ui.typeInput.value;
  const now = Date.now();

  const secret = normalizeBase32(ui.secretInput.value);
  if (!secret) {
    throw new Error("Secret is required and must be Base32.");
  }

  const issuer = ui.issuerInput.value.trim();
  const account = ui.accountInput.value.trim();
  if (!issuer || !account) {
    throw new Error("Issuer and account are required.");
  }

  const entry = {
    id: id || crypto.randomUUID(),
    issuer,
    account,
    secret,
    type,
    algorithm: ui.algorithmInput.value,
    digits: Number(ui.digitsInput.value),
    period: type === "totp" ? Math.max(5, Number(ui.periodInput.value || 30)) : 30,
    counter: type === "hotp" ? Math.max(0, Number(ui.counterInput.value || 0)) : 0,
    favorite: false,
    notes: ui.notesInput.value.trim(),
    createdAt: now,
    updatedAt: now
  };

  if (id) {
    const existing = findEntry(id);
    if (existing) {
      entry.favorite = existing.favorite;
      entry.createdAt = existing.createdAt;
    }
  }

  return entry;
}

async function onEntryFormSubmit(event) {
  event.preventDefault();

  try {
    const entry = collectFormEntry();
    const index = state.entries.findIndex((item) => item.id === entry.id);

    if (index >= 0) {
      state.entries[index] = entry;
    } else {
      state.entries.unshift(entry);
    }

    await saveAndRefresh();
    closeEntryModal();
    setStatus(ui.importStatus, "Entry saved.", "success");
  } catch (error) {
    setStatus(ui.importStatus, error instanceof Error ? error.message : String(error), "error");
  }
}

async function init() {
  ui.globalTimer = document.getElementById("globalTimer");
  ui.searchInput = document.getElementById("searchInput");
  ui.favoritesOnlyToggle = document.getElementById("favoritesOnlyToggle");
  ui.addBtn = document.getElementById("addBtn");
  ui.importToggleBtn = document.getElementById("importToggleBtn");
  ui.exportBtn = document.getElementById("exportBtn");
  ui.settingsBtn = document.getElementById("settingsBtn");
  ui.importPanel = document.getElementById("importPanel");
  ui.settingsPanel = document.getElementById("settingsPanel");
  ui.importText = document.getElementById("importText");
  ui.importTextBtn = document.getElementById("importTextBtn");
  ui.pasteImageZone = document.getElementById("pasteImageZone");
  ui.openQrBtn = document.getElementById("openQrBtn");
  ui.uploadQrImageBtn = document.getElementById("uploadQrImageBtn");
  ui.importBackupBtn = document.getElementById("importBackupBtn");
  ui.backupFileInput = document.getElementById("backupFileInput");
  ui.importQrImageInput = document.getElementById("importQrImageInput");
  ui.importStatus = document.getElementById("importStatus");
  ui.sortBySiteToggle = document.getElementById("sortBySiteToggle");
  ui.entryList = document.getElementById("entryList");
  ui.emptyState = document.getElementById("emptyState");
  ui.entryTemplate = document.getElementById("entryTemplate");

  ui.entryModal = document.getElementById("entryModal");
  ui.entryModalTitle = document.getElementById("entryModalTitle");
  ui.entryForm = document.getElementById("entryForm");
  ui.entryId = document.getElementById("entryId");
  ui.issuerInput = document.getElementById("issuerInput");
  ui.accountInput = document.getElementById("accountInput");
  ui.secretInput = document.getElementById("secretInput");
  ui.typeInput = document.getElementById("typeInput");
  ui.algorithmInput = document.getElementById("algorithmInput");
  ui.digitsInput = document.getElementById("digitsInput");
  ui.periodInput = document.getElementById("periodInput");
  ui.counterInput = document.getElementById("counterInput");
  ui.notesInput = document.getElementById("notesInput");
  ui.cancelEntryBtn = document.getElementById("cancelEntryBtn");
  ui.totpFields = document.getElementById("totpFields");
  ui.hotpFields = document.getElementById("hotpFields");

  ui.qrModal = document.getElementById("qrModal");
  ui.qrVideo = document.getElementById("qrVideo");
  ui.startCameraBtn = document.getElementById("startCameraBtn");
  ui.stopCameraBtn = document.getElementById("stopCameraBtn");
  ui.qrImageInput = document.getElementById("qrImageInput");
  ui.qrFallbackText = document.getElementById("qrFallbackText");
  ui.importQrFallbackBtn = document.getElementById("importQrFallbackBtn");
  ui.closeQrBtn = document.getElementById("closeQrBtn");
  ui.qrStatus = document.getElementById("qrStatus");

  state = await loadState();
  if (ui.sortBySiteToggle) {
    ui.sortBySiteToggle.checked = state.settings.sortByActiveSite !== false;
  }

  ui.searchInput.addEventListener("input", () => render());
  ui.favoritesOnlyToggle.addEventListener("change", () => render());

  ui.addBtn.addEventListener("click", () => openEntryModal());
  ui.importToggleBtn.addEventListener("click", () => toggleVisibility(ui.importPanel, ui.importPanel.classList.contains("hidden")));
  ui.settingsBtn.addEventListener("click", () => toggleVisibility(ui.settingsPanel, ui.settingsPanel.classList.contains("hidden")));

  ui.exportBtn.addEventListener("click", () => exportBackup());

  ui.importTextBtn.addEventListener("click", async () => {
    await importPayload(ui.importText.value, ui.importStatus);
  });

  ui.openQrBtn.addEventListener("click", () => openQrModal());
  ui.uploadQrImageBtn.addEventListener("click", () => ui.importQrImageInput.click());

  ui.importQrImageInput.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    await importFromImageFile(file, ui.importStatus);
    ui.importQrImageInput.value = "";
  });

  ui.pasteImageZone.addEventListener("click", () => ui.pasteImageZone.focus());
  ui.pasteImageZone.addEventListener("paste", async (event) => {
    const file = getClipboardImageFromEvent(event);
    if (!file) return;
    event.preventDefault();
    event.stopPropagation();
    await importFromImageFile(file, ui.importStatus);
  });

  ui.importBackupBtn.addEventListener("click", () => ui.backupFileInput.click());
  ui.backupFileInput.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    await handleBackupImport(file);
    ui.backupFileInput.value = "";
  });

  if (ui.sortBySiteToggle) {
    ui.sortBySiteToggle.addEventListener("change", async () => {
      state.settings.sortByActiveSite = ui.sortBySiteToggle.checked;
      state = await saveState(state);
      render();
    });
  }

  ui.entryList.addEventListener("click", onEntryListClick);

  ui.entryForm.addEventListener("submit", onEntryFormSubmit);
  ui.cancelEntryBtn.addEventListener("click", () => closeEntryModal());
  ui.typeInput.addEventListener("change", () => syncTypeVisibility());

  ui.entryModal.addEventListener("click", (event) => {
    if (event.target === ui.entryModal) {
      closeEntryModal();
    }
  });

  ui.startCameraBtn.addEventListener("click", async () => {
    try {
      await qrScanner.start(ui.qrVideo);
      setStatus(ui.qrStatus, "Camera started. Point it at a QR code.");
    } catch (error) {
      setStatus(ui.qrStatus, error instanceof Error ? error.message : String(error), "error");
    }
  });

  ui.stopCameraBtn.addEventListener("click", () => {
    qrScanner.stop();
    setStatus(ui.qrStatus, "Camera stopped.");
  });

  ui.qrImageInput.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    await importFromImageFile(file, ui.qrStatus, { closeQrOnSuccess: true });
    ui.qrImageInput.value = "";
  });

  ui.importQrFallbackBtn.addEventListener("click", async () => {
    await importPayload(ui.qrFallbackText.value, ui.qrStatus, { closeQrOnSuccess: true });
  });

  ui.closeQrBtn.addEventListener("click", () => closeQrModal());
  ui.qrModal.addEventListener("click", (event) => {
    if (event.target === ui.qrModal) {
      closeQrModal();
    }
  });

  document.addEventListener("paste", async (event) => {
    const file = getClipboardImageFromEvent(event);
    if (!file) return;

    const importPanelOpen = !ui.importPanel.classList.contains("hidden");
    const qrModalOpen = !ui.qrModal.classList.contains("hidden");
    if (!importPanelOpen && !qrModalOpen) return;

    event.preventDefault();
    await importFromImageFile(file, qrModalOpen ? ui.qrStatus : ui.importStatus, {
      closeQrOnSuccess: qrModalOpen
    });
  });

  await refreshSnapshots(true);

  refreshTimer = window.setInterval(async () => {
    await refreshSnapshots(true);
  }, 1000);

  window.addEventListener("unload", () => {
    window.clearInterval(refreshTimer);
    qrScanner.stop();
  });
}

init().catch((error) => {
  console.error(error);
});
