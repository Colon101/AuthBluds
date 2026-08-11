import {
  createEncryptedBackupDocument,
  decodeBackupDocument,
  isEncryptedBackupDocument
} from "./backup.js";
import { parseImportText } from "./importers.js";
import { SECURITY_LIMITS } from "./limits.js";
import { QrScanner, qrSupportStatus } from "./qr.js";
import { validateEntries, validateEntry } from "./security.js";
import { parseHostBindingsText } from "./site.js";
import { buildSnapshotMap, refreshSnapshotMap } from "./snapshots.js";
import { loadState, mergeEntries, saveState } from "./storage.js";

const ui = {};
let snapshots = new Map();
let state = {
  entries: [],
  invalidEntries: [],
  settings: { hideSecrets: true, sortByActiveSite: true }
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
  if (!element) return;
  element.textContent = message || "";
  element.dataset.kind = kind;
  element.classList.remove("text-slate-500", "text-rose-600", "text-emerald-700");
  element.classList.add(kind === "error" ? "text-rose-600" : kind === "success" ? "text-emerald-700" : "text-slate-500");
}

function toggleVisibility(element, visible) {
  element.classList.toggle("hidden", !visible);
}

function formatDatePart(date = new Date()) {
  return [date.getFullYear(), date.getMonth() + 1, date.getDate()]
    .map((part, index) => String(part).padStart(index === 0 ? 4 : 2, "0"))
    .join("-");
}

async function commitState(candidate, { shouldRender = true, rebuildSnapshots = true } = {}) {
  const entries = validateEntries(candidate.entries);
  const nextSnapshots = rebuildSnapshots ? await buildSnapshotMap(entries) : snapshots;
  const saved = await saveState({ ...candidate, entries });
  state = { ...saved, invalidEntries: [] };
  snapshots = nextSnapshots;
  if (shouldRender) render();
}

function sortedFilteredEntries() {
  const search = ui.searchInput.value.trim().toLowerCase();
  const favoritesOnly = ui.favoritesOnlyToggle.checked;
  return [...state.entries]
    .filter((entry) => {
      if (favoritesOnly && !entry.favorite) return false;
      if (!search) return true;
      return `${entry.issuer} ${entry.account} ${entry.notes}`.toLowerCase().includes(search);
    })
    .sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return a.issuer.localeCompare(b.issuer) || a.account.localeCompare(b.account);
    });
}

async function refreshSnapshots(renderAfter = true) {
  if (refreshBusy) return;
  refreshBusy = true;
  const sourceState = state;
  try {
    const next = await refreshSnapshotMap(sourceState.entries, snapshots, {
      onError: (entry, error) => {
        console.error(`Unable to generate code for ${entry.id}:`, error);
      }
    });
    if (state === sourceState) snapshots = next;
    if (renderAfter) render();
  } finally {
    refreshBusy = false;
  }
}

function renderGlobalTimer() {
  const remainings = state.entries
    .filter((entry) => entry.type === "totp")
    .map((entry) => snapshots.get(entry.id)?.remaining)
    .filter(Number.isFinite);
  ui.globalTimer.textContent = remainings.length ? `${Math.min(...remainings)}s` : "--s";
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
      timerEl.textContent = `Counter: ${entry.counter}`;
      nextHotpBtn.classList.remove("hidden");
    }

    node.querySelector(".type-pill").textContent = `${entry.type.toUpperCase()} · ${entry.algorithm} · ${entry.digits}d`;
    const notesEl = node.querySelector(".notes");
    notesEl.textContent = entry.notes;
    notesEl.classList.toggle("hidden", !entry.notes);

    const favoriteBtn = node.querySelector(".favorite-btn");
    favoriteBtn.textContent = entry.favorite ? "★" : "☆";
    favoriteBtn.classList.toggle("border-slate-400", entry.favorite);
    favoriteBtn.classList.toggle("bg-slate-100", entry.favorite);
    favoriteBtn.classList.toggle("text-slate-700", entry.favorite);
    favoriteBtn.classList.toggle("border-slate-200", !entry.favorite);
    favoriteBtn.classList.toggle("bg-white", !entry.favorite);
    favoriteBtn.classList.toggle("text-slate-400", !entry.favorite);
    ui.entryList.appendChild(node);
  }
}

function openEntryModal(entry = null) {
  ui.entryModalTitle.textContent = entry ? "Edit Account" : "Add Account";
  ui.entryId.value = entry?.id || "";
  ui.issuerInput.value = entry?.issuer || "";
  ui.accountInput.value = entry?.account || "";
  ui.secretInput.value = entry?.secret || "";
  ui.typeInput.value = entry?.type || "totp";
  ui.algorithmInput.value = entry?.algorithm || "SHA1";
  ui.digitsInput.value = String(entry?.digits || 6);
  ui.periodInput.value = String(entry?.period || 30);
  ui.counterInput.value = String(entry?.counter || 0);
  ui.hostBindingsInput.value = (entry?.hostBindings || []).join("\n");
  ui.notesInput.value = entry?.notes || "";
  syncTypeVisibility();
  toggleVisibility(ui.entryModal, true);
}

function closeEntryModal() {
  toggleVisibility(ui.entryModal, false);
  ui.entryForm.reset();
}

function syncTypeVisibility() {
  toggleVisibility(ui.totpFields, ui.typeInput.value === "totp");
  toggleVisibility(ui.hotpFields, ui.typeInput.value === "hotp");
}

function openQrModal() {
  toggleVisibility(ui.qrModal, true);
  ui.qrFallbackText.value = "";
  const support = qrSupportStatus();
  setStatus(ui.qrStatus, support.supported ? "Ready to scan." : `${support.reason} Use image/text fallback.`, support.supported ? "info" : "error");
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
    area.remove();
    return ok;
  }
}

async function importPayload(payload, statusEl, { closeQrOnSuccess = false } = {}) {
  try {
    const incoming = parseImportText(payload);
    if (!incoming.length) throw new Error("No entries detected in payload.");
    const merged = mergeEntries(state.entries, incoming);
    const added = merged.length - state.entries.length;
    if (!added) {
      setStatus(statusEl, "All imported entries were duplicates.");
      return;
    }
    await commitState({ ...state, entries: merged });
    setStatus(statusEl, `Imported ${added} account${added === 1 ? "" : "s"}.`, "success");
    ui.importText.value = "";
    if (closeQrOnSuccess) closeQrModal();
  } catch (error) {
    setStatus(statusEl, error instanceof Error ? error.message : String(error), "error");
  }
}

function getClipboardImageFromEvent(event) {
  for (const item of event.clipboardData?.items || []) {
    if (item.kind === "file" && item.type.startsWith("image/")) return item.getAsFile();
  }
  return null;
}

async function importFromImageFile(file, statusEl, options = {}) {
  try {
    setStatus(statusEl, "Decoding QR image...");
    await importPayload(await qrScanner.scanImage(file), statusEl, options);
  } catch (error) {
    setStatus(statusEl, error instanceof Error ? error.message : String(error), "error");
  }
}

function clearBackupPassphrases() {
  ui.backupPassphrase.value = "";
  ui.backupPassphraseConfirm.value = "";
}

async function handleBackupImport(file) {
  try {
    if (!Number.isSafeInteger(file.size) || file.size <= 0 || file.size > SECURITY_LIMITS.maxBackupFileBytes) {
      throw new Error(`Backup file must be no larger than ${Math.floor(SECURITY_LIMITS.maxBackupFileBytes / 1024)} KB.`);
    }
    const document = JSON.parse(await file.text());
    const legacy = !isEncryptedBackupDocument(document);
    if (legacy && ui.allowLegacyBackup.checked && !confirm("This is an unencrypted legacy backup. Import it only if you trust its source. Continue?")) {
      return;
    }
    const incoming = await decodeBackupDocument(document, ui.backupPassphrase.value, {
      allowLegacyPlaintext: ui.allowLegacyBackup.checked
    });
    const merged = mergeEntries(state.entries, incoming);
    const added = merged.length - state.entries.length;
    await commitState({ ...state, entries: merged });
    setStatus(ui.importStatus, `Backup imported. Added ${added} account${added === 1 ? "" : "s"}.`, "success");
  } catch (error) {
    setStatus(ui.importStatus, `Backup import failed: ${error instanceof Error ? error.message : String(error)}`, "error");
  } finally {
    clearBackupPassphrases();
  }
}

async function exportBackup() {
  try {
    const passphrase = ui.backupPassphrase.value;
    if (!passphrase || !ui.backupPassphraseConfirm.value) {
      toggleVisibility(ui.importPanel, true);
      ui.backupPassphrase.focus();
      throw new Error("Enter and confirm a backup passphrase before exporting.");
    }
    if (passphrase !== ui.backupPassphraseConfirm.value) throw new Error("Backup passphrases do not match.");
    const backupDocument = await createEncryptedBackupDocument(state.entries, passphrase);
    const blob = new Blob([JSON.stringify(backupDocument, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `authbluds-encrypted-backup-${formatDatePart()}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setStatus(ui.importStatus, "Encrypted backup exported.", "success");
  } catch (error) {
    setStatus(ui.importStatus, error instanceof Error ? error.message : String(error), "error");
  } finally {
    clearBackupPassphrases();
  }
}

function findEntry(id) {
  return state.entries.find((entry) => entry.id === id);
}

async function onEntryListClick(event) {
  const card = event.target.closest(".entry-card");
  const entry = card ? findEntry(card.dataset.id) : null;
  if (!entry) return;
  try {
    if (event.target.closest(".copy-btn")) {
      const raw = String(snapshots.get(entry.id)?.code || "").replace(/\s+/g, "");
      if (raw) {
        const copied = await copyText(raw);
        setStatus(ui.importStatus, copied ? `Copied code for ${entry.issuer}.` : "Copy failed.", copied ? "success" : "error");
      }
      return;
    }
    if (event.target.closest(".favorite-btn")) {
      const entries = state.entries.map((item) => item.id === entry.id
        ? { ...item, favorite: !item.favorite, updatedAt: Date.now() }
        : item);
      await commitState({ ...state, entries });
      return;
    }
    if (event.target.closest(".next-btn") && entry.type === "hotp") {
      const entries = state.entries.map((item) => item.id === entry.id
        ? { ...item, counter: item.counter + 1, updatedAt: Date.now() }
        : item);
      await commitState({ ...state, entries });
      return;
    }
    if (event.target.closest(".edit-btn")) {
      openEntryModal(entry);
      return;
    }
    if (event.target.closest(".delete-btn") && confirm(`Delete ${entry.issuer} (${entry.account})?`)) {
      await commitState({ ...state, entries: state.entries.filter((item) => item.id !== entry.id) });
      setStatus(ui.importStatus, "Entry deleted.", "success");
    }
  } catch (error) {
    setStatus(ui.importStatus, error instanceof Error ? error.message : String(error), "error");
  }
}

function collectFormEntry() {
  const id = ui.entryId.value.trim();
  const existing = id ? findEntry(id) : null;
  const now = Date.now();
  if (!ui.issuerInput.value.trim() || !ui.accountInput.value.trim()) {
    throw new Error("Issuer and account are required.");
  }
  return validateEntry({
    id: id || crypto.randomUUID(),
    issuer: ui.issuerInput.value,
    account: ui.accountInput.value,
    secret: ui.secretInput.value,
    type: ui.typeInput.value,
    algorithm: ui.algorithmInput.value,
    digits: ui.digitsInput.value,
    period: ui.periodInput.value,
    counter: ui.counterInput.value,
    favorite: existing?.favorite || false,
    notes: ui.notesInput.value,
    hostBindings: parseHostBindingsText(ui.hostBindingsInput.value),
    createdAt: existing?.createdAt ?? now,
    updatedAt: now
  });
}

async function onEntryFormSubmit(event) {
  event.preventDefault();
  try {
    const entry = collectFormEntry();
    const index = state.entries.findIndex((item) => item.id === entry.id);
    const entries = [...state.entries];
    if (index >= 0) entries[index] = entry;
    else entries.unshift(entry);
    await commitState({ ...state, entries });
    closeEntryModal();
    setStatus(ui.importStatus, "Entry saved.", "success");
  } catch (error) {
    setStatus(ui.importStatus, error instanceof Error ? error.message : String(error), "error");
  }
}

function bindUi() {
  for (const id of [
    "globalTimer", "searchInput", "favoritesOnlyToggle", "addBtn", "importToggleBtn", "exportBtn", "settingsBtn",
    "importPanel", "settingsPanel", "importText", "importTextBtn", "pasteImageZone", "openQrBtn", "uploadQrImageBtn",
    "importBackupBtn", "backupFileInput", "importQrImageInput", "importStatus", "sortBySiteToggle", "entryList", "emptyState",
    "entryTemplate", "entryModal", "entryModalTitle", "entryForm", "entryId", "issuerInput", "accountInput", "secretInput",
    "typeInput", "algorithmInput", "digitsInput", "periodInput", "counterInput", "hostBindingsInput", "notesInput",
    "cancelEntryBtn", "totpFields", "hotpFields", "qrModal", "qrVideo", "startCameraBtn", "stopCameraBtn", "qrImageInput",
    "qrFallbackText", "importQrFallbackBtn", "closeQrBtn", "qrStatus", "backupPassphrase", "backupPassphraseConfirm",
    "allowLegacyBackup"
  ]) ui[id] = document.getElementById(id);
}

async function init() {
  bindUi();
  state = await loadState();
  ui.sortBySiteToggle.checked = state.settings.sortByActiveSite !== false;
  await refreshSnapshots(false);
  render();
  if (state.invalidEntries.length) {
    toggleVisibility(ui.importPanel, true);
    setStatus(
      ui.importStatus,
      `${state.invalidEntries.length} invalid stored entr${state.invalidEntries.length === 1 ? "y was" : "ies were"} isolated; valid codes remain available.`,
      "error"
    );
  }

  ui.searchInput.addEventListener("input", render);
  ui.favoritesOnlyToggle.addEventListener("change", render);
  ui.addBtn.addEventListener("click", () => openEntryModal());
  ui.importToggleBtn.addEventListener("click", () => toggleVisibility(ui.importPanel, ui.importPanel.classList.contains("hidden")));
  ui.settingsBtn.addEventListener("click", () => toggleVisibility(ui.settingsPanel, ui.settingsPanel.classList.contains("hidden")));
  ui.exportBtn.addEventListener("click", exportBackup);
  ui.importTextBtn.addEventListener("click", () => importPayload(ui.importText.value, ui.importStatus));
  ui.openQrBtn.addEventListener("click", openQrModal);
  ui.uploadQrImageBtn.addEventListener("click", () => ui.importQrImageInput.click());

  ui.importQrImageInput.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (file) await importFromImageFile(file, ui.importStatus);
    event.target.value = "";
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
    if (file) await handleBackupImport(file);
    event.target.value = "";
  });
  ui.sortBySiteToggle.addEventListener("change", async () => {
    try {
      await commitState(
        { ...state, settings: { ...state.settings, sortByActiveSite: ui.sortBySiteToggle.checked } },
        { rebuildSnapshots: false }
      );
    } catch (error) {
      ui.sortBySiteToggle.checked = state.settings.sortByActiveSite !== false;
      setStatus(ui.importStatus, error instanceof Error ? error.message : String(error), "error");
    }
  });

  ui.entryList.addEventListener("click", onEntryListClick);
  ui.entryForm.addEventListener("submit", onEntryFormSubmit);
  ui.cancelEntryBtn.addEventListener("click", closeEntryModal);
  ui.typeInput.addEventListener("change", syncTypeVisibility);
  ui.entryModal.addEventListener("click", (event) => event.target === ui.entryModal && closeEntryModal());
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
    if (file) await importFromImageFile(file, ui.qrStatus, { closeQrOnSuccess: true });
    event.target.value = "";
  });
  ui.importQrFallbackBtn.addEventListener("click", () => importPayload(ui.qrFallbackText.value, ui.qrStatus, { closeQrOnSuccess: true }));
  ui.closeQrBtn.addEventListener("click", closeQrModal);
  ui.qrModal.addEventListener("click", (event) => event.target === ui.qrModal && closeQrModal());
  document.addEventListener("paste", async (event) => {
    const file = getClipboardImageFromEvent(event);
    if (!file) return;
    const importOpen = !ui.importPanel.classList.contains("hidden");
    const qrOpen = !ui.qrModal.classList.contains("hidden");
    if (!importOpen && !qrOpen) return;
    event.preventDefault();
    await importFromImageFile(file, qrOpen ? ui.qrStatus : ui.importStatus, { closeQrOnSuccess: qrOpen });
  });

  refreshTimer = window.setInterval(() => refreshSnapshots(true), 1000);
  window.addEventListener("unload", () => {
    window.clearInterval(refreshTimer);
    qrScanner.stop();
    clearBackupPassphrases();
  });
}

init().catch(console.error);
