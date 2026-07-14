const urlInput = document.getElementById('url');
const emailInput = document.getElementById('email');
const passwordInput = document.getElementById('password');
const saveBtn = document.getElementById('saveBtn');
const cancelEditBtn = document.getElementById('cancelEditBtn');
const clearBtn = document.getElementById('clearBtn');
const refreshBtn = document.getElementById('refreshBtn');
const searchInput = document.getElementById('searchInput');
const savedCredentials = document.getElementById('savedCredentials');
const status = document.getElementById('status');
const credCount = document.getElementById('credCount');
const exportBtn = document.getElementById('exportBtn');
const importBtn = document.getElementById('importBtn');
const importFile = document.getElementById('importFile');
const togglePasswordBtn = document.getElementById('togglePasswordBtn');
const generatePasswordBtn = document.getElementById('generatePasswordBtn');
const autoFillToggle = document.getElementById('autoFillToggle');
const syncLoadBtn = document.getElementById('syncLoadBtn');
const syncSaveBtn = document.getElementById('syncSaveBtn');

const STORAGE_SCHEMA_VERSION = 1;
const KEY_SCHEMA = 'afl_schema_version';
const KEY_BY_SITE = 'afl_credentials_by_site';
const KEY_ACTIVE_BY_SITE = 'afl_active_by_site';
const KEY_AUTOFILL = 'afl_autofill_enabled';
const KEY_FORM_DRAFT = 'afl_form_draft';

let currentTabUrl = null;
let currentTabKeys = [];
let editingId = null;
let editingSiteKey = null;

function showStatus(message, type = 'success') {
  status.textContent = message;
  status.className = `status ${type}`;
  status.style.display = 'block';
  clearTimeout(status._timeout);
  status._timeout = setTimeout(() => {
    status.style.display = 'none';
  }, 3500);
}

function safeParseUrl(maybeUrl) {
  try {
    return new URL(maybeUrl);
  } catch { return null; }
}

function normalizePathname(pathname) {
  if (!pathname) return '/';
  const trimmed = pathname.replace(/\/+$/, '');
  return trimmed.length ? trimmed : '/';
}

function getSiteKeyCandidates(urlString) {
  const u = safeParseUrl(urlString);
  if (!u) return [];
  return [`${u.origin}${normalizePathname(u.pathname)}`, u.origin];
}

function newId() {
  return `c_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

function bytesToB64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  return btoa(binary);
}

function b64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function deriveAesKeyFromPassphrase(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: 200000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptJsonWithPassphrase(obj, passphrase) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
  return {
    format: 'AFL_BACKUP', v: 1,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 200000, salt: bytesToB64(salt) },
    cipher: { name: 'AES-GCM', iv: bytesToB64(iv) },
    ct: bytesToB64(ciphertext),
    createdAt: new Date().toISOString(),
  };
}

async function decryptJsonWithPassphrase(envelope, passphrase) {
  if (!envelope || envelope.format !== 'AFL_BACKUP' || envelope.v !== 1) throw new Error('Invalid backup file');
  const salt = b64ToBytes(envelope.kdf?.salt || '');
  const iv = b64ToBytes(envelope.cipher?.iv || '');
  const ct = b64ToBytes(envelope.ct || '');
  if (!salt.length || !iv.length || !ct.length) throw new Error('Invalid backup fields');
  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(new TextDecoder().decode(new Uint8Array(buf)));
}

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

function isMatchForCurrentTab(siteKey) {
  return currentTabKeys?.includes(siteKey) || false;
}

async function migrateStorageIfNeeded() {
  const all = await chrome.storage.local.get(null);
  if (all[KEY_SCHEMA] === STORAGE_SCHEMA_VERSION) return;

  const bySite = {};
  const activeBySite = {};
  const keysToRemove = [];

  for (const [k, v] of Object.entries(all)) {
    if (k === KEY_SCHEMA || k === KEY_BY_SITE || k === KEY_ACTIVE_BY_SITE || k === KEY_AUTOFILL) continue;
    if (!v || typeof v !== 'object') continue;
    if (typeof v.email !== 'string' || typeof v.password !== 'string') continue;
    const urlObj = safeParseUrl(k);
    if (!urlObj) continue;
    const siteKey = `${urlObj.origin}${normalizePathname(urlObj.pathname)}`;
    bySite[siteKey] = bySite[siteKey] || [];
    bySite[siteKey].push({ id: newId(), email: v.email, password: v.password, createdAt: Date.now() });
    activeBySite[siteKey] = bySite[siteKey][0].id;
    keysToRemove.push(k);
  }

  await chrome.storage.local.set({ [KEY_SCHEMA]: STORAGE_SCHEMA_VERSION, [KEY_BY_SITE]: bySite, [KEY_ACTIVE_BY_SITE]: activeBySite });
  if (keysToRemove.length) await chrome.storage.local.remove(keysToRemove);
}

async function getState() {
  const data = await chrome.storage.local.get([KEY_BY_SITE, KEY_ACTIVE_BY_SITE, KEY_SCHEMA, KEY_AUTOFILL]);
  return {
    schema: data[KEY_SCHEMA] || 0,
    bySite: data[KEY_BY_SITE] || {},
    activeBySite: data[KEY_ACTIVE_BY_SITE] || {},
    autoFillEnabled: data[KEY_AUTOFILL] || false,
  };
}

async function setState(bySite, activeBySite) {
  await chrome.storage.local.set({ [KEY_SCHEMA]: STORAGE_SCHEMA_VERSION, [KEY_BY_SITE]: bySite, [KEY_ACTIVE_BY_SITE]: activeBySite });
}

async function setActive(siteKey, credentialId) {
  const { bySite, activeBySite } = await getState();
  if (!bySite[siteKey]?.some(c => c.id === credentialId)) return;
  activeBySite[siteKey] = credentialId;
  await setState(bySite, activeBySite);
}

async function updateLastUsed(siteKey, credentialId) {
  const { bySite, activeBySite } = await getState();
  const creds = bySite[siteKey];
  if (!Array.isArray(creds)) return;
  const cred = creds.find(c => c.id === credentialId);
  if (!cred) return;
  cred.lastUsedAt = Date.now();
  activeBySite[siteKey] = credentialId;
  await setState(bySite, activeBySite);
}

async function copyCredentialToSite(siteKey, email, password) {
  const { bySite, activeBySite } = await getState();
  const cred = { id: newId(), email, password, createdAt: Date.now() };
  bySite[siteKey] = bySite[siteKey] || [];
  bySite[siteKey].push(cred);
  activeBySite[siteKey] = cred.id;
  await setState(bySite, activeBySite);
  return cred;
}

function getActiveCredentialForCurrentTab(bySite, activeBySite) {
  for (const key of currentTabKeys) {
    const creds = bySite[key];
    if (!Array.isArray(creds) || creds.length === 0) continue;
    return creds.find(c => c.id === activeBySite[key]) || creds[0];
  }
  return null;
}

async function fillInTab(tabId, credentials) {
  await chrome.scripting.executeScript({
    target: { tabId },
    args: [credentials],
    function: fillCredentials,
  });
}

function fillCredentials(credentials) {
  if (!credentials || !credentials.email || !credentials.password) return;
  const emailSelectors = [
    'input[type="email"]', 'input[name="email"]', 'input[name="username"]',
    'input[name="user"]', 'input[id="email"]', 'input[id="username"]',
    'input[placeholder*="email" i]', 'input[placeholder*="username" i]',
  ];
  const passwordSelectors = [
    'input[type="password"]', 'input[name="password"]', 'input[id="password"]',
  ];
  let emailField = null, passwordField = null;
  for (const s of emailSelectors) { emailField = document.querySelector(s); if (emailField) break; }
  for (const s of passwordSelectors) { passwordField = document.querySelector(s); if (passwordField) break; }
  if (!emailField || !passwordField) return;
  emailField.value = credentials.email;
  emailField.dispatchEvent(new Event('input', { bubbles: true }));
  emailField.dispatchEvent(new Event('change', { bubbles: true }));
  passwordField.value = credentials.password;
  passwordField.dispatchEvent(new Event('input', { bubbles: true }));
  passwordField.dispatchEvent(new Event('change', { bubbles: true }));
  emailField.focus();
  passwordField.focus();
}

function formatTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const now = new Date();
  const diff = now - d;
  if (diff < 60000) return 'just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  return `${Math.floor(diff / 86400000)}d ago`;
}

function getPasswordStrength(pw) {
  if (!pw || pw.length < 4) return 0;
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^a-zA-Z0-9]/.test(pw)) score++;
  return score;
}

function strengthLabel(score) {
  const labels = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very strong'];
  return labels[Math.min(score, 5)];
}

function strengthColor(score) {
  const colors = ['#e53935', '#ef5350', '#ffa726', '#fdd835', '#66bb6a', '#43a047'];
  return colors[Math.min(score, 5)];
}

function generatePassword(length = 20) {
  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const digits = '0123456789';
  const special = '!@#$%^&*()-_=+[]{}|;:,.<>?';
  const all = upper + lower + digits + special;
  let pw = '';
  pw += upper[Math.floor(Math.random() * upper.length)];
  pw += lower[Math.floor(Math.random() * lower.length)];
  pw += digits[Math.floor(Math.random() * digits.length)];
  pw += special[Math.floor(Math.random() * special.length)];
  for (let i = pw.length; i < length; i++) pw += all[Math.floor(Math.random() * all.length)];
  return pw.split('').sort(() => Math.random() - 0.5).join('');
}

async function saveFormDraft() {
  if (editingId) return;
  await chrome.storage.local.set({
    [KEY_FORM_DRAFT]: { url: urlInput.value.trim(), email: emailInput.value.trim(), updatedAt: Date.now() }
  });
}

async function loadFormDraft() {
  const data = await chrome.storage.local.get(KEY_FORM_DRAFT);
  const draft = data[KEY_FORM_DRAFT];
  if (draft && draft.email) {
    if (!urlInput.value) urlInput.value = draft.url || '';
    emailInput.value = draft.email || '';
  }
}

async function clearFormDraft() {
  await chrome.storage.local.remove(KEY_FORM_DRAFT);
}

let _draftTimer = null;
function scheduleSaveDraft() {
  clearTimeout(_draftTimer);
  _draftTimer = setTimeout(saveFormDraft, 400);
}

async function copyToClipboard(text, label = '') {
  try {
    await navigator.clipboard.writeText(text);
    showStatus(label ? `Copied ${label}` : 'Copied to clipboard', 'info');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showStatus(label ? `Copied ${label}` : 'Copied to clipboard', 'info');
  }
}

async function loadSavedCredentials(filterText = '') {
  try {
    const { bySite, activeBySite } = await getState();
    savedCredentials.innerHTML = '';

    const siteKeys = Object.keys(bySite);
    const totalCount = siteKeys.reduce((sum, k) => sum + (Array.isArray(bySite[k]) ? bySite[k].length : 0), 0);
    credCount.textContent = totalCount;

    if (totalCount === 0) {
      savedCredentials.innerHTML = '<p class="no-data">No saved credentials. Add one above.</p>';
      return;
    }

    const filter = filterText.trim().toLowerCase();
    const currentSet = new Set(currentTabKeys);
    const orderedSiteKeys = [
      ...siteKeys.filter(k => currentSet.has(k)),
      ...siteKeys.filter(k => !currentSet.has(k)).sort(),
    ];

    for (const siteKey of orderedSiteKeys) {
      const creds = bySite[siteKey];
      if (!Array.isArray(creds) || creds.length === 0) continue;

      const filtered = filter ? creds.filter(c =>
        c.email.toLowerCase().includes(filter) ||
        siteKey.toLowerCase().includes(filter)
      ) : creds;

      if (filtered.length === 0 && filter) continue;

      const group = document.createElement('div');
      group.className = 'site-group';

      const title = document.createElement('div');
      title.className = 'site-title';
      title.textContent = siteKey;
      if (isMatchForCurrentTab(siteKey)) {
        const badge = document.createElement('span');
        badge.className = 'site-badge';
        badge.textContent = 'current';
        title.appendChild(badge);
      }
      group.appendChild(title);

      for (const cred of filtered) {
        const row = document.createElement('div');
        row.className = 'credential-item';
        if (editingId === cred.id && editingSiteKey === siteKey) row.classList.add('editing');

        const info = document.createElement('div');
        info.className = 'credential-info';

        const emailSpan = document.createElement('span');
        emailSpan.className = 'cred-email';
        emailSpan.textContent = cred.email;
        info.appendChild(emailSpan);

        const meta = document.createElement('div');
        meta.className = 'cred-meta';
        if (cred.lastUsedAt) {
          const used = document.createElement('span');
          used.textContent = `Used ${formatTime(cred.lastUsedAt)}`;
          meta.appendChild(used);
        }
        if (cred.createdAt) {
          const created = document.createElement('span');
          created.textContent = `Saved ${formatTime(cred.createdAt)}`;
          meta.appendChild(created);
        }
        info.appendChild(meta);

        const pwRow = document.createElement('div');
        pwRow.style.marginTop = '4px';
        pwRow.style.display = 'flex';
        pwRow.style.alignItems = 'center';
        pwRow.style.gap = '6px';

        const pwSpan = document.createElement('span');
        pwSpan.className = 'cred-pw';
        const pwVisible = sessionStorage.getItem(`pw_${cred.id}`) === 'true';
        pwSpan.textContent = pwVisible ? cred.password : '••••••••';
        pwRow.appendChild(pwSpan);

        const strength = getPasswordStrength(cred.password);
        if (strength > 0) {
          const bar = document.createElement('span');
          bar.style.display = 'inline-block';
          bar.style.width = '40px';
          bar.style.height = '4px';
          bar.style.borderRadius = '2px';
          bar.style.background = strengthColor(strength);
          bar.style.marginLeft = '4px';
          bar.title = strengthLabel(strength);
          pwRow.appendChild(bar);
        }

        info.appendChild(pwRow);

        const actions = document.createElement('div');
        actions.className = 'credential-actions';

        const fillBtn = document.createElement('button');
        fillBtn.className = 'btn-icon-action fill-btn';
        fillBtn.title = 'Use & Fill';
        fillBtn.innerHTML = '&#9654;';
        fillBtn.addEventListener('click', async () => {
          try {
            const tab = await getCurrentTab();
            if (!tab?.id || !tab?.url) { showStatus('No active tab found', 'error'); return; }
            await fillInTab(tab.id, { email: cred.email, password: cred.password });
            await updateLastUsed(siteKey, cred.id);
            const csk = currentTabKeys?.[0];
            if (csk && csk !== siteKey) {
              await copyCredentialToSite(csk, cred.email, cred.password);
              showStatus('Filled + saved for this site', 'success');
            } else {
              showStatus('Filled on the page', 'success');
            }
            loadSavedCredentials(searchInput.value);
          } catch (e) {
            showStatus('Fill failed: ' + e.message, 'error');
          }
        });

        const copyUserBtn = document.createElement('button');
        copyUserBtn.className = 'btn-icon-action copy-btn';
        copyUserBtn.title = 'Copy username';
        copyUserBtn.innerHTML = '&#128203;';
        copyUserBtn.addEventListener('click', () => copyToClipboard(cred.email, 'username'));

        const copyPwBtn = document.createElement('button');
        copyPwBtn.className = 'btn-icon-action copy-btn';
        copyPwBtn.title = 'Copy password';
        copyPwBtn.innerHTML = '&#128274;';
        copyPwBtn.addEventListener('click', () => copyToClipboard(cred.password, 'password'));

        const copyPairBtn = document.createElement('button');
        copyPairBtn.className = 'btn-icon-action copy-btn';
        copyPairBtn.title = 'Copy both (username + password)';
        copyPairBtn.innerHTML = '&#128209;';
        copyPairBtn.addEventListener('click', () => copyToClipboard(`${cred.email}\n${cred.password}`, 'both fields'));

        const togglePwBtn = document.createElement('button');
        togglePwBtn.className = 'btn-icon-action';
        togglePwBtn.title = pwVisible ? 'Hide password' : 'Show password';
        togglePwBtn.innerHTML = pwVisible ? '&#128065;' : '&#128064;';
        togglePwBtn.addEventListener('click', () => {
          const current = sessionStorage.getItem(`pw_${cred.id}`) === 'true';
          sessionStorage.setItem(`pw_${cred.id}`, current ? 'false' : 'true');
          loadSavedCredentials(searchInput.value);
        });

        const editBtn = document.createElement('button');
        editBtn.className = 'btn-icon-action';
        editBtn.title = 'Edit';
        editBtn.innerHTML = '&#9998;';
        editBtn.addEventListener('click', () => startEditing(siteKey, cred));

        const deleteBtn = document.createElement('button');
        deleteBtn.className = 'btn-icon-action delete-btn';
        deleteBtn.title = 'Delete';
        deleteBtn.innerHTML = '&#10005;';
        deleteBtn.addEventListener('click', async () => {
          const { bySite: bs, activeBySite: abs } = await getState();
          const arr = (bs[siteKey] || []).filter(c => c.id !== cred.id);
          if (arr.length === 0) { delete bs[siteKey]; delete abs[siteKey]; }
          else { bs[siteKey] = arr; if (abs[siteKey] === cred.id) abs[siteKey] = arr[0].id; }
          await setState(bs, abs);
          if (editingId === cred.id) cancelEditing();
          showStatus('Credential deleted', 'success');
          loadSavedCredentials(searchInput.value);
        });

        actions.append(fillBtn, copyUserBtn, copyPwBtn, copyPairBtn, togglePwBtn, editBtn, deleteBtn);
        row.appendChild(info);
        row.appendChild(actions);
        group.appendChild(row);
      }

      savedCredentials.appendChild(group);
    }

    if (savedCredentials.children.length === 0 && filter) {
      savedCredentials.innerHTML = '<p class="no-data">No matching credentials</p>';
    }
  } catch (error) {
    console.error('Error loading credentials:', error);
    savedCredentials.innerHTML = '<p class="no-data">Error loading credentials</p>';
  }
}

function startEditing(siteKey, cred) {
  editingId = cred.id;
  editingSiteKey = siteKey;
  urlInput.value = siteKey;
  emailInput.value = cred.email;
  passwordInput.value = cred.password;
  saveBtn.textContent = 'Update Credential';
  cancelEditBtn.style.display = 'inline-flex';
  document.querySelector('.section-header h3').textContent = 'Edit Credential';
  loadSavedCredentials(searchInput.value);
}

function cancelEditing() {
  editingId = null;
  editingSiteKey = null;
  urlInput.value = currentTabUrl ? `${safeParseUrl(currentTabUrl)?.origin || ''}${normalizePathname(safeParseUrl(currentTabUrl)?.pathname || '')}` : '';
  emailInput.value = '';
  passwordInput.value = '';
  saveBtn.textContent = 'Save Credential';
  cancelEditBtn.style.display = 'none';
  document.querySelector('.section-header h3').textContent = 'Add / Edit Credential';
  clearFormDraft();
  loadSavedCredentials(searchInput.value);
}

cancelEditBtn.addEventListener('click', cancelEditing);

saveBtn.addEventListener('click', async () => {
  const url = urlInput.value.trim();
  const email = emailInput.value.trim();
  const password = passwordInput.value.trim();

  if (!url || !email || !password) {
    showStatus('Please fill in all fields', 'error');
    return;
  }

  const candidates = getSiteKeyCandidates(url);
  if (candidates.length === 0) { showStatus('Invalid URL', 'error'); return; }
  const siteKey = candidates[0];

  try {
    const { bySite, activeBySite } = await getState();

    if (editingId && editingSiteKey) {
      const oldKey = editingSiteKey;
      let cred = null;
      if (bySite[oldKey]) {
        cred = bySite[oldKey].find(c => c.id === editingId);
        if (cred) {
          cred.email = email;
          cred.password = password;
          if (oldKey !== siteKey) {
            bySite[oldKey] = bySite[oldKey].filter(c => c.id !== editingId);
            if (bySite[oldKey].length === 0) { delete bySite[oldKey]; delete activeBySite[oldKey]; }
            cred.id = newId();
            cred.createdAt = Date.now();
            bySite[siteKey] = bySite[siteKey] || [];
            bySite[siteKey].push(cred);
            activeBySite[siteKey] = cred.id;
          }
        }
      }
      await setState(bySite, activeBySite);
      showStatus('Credential updated!', 'success');
      cancelEditing();
    } else {
      const cred = { id: newId(), email, password, createdAt: Date.now() };
      bySite[siteKey] = bySite[siteKey] || [];
      bySite[siteKey].push(cred);
      activeBySite[siteKey] = cred.id;
      await setState(bySite, activeBySite);
      showStatus('Credential saved!', 'success');
    }

    await loadSavedCredentials(searchInput.value);
    if (!editingId) {
      await clearFormDraft();
      emailInput.value = '';
      passwordInput.value = '';
    } else {
      await clearFormDraft();
    }
  } catch (error) {
    showStatus('Error saving credentials', 'error');
    console.error(error);
  }
});

searchInput.addEventListener('input', () => {
  loadSavedCredentials(searchInput.value);
});

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function timestampForFilename() {
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth()+1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function normalizeImportedState(obj) {
  const bySite = obj?.bySite && typeof obj.bySite === 'object' ? obj.bySite : null;
  const activeBySite = obj?.activeBySite && typeof obj.activeBySite === 'object' ? obj.activeBySite : {};
  if (!bySite) throw new Error('Invalid decrypted data');
  for (const [siteKey, list] of Object.entries(bySite)) {
    if (!Array.isArray(list)) { bySite[siteKey] = []; continue; }
    bySite[siteKey] = list.filter(c => c && typeof c.email === 'string' && typeof c.password === 'string').map(c => ({
      id: typeof c.id === 'string' ? c.id : newId(),
      email: c.email,
      password: c.password,
      createdAt: typeof c.createdAt === 'number' ? c.createdAt : Date.now(),
      lastUsedAt: typeof c.lastUsedAt === 'number' ? c.lastUsedAt : undefined,
    }));
  }
  return { bySite, activeBySite };
}

function mergeStates(existingBySite, existingActive, incomingBySite, incomingActive) {
  const bySite = { ...existingBySite };
  const activeBySite = { ...existingActive };
  for (const [siteKey, incomingCreds] of Object.entries(incomingBySite)) {
    const current = Array.isArray(bySite[siteKey]) ? bySite[siteKey] : [];
    const merged = [...current];
    for (const c of incomingCreds) {
      const dup = merged.some(x => x.email === c.email && x.password === c.password);
      if (!dup) merged.push({ ...c, id: newId() });
    }
    bySite[siteKey] = merged;
    if (incomingActive?.[siteKey]) activeBySite[siteKey] = incomingActive[siteKey];
  }
  return { bySite, activeBySite };
}

if (exportBtn) {
  exportBtn.addEventListener('click', async () => {
    try {
      await migrateStorageIfNeeded();
      const passphrase = prompt('Set a passphrase for encryption (do NOT forget it):');
      if (!passphrase) return;
      const passphrase2 = prompt('Confirm passphrase:');
      if (passphrase2 !== passphrase) { showStatus('Passphrase does not match', 'error'); return; }
      const { bySite, activeBySite } = await getState();
      const encrypted = await encryptJsonWithPassphrase({ schema: STORAGE_SCHEMA_VERSION, exportedAt: new Date().toISOString(), bySite, activeBySite }, passphrase);
      downloadJson(`afl-backup-${timestampForFilename()}.json`, encrypted);
      showStatus('Encrypted export downloaded', 'success');
    } catch (e) { console.error(e); showStatus('Export failed', 'error'); }
  });
}

if (importBtn && importFile) {
  importBtn.addEventListener('click', () => { importFile.value = ''; importFile.click(); });
  importFile.addEventListener('change', async () => {
    const file = importFile.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const envelope = JSON.parse(text);
      const passphrase = prompt('Enter passphrase to decrypt this backup:');
      if (!passphrase) return;
      const decrypted = await decryptJsonWithPassphrase(envelope, passphrase);
      const incoming = normalizeImportedState(decrypted);
      await migrateStorageIfNeeded();
      const existing = await getState();
      const overwrite = confirm('Overwrite existing saved credentials?\nOK = Overwrite\nCancel = Merge');
      const next = overwrite ? incoming : mergeStates(existing.bySite, existing.activeBySite, incoming.bySite, incoming.activeBySite);
      await setState(next.bySite, next.activeBySite);
      await loadSavedCredentials(searchInput.value);
      showStatus('Import completed', 'success');
    } catch (e) { console.error(e); showStatus('Import failed (wrong passphrase or file)', 'error'); }
  });
}

clearBtn.addEventListener('click', async () => {
  if (confirm('Are you sure you want to clear all saved credentials?')) {
    await chrome.storage.local.clear();
    cancelEditing();
    showStatus('All credentials cleared', 'success');
    await init();
  }
});

refreshBtn.addEventListener('click', () => {
  init();
  showStatus('Refreshed', 'info');
});

togglePasswordBtn.addEventListener('click', () => {
  const isPw = passwordInput.type === 'password';
  passwordInput.type = isPw ? 'text' : 'password';
  togglePasswordBtn.innerHTML = isPw ? '&#128064;' : '&#128065;';
});

generatePasswordBtn.addEventListener('click', () => {
  const pw = generatePassword();
  passwordInput.value = pw;
  passwordInput.type = 'text';
  togglePasswordBtn.innerHTML = '&#128064;';
  scheduleSaveDraft();
  showStatus('Strong password generated!', 'info');
});

urlInput.addEventListener('input', scheduleSaveDraft);
emailInput.addEventListener('input', scheduleSaveDraft);

window.addEventListener('blur', saveFormDraft);

// Auto-fill toggle
autoFillToggle.addEventListener('change', async () => {
  await chrome.storage.local.set({ [KEY_AUTOFILL]: autoFillToggle.checked });
  // Notify content script
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id) {
    chrome.tabs.sendMessage(tab.id, { action: 'setAutoFill', enabled: autoFillToggle.checked }).catch(() => {});
  }
  showStatus(autoFillToggle.checked ? 'Auto-fill enabled' : 'Auto-fill disabled', 'info');
});

// data.json sync - Load
syncLoadBtn.addEventListener('click', async () => {
  try {
    const url = chrome.runtime.getURL('data.json');
    const resp = await fetch(url);
    if (!resp.ok) throw new Error('data.json not found in extension directory');
    const data = await resp.json();
    const incoming = normalizeImportedState(data);
    await migrateStorageIfNeeded();
    const existing = await getState();
    const overwrite = confirm('Load from data.json?\nOK = Overwrite existing\nCancel = Merge with existing');
    const next = overwrite ? incoming : mergeStates(existing.bySite, existing.activeBySite, incoming.bySite, incoming.activeBySite);
    await setState(next.bySite, next.activeBySite);
    await loadSavedCredentials(searchInput.value);
    showStatus('Loaded from data.json', 'success');
  } catch (e) {
    console.error(e);
    showStatus('Failed to load data.json: ' + e.message, 'error');
  }
});

// data.json sync - Save
syncSaveBtn.addEventListener('click', async () => {
  try {
    const { bySite, activeBySite } = await getState();
    const payload = {
      schema: STORAGE_SCHEMA_VERSION,
      exportedAt: new Date().toISOString(),
      bySite,
      activeBySite,
    };
    downloadJson('data.json', payload);
    showStatus('data.json downloaded. Replace the file in the extension directory to sync.', 'success');
  } catch (e) {
    console.error(e);
    showStatus('Failed to save data.json', 'error');
  }
});

async function init() {
  await migrateStorageIfNeeded();

  const tab = await getCurrentTab();
  currentTabUrl = tab?.url || null;
  currentTabKeys = currentTabUrl ? getSiteKeyCandidates(currentTabUrl) : [];

  if (currentTabUrl) {
    const u = safeParseUrl(currentTabUrl);
    if (u) urlInput.value = `${u.origin}${normalizePathname(u.pathname)}`;
    else urlInput.value = currentTabUrl;
  }

  // Restore form draft (so partial input survives popup close/reopen)
  await loadFormDraft();

  // Load auto-fill setting
  const state = await getState();
  autoFillToggle.checked = state.autoFillEnabled;

  await loadSavedCredentials();

  // Hide status after init
  setTimeout(() => { status.style.display = 'none'; }, 200);
}

init();
