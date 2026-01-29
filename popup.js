// DOM elements
const urlInput = document.getElementById('url');
const emailInput = document.getElementById('email');
const passwordInput = document.getElementById('password');
const saveBtn = document.getElementById('saveBtn');
const clearBtn = document.getElementById('clearBtn');
const savedCredentials = document.getElementById('savedCredentials');
const status = document.getElementById('status');
const exportBtn = document.getElementById('exportBtn');
const importBtn = document.getElementById('importBtn');
const importFile = document.getElementById('importFile');

const STORAGE_SCHEMA_VERSION = 1;
const KEY_SCHEMA = 'afl_schema_version';
const KEY_BY_SITE = 'afl_credentials_by_site';
const KEY_ACTIVE_BY_SITE = 'afl_active_by_site';

let currentTabUrl = null;
let currentTabKeys = [];

function showStatus(message, type = 'success') {
  status.textContent = message;
  status.className = `status ${type}`;
  status.style.display = 'block';
  setTimeout(() => {
    status.style.display = 'none';
  }, 3000);
}

function safeParseUrl(maybeUrl) {
  try {
    return new URL(maybeUrl);
  } catch {
    return null;
  }
}

function normalizePathname(pathname) {
  if (!pathname) return '/';
  // remove trailing slashes except root
  const trimmed = pathname.replace(/\/+$/, '');
  return trimmed.length ? trimmed : '/';
}

function getSiteKeyCandidates(urlString) {
  const u = safeParseUrl(urlString);
  if (!u) return [];
  const origin = u.origin;
  const path = normalizePathname(u.pathname);
  return [`${origin}${path}`, origin];
}

function newId() {
  return `c_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

function bytesToB64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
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
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 200000,
      hash: 'SHA-256',
    },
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
  const plaintext = enc.encode(JSON.stringify(obj));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
  );

  return {
    format: 'AFL_BACKUP',
    v: 1,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 200000, salt: bytesToB64(salt) },
    cipher: { name: 'AES-GCM', iv: bytesToB64(iv) },
    ct: bytesToB64(ciphertext),
    createdAt: new Date().toISOString(),
  };
}

async function decryptJsonWithPassphrase(envelope, passphrase) {
  if (!envelope || envelope.format !== 'AFL_BACKUP' || envelope.v !== 1) {
    throw new Error('Invalid backup file');
  }
  const salt = b64ToBytes(envelope.kdf?.salt || '');
  const iv = b64ToBytes(envelope.cipher?.iv || '');
  const ct = b64ToBytes(envelope.ct || '');
  if (!salt.length || !iv.length || !ct.length) throw new Error('Invalid backup fields');

  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const plaintextBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  const dec = new TextDecoder();
  return JSON.parse(dec.decode(new Uint8Array(plaintextBuf)));
}

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

function isMatchForCurrentTab(siteKey) {
  if (!currentTabKeys?.length) return false;
  return currentTabKeys.includes(siteKey);
}

async function migrateStorageIfNeeded() {
  const all = await chrome.storage.local.get(null);

  // If already migrated, do nothing.
  if (all[KEY_SCHEMA] === STORAGE_SCHEMA_VERSION) return;

  // Detect old schema: arbitrary keys that look like URLs with {email,password}
  const bySite = {};
  const activeBySite = {};
  const keysToRemove = [];

  for (const [k, v] of Object.entries(all)) {
    if (k === KEY_SCHEMA || k === KEY_BY_SITE || k === KEY_ACTIVE_BY_SITE) continue;
    if (!v || typeof v !== 'object') continue;
    if (typeof v.email !== 'string' || typeof v.password !== 'string') continue;
    const urlObj = safeParseUrl(k);
    if (!urlObj) continue;

    const siteKey = `${urlObj.origin}${normalizePathname(urlObj.pathname)}`;
    const cred = {
      id: newId(),
      email: v.email,
      password: v.password,
      createdAt: Date.now(),
    };

    bySite[siteKey] = bySite[siteKey] || [];
    bySite[siteKey].push(cred);
    activeBySite[siteKey] = cred.id;
    keysToRemove.push(k);
  }

  await chrome.storage.local.set({
    [KEY_SCHEMA]: STORAGE_SCHEMA_VERSION,
    [KEY_BY_SITE]: bySite,
    [KEY_ACTIVE_BY_SITE]: activeBySite,
  });

  if (keysToRemove.length) {
    await chrome.storage.local.remove(keysToRemove);
  }
}

async function getState() {
  const data = await chrome.storage.local.get([KEY_BY_SITE, KEY_ACTIVE_BY_SITE, KEY_SCHEMA]);
  return {
    schema: data[KEY_SCHEMA] || 0,
    bySite: data[KEY_BY_SITE] || {},
    activeBySite: data[KEY_ACTIVE_BY_SITE] || {},
  };
}

async function setState(bySite, activeBySite) {
  await chrome.storage.local.set({
    [KEY_SCHEMA]: STORAGE_SCHEMA_VERSION,
    [KEY_BY_SITE]: bySite,
    [KEY_ACTIVE_BY_SITE]: activeBySite,
  });
}

async function setActive(siteKey, credentialId) {
  const { bySite, activeBySite } = await getState();
  if (!bySite[siteKey]?.some((c) => c.id === credentialId)) return;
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
    const activeId = activeBySite[key];
    const active = creds.find((c) => c.id === activeId);
    return active || creds[0];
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

// Function to fill credentials (runs in page context)
function fillCredentials(credentials) {
  if (!credentials || !credentials.email || !credentials.password) return;

  const emailSelectors = [
    'input[type="email"]',
    'input[name="email"]',
    'input[name="username"]',
    'input[name="user"]',
    'input[id="email"]',
    'input[id="username"]',
    'input[placeholder*="email" i]',
    'input[placeholder*="username" i]',
  ];

  const passwordSelectors = [
    'input[type="password"]',
    'input[name="password"]',
    'input[id="password"]',
  ];

  let emailField = null;
  let passwordField = null;

  for (const selector of emailSelectors) {
    emailField = document.querySelector(selector);
    if (emailField) break;
  }

  for (const selector of passwordSelectors) {
    passwordField = document.querySelector(selector);
    if (passwordField) break;
  }

  if (!emailField || !passwordField) {
    console.log('Auto Fill Login: could not find email or password fields');
    return;
  }

  emailField.value = credentials.email;
  emailField.dispatchEvent(new Event('input', { bubbles: true }));
  emailField.dispatchEvent(new Event('change', { bubbles: true }));

  passwordField.value = credentials.password;
  passwordField.dispatchEvent(new Event('input', { bubbles: true }));
  passwordField.dispatchEvent(new Event('change', { bubbles: true }));

  emailField.focus();
  passwordField.focus();
}

async function loadSavedCredentials() {
  try {
    const { bySite, activeBySite } = await getState();
    savedCredentials.innerHTML = '';

    const siteKeys = Object.keys(bySite);
    if (siteKeys.length === 0) {
      savedCredentials.innerHTML = '<p class="no-data">No saved credentials</p>';
      return;
    }

    // Show current site first, then the rest.
    const currentSet = new Set(currentTabKeys);
    const orderedSiteKeys = [
      ...siteKeys.filter((k) => currentSet.has(k)),
      ...siteKeys.filter((k) => !currentSet.has(k)).sort(),
    ];

    for (const siteKey of orderedSiteKeys) {
      const creds = bySite[siteKey];
      if (!Array.isArray(creds) || creds.length === 0) continue;

      const group = document.createElement('div');
      group.className = 'site-group';

      const title = document.createElement('div');
      title.className = 'site-title';
      title.textContent = siteKey + (isMatchForCurrentTab(siteKey) ? ' (current)' : '');
      group.appendChild(title);

      for (const cred of creds) {
        const row = document.createElement('div');
        row.className = 'credential-item';

        const info = document.createElement('div');
        info.className = 'credential-info';
        info.innerHTML = `
          <strong>${cred.email}</strong>
          <span>${siteKey}</span>
        `;

        const actions = document.createElement('div');
        actions.className = 'credential-actions';

        const useFillBtn = document.createElement('button');
        useFillBtn.className = 'btn btn-small btn-success btn-inline';
        useFillBtn.textContent = 'Use & Fill';
        useFillBtn.addEventListener('click', async () => {
          try {
            const tab = await getCurrentTab();
            if (!tab?.id || !tab?.url) {
              showStatus('No active tab found', 'error');
              return;
            }

            // Always allow filling on any page.
            await fillInTab(tab.id, { email: cred.email, password: cred.password });

            // Convenience: if you're on a different site/page, copy this credential to the current site
            // so next time it's available without hunting for it.
            const currentSiteKey = currentTabKeys?.[0] || null;
            if (currentSiteKey && currentSiteKey !== siteKey) {
              await copyCredentialToSite(currentSiteKey, cred.email, cred.password);
              showStatus('Filled + saved for this site', 'success');
            } else {
              showStatus('Filled on the page', 'success');
            }

            loadSavedCredentials();
          } catch (e) {
            showStatus('Fill failed (reload the extension and try again)', 'error');
            console.error(e);
          }
        });

        const deleteBtn = document.createElement('button');
        deleteBtn.className = 'btn btn-small btn-danger btn-inline';
        deleteBtn.textContent = 'Delete';
        deleteBtn.addEventListener('click', async () => {
          const { bySite: bs, activeBySite: abs } = await getState();
          const arr = (bs[siteKey] || []).filter((c) => c.id !== cred.id);
          if (arr.length === 0) {
            delete bs[siteKey];
            delete abs[siteKey];
          } else {
            bs[siteKey] = arr;
            if (abs[siteKey] === cred.id) {
              abs[siteKey] = arr[0].id;
            }
          }
          await setState(bs, abs);
          showStatus('Credential deleted', 'success');
          loadSavedCredentials();
        });

        actions.appendChild(useFillBtn);
        actions.appendChild(deleteBtn);

        row.appendChild(info);
        row.appendChild(actions);
        group.appendChild(row);
      }

      savedCredentials.appendChild(group);
    }
  } catch (error) {
    console.error('Error loading credentials:', error);
  }
}

saveBtn.addEventListener('click', async () => {
  const url = urlInput.value.trim();
  const email = emailInput.value.trim();
  const password = passwordInput.value.trim();

  if (!url || !email || !password) {
    showStatus('Please fill in all fields', 'error');
    return;
  }

  const candidates = getSiteKeyCandidates(url);
  if (candidates.length === 0) {
    showStatus('Invalid URL', 'error');
    return;
  }

  // Save to the most specific key (origin+pathname).
  const siteKey = candidates[0];

  try {
    const { bySite, activeBySite } = await getState();
    const cred = { id: newId(), email, password, createdAt: Date.now() };
    bySite[siteKey] = bySite[siteKey] || [];
    bySite[siteKey].push(cred);
    activeBySite[siteKey] = cred.id;
    await setState(bySite, activeBySite);

    showStatus('Credentials saved!', 'success');
    await loadSavedCredentials();
  } catch (error) {
    showStatus('Error saving credentials', 'error');
    console.error(error);
  }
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
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function normalizeImportedState(obj) {
  const bySite = obj?.bySite && typeof obj.bySite === 'object' ? obj.bySite : null;
  const activeBySite = obj?.activeBySite && typeof obj.activeBySite === 'object' ? obj.activeBySite : {};
  if (!bySite) throw new Error('Invalid decrypted data');

  // Ensure each credential has required fields.
  for (const [siteKey, list] of Object.entries(bySite)) {
    if (!Array.isArray(list)) {
      bySite[siteKey] = [];
      continue;
    }
    bySite[siteKey] = list
      .filter((c) => c && typeof c.email === 'string' && typeof c.password === 'string')
      .map((c) => ({
        id: typeof c.id === 'string' ? c.id : newId(),
        email: c.email,
        password: c.password,
        createdAt: typeof c.createdAt === 'number' ? c.createdAt : Date.now(),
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
      // Avoid exact duplicates (same email + password) for the same site.
      const dup = merged.some((x) => x.email === c.email && x.password === c.password);
      if (!dup) merged.push({ ...c, id: newId() });
    }

    bySite[siteKey] = merged;
    // Prefer incoming active if present.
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
      if (passphrase2 !== passphrase) {
        showStatus('Passphrase does not match', 'error');
        return;
      }

      const { bySite, activeBySite } = await getState();
      const payload = {
        schema: STORAGE_SCHEMA_VERSION,
        exportedAt: new Date().toISOString(),
        bySite,
        activeBySite,
      };

      const encrypted = await encryptJsonWithPassphrase(payload, passphrase);
      downloadJson(`afl-backup-${timestampForFilename()}.json`, encrypted);
      showStatus('Encrypted export downloaded', 'success');
    } catch (e) {
      console.error(e);
      showStatus('Export failed', 'error');
    }
  });
}

if (importBtn && importFile) {
  importBtn.addEventListener('click', () => {
    importFile.value = '';
    importFile.click();
  });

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

      let next;
      if (overwrite) {
        next = incoming;
      } else {
        next = mergeStates(existing.bySite, existing.activeBySite, incoming.bySite, incoming.activeBySite);
      }

      await setState(next.bySite, next.activeBySite);
      await loadSavedCredentials();
      showStatus('Import completed', 'success');
    } catch (e) {
      console.error(e);
      showStatus('Import failed (wrong passphrase or file)', 'error');
    }
  });
}

clearBtn.addEventListener('click', async () => {
  if (confirm('Are you sure you want to clear all saved credentials?')) {
    await chrome.storage.local.clear();
    showStatus('All credentials cleared', 'success');
    await init();
  }
});

async function init() {
  // Migrate older storage format (if any).
  await migrateStorageIfNeeded();

  // Auto-set URL from current tab.
  const tab = await getCurrentTab();
  currentTabUrl = tab?.url || null;
  currentTabKeys = currentTabUrl ? getSiteKeyCandidates(currentTabUrl) : [];

  if (currentTabUrl) {
    const u = safeParseUrl(currentTabUrl);
    if (u) {
      // remove hash/query for saving convenience
      urlInput.value = `${u.origin}${normalizePathname(u.pathname)}`;
    } else {
      urlInput.value = currentTabUrl;
    }
  }

  await loadSavedCredentials();
}

init();
