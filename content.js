(function() {
  'use strict';

  function fillCredentials(credentials) {
    if (!credentials || !credentials.email || !credentials.password) {
      return false;
    }

    const emailSelectors = [
      'input[type="email"]',
      'input[name="email"]',
      'input[name="username"]',
      'input[name="user"]',
      'input[id="email"]',
      'input[id="username"]',
      'input[id="user"]',
      'input[placeholder*="email" i]',
      'input[placeholder*="username" i]',
      'input[placeholder*="user" i]'
    ];

    const passwordSelectors = [
      'input[type="password"]',
      'input[name="password"]',
      'input[name="pass"]',
      'input[id="password"]',
      'input[id="pass"]'
    ];

    let emailField = null;
    let passwordField = null;

    for (const selector of emailSelectors) {
      const fields = document.querySelectorAll(selector);
      for (const field of fields) {
        if (field.type !== 'password' && field.type !== 'hidden') {
          emailField = field;
          break;
        }
      }
      if (emailField) break;
    }

    for (const selector of passwordSelectors) {
      passwordField = document.querySelector(selector);
      if (passwordField) break;
    }

    if (emailField && passwordField) {
      emailField.value = credentials.email;
      emailField.dispatchEvent(new Event('input', { bubbles: true }));
      emailField.dispatchEvent(new Event('change', { bubbles: true }));

      passwordField.value = credentials.password;
      passwordField.dispatchEvent(new Event('input', { bubbles: true }));
      passwordField.dispatchEvent(new Event('change', { bubbles: true }));

      emailField.focus();
      passwordField.focus();
      emailField.blur();
      passwordField.blur();

      return true;
    }

    return false;
  }

  function safeParseUrl(maybeUrl) {
    try { return new URL(maybeUrl); } catch { return null; }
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

  function getParentForm(element) {
    if (!element) return null;
    let el = element.parentElement;
    while (el) {
      if (el.tagName === 'FORM') return el;
      el = el.parentElement;
    }
    return null;
  }

  function tryAutoFill() {
    chrome.storage.local.get(
      ['afl_credentials_by_site', 'afl_active_by_site', 'afl_autofill_enabled'],
      (data) => {
        if (!data.afl_autofill_enabled) return;

        const bySite = data.afl_credentials_by_site || {};
        const activeBySite = data.afl_active_by_site || {};
        const candidates = getSiteKeyCandidates(window.location.href);

        let selected = null;
        for (const key of candidates) {
          const creds = bySite[key];
          if (!Array.isArray(creds) || creds.length === 0) continue;
          const activeId = activeBySite[key];
          selected = creds.find(c => c.id === activeId) || creds[0];
          break;
        }

        if (selected) {
          fillCredentials({ email: selected.email, password: selected.password });
        }
      }
    );
  }

  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'fillCredentials') {
      if (request.credentials && request.credentials.email && request.credentials.password) {
        sendResponse({ success: fillCredentials(request.credentials) });
        return true;
      }

      chrome.storage.local.get(
        ['afl_credentials_by_site', 'afl_active_by_site'],
        (data) => {
          const bySite = data.afl_credentials_by_site || {};
          const activeBySite = data.afl_active_by_site || {};
          const candidates = getSiteKeyCandidates(window.location.href);

          let selected = null;
          for (const key of candidates) {
            const creds = bySite[key];
            if (!Array.isArray(creds) || creds.length === 0) continue;
            const activeId = activeBySite[key];
            selected = creds.find(c => c.id === activeId) || creds[0];
            break;
          }

          if (!selected) {
            sendResponse({ success: false, message: 'No credentials found' });
            return;
          }

          sendResponse({ success: fillCredentials({ email: selected.email, password: selected.password }) });
        }
      );
      return true;
    }

    if (request.action === 'setAutoFill') {
      // Setting is stored in popup, no action needed here
      sendResponse({ ok: true });
      return true;
    }
  });

  let autoFillAttempted = false;

  window.addEventListener('load', () => {
    setTimeout(() => {
      if (!autoFillAttempted) {
        autoFillAttempted = true;
        tryAutoFill();
      }
    }, 600);
  });

  const observer = new MutationObserver(() => {
    if (!autoFillAttempted && document.readyState === 'complete') {
      autoFillAttempted = true;
      setTimeout(tryAutoFill, 400);
    }
  });
  observer.observe(document.body || document.documentElement, { childList: true, subtree: true, once: true });

  setTimeout(() => {
    if (!autoFillAttempted) {
      autoFillAttempted = true;
      tryAutoFill();
    }
  }, 2000);

})();
