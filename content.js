// Content script that runs on pages to auto-fill credentials
// This script automatically detects login forms and can fill them

(function() {
  'use strict';

  // Function to fill credentials
  function fillCredentials(credentials) {
    if (!credentials || !credentials.email || !credentials.password) {
      return false;
    }

    // Find email/username input fields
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

    // Find password input fields
    const passwordSelectors = [
      'input[type="password"]',
      'input[name="password"]',
      'input[name="pass"]',
      'input[id="password"]',
      'input[id="pass"]'
    ];

    let emailField = null;
    let passwordField = null;

    // Try to find email field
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

    // Try to find password field
    for (const selector of passwordSelectors) {
      passwordField = document.querySelector(selector);
      if (passwordField) break;
    }

    if (emailField && passwordField) {
      // Fill email
      emailField.value = credentials.email;
      emailField.dispatchEvent(new Event('input', { bubbles: true }));
      emailField.dispatchEvent(new Event('change', { bubbles: true }));

      // Fill password
      passwordField.value = credentials.password;
      passwordField.dispatchEvent(new Event('input', { bubbles: true }));
      passwordField.dispatchEvent(new Event('change', { bubbles: true }));

      // Trigger focus events for frameworks that need them
      emailField.focus();
      passwordField.focus();
      emailField.blur();
      passwordField.blur();

      return true;
    }

    return false;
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

  // Listen for messages from popup
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'fillCredentials') {
      // If popup passed credentials directly, just fill.
      if (request.credentials && request.credentials.email && request.credentials.password) {
        const success = fillCredentials(request.credentials);
        sendResponse({ success });
        return true;
      }

      // Otherwise, use the new storage schema (by site key + active selection).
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
            selected = creds.find((c) => c.id === activeId) || creds[0];
            break;
          }

          if (!selected) {
            sendResponse({ success: false, message: 'No credentials found' });
            return;
          }

          const success = fillCredentials({
            email: selected.email,
            password: selected.password,
          });
          sendResponse({ success });
        }
      );

      return true; // Keep message channel open for async response
    }
  });

  // Auto-fill on page load if credentials exist
  window.addEventListener('load', () => {
    setTimeout(() => {
      chrome.storage.local.get(null, (items) => {
        const currentUrl = window.location.href;
        
        // Check if auto-fill is enabled (you can add a toggle in popup)
        // For now, we'll just prepare the page but not auto-fill automatically
        // User can click the button in popup to fill
        
        // Find matching credentials
        for (const [url, data] of Object.entries(items)) {
          if (currentUrl.includes(url.replace(/^https?:\/\//, '').replace(/\/$/, '')) || 
              currentUrl === url) {
            // Optionally auto-fill here if you want automatic filling
            // fillCredentials(data);
            break;
          }
        }
      });
    }, 500);
  });

})();
