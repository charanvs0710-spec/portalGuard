/**
 * PortalGuard Manifest V3 Service Worker (Least-Privilege).
 * Uses ONLY activeTab, sidePanel, and storage.
 * Does NOT request <all_urls>, cookies, webRequest, or browsing history.
 */

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch(() => {
    // Supported in Chrome 116+; fail quietly on older engines
  });

/**
 * Injects the metadata-only form inspector into the ACTIVE tab only
 * after explicit user action, never reading input `.value` properties.
 */
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'PG_INSPECT_ACTIVE_TAB') {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs[0];
      if (!tab?.id || !tab.url) {
        sendResponse({ ok: false, error: 'No active inspectable tab.' });
        return;
      }
      if (!/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Browser internal pages cannot be inspected.' });
        return;
      }

      try {
        const [{ result }] = await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: () => {
            // STRICT FIREWALL: Never read el.value, cookies, localStorage, or tokens.
            const inputs = Array.from(document.querySelectorAll('input, select, textarea')).slice(0, 40);
            const fields = inputs.map((el, idx) => {
              const id = el.id || el.getAttribute('name') || `field-${idx}`;
              const labelEl = el.id ? document.querySelector(`label[for="${CSS.escape(el.id)}"]`) : null;
              const parentLabel = el.closest('label');
              const label = (labelEl?.textContent || parentLabel?.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 120);
              return {
                id: String(id).slice(0, 100),
                name: String(el.getAttribute('name') || '').slice(0, 100),
                label,
                type: String(el.getAttribute('type') || el.tagName.toLowerCase()).slice(0, 40),
                autocomplete: String(el.getAttribute('autocomplete') || '').slice(0, 60),
                placeholder: String(el.getAttribute('placeholder') || '').slice(0, 120),
                required: el.hasAttribute('required'),
              };
            });
            return {
              url: window.location.href,
              title: document.title.slice(0, 160),
              fields,
            };
          },
        });
        sendResponse({ ok: true, data: result });
      } catch (err) {
        sendResponse({
          ok: false,
          error: 'Could not inspect active tab metadata. Reload the page or try clicking the PortalGuard icon again.',
        });
      }
    });
    return true;
  }
  return false;
});
