const API_BASE = 'http://127.0.0.1:4100';

const statusEl = document.getElementById('status');
const domainEl = document.getElementById('domain');
const summaryEl = document.getElementById('summary');
const detailsEl = document.getElementById('details');
const scanBtn = document.getElementById('scanBtn');

function setStatus(label, verdictClass = '') {
  statusEl.textContent = label;
  statusEl.className = verdictClass ? `badge ${verdictClass}` : 'badge';
}

scanBtn.addEventListener('click', () => {
  setStatus('Scanning…');
  detailsEl.style.display = 'none';

  chrome.runtime.sendMessage({ type: 'PG_INSPECT_ACTIVE_TAB' }, async (reply) => {
    if (!reply?.ok || !reply.data) {
      setStatus('Unavailable');
      summaryEl.textContent = reply?.error || 'Unable to inspect the active tab.';
      return;
    }

    const { url, fields } = reply.data;
    domainEl.textContent = url;

    try {
      const res = await fetch(`${API_BASE}/api/investigate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url,
          fields: Array.isArray(fields) ? fields : [],
          storeHistory: false,
        }),
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }

      const data = await res.json();
      const report = data.report;

      setStatus(`${report.verdict} (${report.confidence})`, report.verdict);
      domainEl.textContent = report.domain;
      summaryEl.textContent = report.summary;

      detailsEl.style.display = 'block';
      detailsEl.textContent = '';

      const action = document.createElement('p');
      action.style.margin = '0 0 6px';
      action.style.color = '#0f172a';
      action.style.fontWeight = '600';
      action.textContent = `Next step: ${report.recommendedAction}`;
      detailsEl.appendChild(action);

      const forms = document.createElement('p');
      forms.style.margin = '0';
      forms.textContent = `Visible fields: ${report.formInspection.totalFields} (${report.formInspection.sensitiveCount} sensitive — values excluded).`;
      detailsEl.appendChild(forms);
    } catch {
      setStatus('Offline', 'Unverified');
      summaryEl.textContent =
        'PortalGuard backend (http://127.0.0.1:4100) is unreachable. Start it with "npm run dev:backend" or use the simulated web prototype.';
    }
  });
});
