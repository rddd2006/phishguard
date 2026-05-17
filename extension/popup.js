const API_BASE      = 'http://localhost:8000/api/v1'
const DASHBOARD_BASE = 'http://localhost:5173'

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  return tab
}

function renderResult(data, url) {
  const verdict  = data.verdict ?? 'unknown'
  const score    = data.final_risk_score ?? 0
  const reasons  = (data.reasons ?? []).slice(0, 3)
  const scanId   = data.scan_id

  const content = document.getElementById('content')
  content.innerHTML = `
    <div class="url-box">${escHtml(truncate(url, 60))}</div>
    <div class="verdict-row">
      <span class="score score-${verdict}">${score}</span>
      <div>
        <span class="badge badge-${verdict}">${verdict}</span>
        <p style="color:#475569;font-size:11px;margin-top:4px">Risk Score / 100</p>
      </div>
    </div>
    <div class="reasons">
      <p>Why</p>
      <ul>${reasons.map(r => `<li>${escHtml(r)}</li>`).join('')}</ul>
    </div>
    <div class="actions">
      <button class="btn-rescan" id="btnRescan">Re-scan</button>
      ${scanId
        ? `<button class="btn-report" id="btnReport">Full Report</button>`
        : ''}
    </div>
  `

  document.getElementById('btnRescan')?.addEventListener('click', () => rescan(url))
  document.getElementById('btnReport')?.addEventListener('click', () => {
    chrome.tabs.create({ url: `${DASHBOARD_BASE}/scans/${scanId}` })
    window.close()
  })
}

function renderError(msg) {
  document.getElementById('content').innerHTML =
    `<p class="error-msg">⚠ ${escHtml(msg)}</p>
     <p style="color:#475569;font-size:11px;margin-top:6px">Is the PhishGuard backend running on port 8000?</p>`
}

async function rescan(url) {
  document.getElementById('content').innerHTML = '<p class="loading">Scanning…</p>'
  try {
    const res  = await fetch(`${API_BASE}/scans`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url, include_live_cti: true }),
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    renderResult(data, url)
  } catch (err) {
    renderError(err.message)
  }
}

async function init() {
  const tab = await getCurrentTab()
  const url = tab?.url ?? ''

  const IGNORED = ['chrome:', 'edge:', 'about:', 'file:', 'chrome-extension:']
  if (IGNORED.some(s => url.startsWith(s))) {
    document.getElementById('content').innerHTML =
      '<p class="loading">No scannable URL on this page.</p>'
    return
  }

  // Try to get cached result from storage
  const stored = await chrome.storage.local.get(`scan:${tab.id}`)
  const cached = stored[`scan:${tab.id}`]
  if (cached && cached.raw_url === url && !cached.error) {
    renderResult(cached, url)
  } else {
    rescan(url)
  }
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

function truncate(str, max) {
  return str.length > max ? str.slice(0, max) + '…' : str
}

init()
