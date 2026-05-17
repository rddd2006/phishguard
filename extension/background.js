/**
 * PhishGuard Background Service Worker (Manifest V3)
 *
 * Listens for tab updates and scans URLs via the PhishGuard backend.
 * Results are stored in chrome.storage.local and the badge is updated.
 */

const API_BASE = 'http://localhost:8000/api/v1'

const BADGE_COLORS = {
  benign:     '#10b981',
  suspicious: '#f59e0b',
  malicious:  '#ef4444',
  unknown:    '#6b7280',
}

const IGNORED_SCHEMES = ['chrome:', 'edge:', 'about:', 'file:', 'chrome-extension:']

function isScannable(url) {
  if (!url) return false
  return !IGNORED_SCHEMES.some(s => url.startsWith(s))
}

async function scanUrl(tabId, url) {
  try {
    const res = await fetch(`${API_BASE}/scans`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url, include_live_cti: true }),
    })

    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()

    // Store result
    await chrome.storage.local.set({ [`scan:${tabId}`]: data })

    // Update badge
    const verdict = data.verdict ?? 'unknown'
    const color   = BADGE_COLORS[verdict] ?? BADGE_COLORS.unknown
    const score   = data.final_risk_score ?? '?'

    await chrome.action.setBadgeText({ tabId, text: String(score) })
    await chrome.action.setBadgeBackgroundColor({ tabId, color })

    // Show warning page for malicious URLs
    if (verdict === 'malicious') {
      const warningUrl =
        chrome.runtime.getURL('warning.html') +
        '?scan_id=' + encodeURIComponent(data.scan_id) +
        '&url='     + encodeURIComponent(url) +
        '&score='   + encodeURIComponent(score)
      chrome.tabs.update(tabId, { url: warningUrl })
    }

  } catch (err) {
    await chrome.action.setBadgeText({ tabId, text: '?' })
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' })
    await chrome.storage.local.set({
      [`scan:${tabId}`]: { error: err.message, raw_url: url, verdict: 'unknown' }
    })
  }
}

// Scan on navigation complete
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url && isScannable(tab.url)) {
    scanUrl(tabId, tab.url)
  }
})

// Clear badge when tab is closed
chrome.tabs.onRemoved.addListener(tabId => {
  chrome.storage.local.remove(`scan:${tabId}`)
})
