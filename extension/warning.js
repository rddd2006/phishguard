const params = new URLSearchParams(location.search)
const url    = params.get('url')    ?? '(unknown)'
const score  = params.get('score')  ?? '?'
const scanId = params.get('scan_id')

document.getElementById('urlDisplay').textContent = url
document.getElementById('score').textContent      = score

document.getElementById('btnContinue').addEventListener('click', () => {
  // Navigate to original URL — user accepts risk
  if (url && url !== '(unknown)') {
    location.href = url
  } else {
    history.back()
  }
})
