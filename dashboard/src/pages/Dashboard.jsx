import { useState, useEffect } from 'react'
import { getStats, scanUrl } from '../api/client'
import StatCard from '../components/StatCard'
import RiskDistributionChart from '../components/RiskDistributionChart'
import TimelineChart from '../components/TimelineChart'
import RiskBadge from '../components/RiskBadge'

export default function Dashboard() {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError]   = useState(null)
  const [url, setUrl]        = useState('')
  const [scanning, setScanning] = useState(false)
  const [scanResult, setScanResult] = useState(null)
  const [scanError, setScanError]   = useState(null)

  useEffect(() => {
    getStats()
      .then(setStats)
      .catch(() => setError('Could not reach backend. Is it running?'))
      .finally(() => setLoading(false))
  }, [])

  async function handleScan(e) {
    e.preventDefault()
    if (!url.trim()) return
    setScanResult(null); setScanError(null); setScanning(true)
    try {
      const result = await scanUrl(url.trim(), true)
      setScanResult(result)
      // Refresh stats
      getStats().then(setStats).catch(() => {})
    } catch (err) {
      setScanError(err?.response?.data?.detail ?? 'Scan failed. Check the backend.')
    } finally {
      setScanning(false)
    }
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-100">Dashboard</h1>

      {/* Scan box */}
      <div className="card">
        <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">Scan a URL</h2>
        <form onSubmit={handleScan} className="flex gap-3">
          <input
            className="input flex-1"
            placeholder="https://example.com/login"
            value={url}
            onChange={e => setUrl(e.target.value)}
          />
          <button className="btn-primary whitespace-nowrap" disabled={scanning}>
            {scanning ? 'Scanning…' : 'Scan'}
          </button>
        </form>

        {scanError && (
          <p className="mt-3 text-sm text-red-400">{scanError}</p>
        )}

        {scanResult && (
          <div className="mt-4 p-4 bg-gray-800 rounded-lg flex flex-wrap gap-4 items-start">
            <div>
              <p className="text-xs text-gray-500 mb-1">Verdict</p>
              <RiskBadge verdict={scanResult.verdict} />
            </div>
            <div>
              <p className="text-xs text-gray-500 mb-1">Risk Score</p>
              <p className="text-2xl font-bold text-gray-100">{scanResult.final_risk_score}</p>
            </div>
            <div className="flex-1 min-w-[200px]">
              <p className="text-xs text-gray-500 mb-1">Reasons</p>
              <ul className="space-y-0.5">
                {(scanResult.reasons ?? []).map((r, i) => (
                  <li key={i} className="text-xs text-gray-300">• {r}</li>
                ))}
              </ul>
            </div>
            <a
              href={`/scans/${scanResult.scan_id}`}
              className="text-indigo-400 hover:text-indigo-300 text-sm font-medium self-start"
            >
              Full report →
            </a>
          </div>
        )}
      </div>

      {/* Stats */}
      {loading && <p className="text-gray-600">Loading stats…</p>}
      {error   && <p className="text-red-400">{error}</p>}

      {stats && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <StatCard label="Total Scans"   value={stats.total_scans}   accent="text-indigo-400" />
            <StatCard label="Benign"         value={stats.benign_count}     accent="text-emerald-400" />
            <StatCard label="Suspicious"     value={stats.suspicious_count} accent="text-amber-400" />
            <StatCard label="Malicious"      value={stats.malicious_count}  accent="text-red-400" />
          </div>

          <div className="grid md:grid-cols-2 gap-6">
            <div className="card">
              <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-4">Risk Distribution</h2>
              <RiskDistributionChart data={stats.risk_distribution} />
            </div>
            <div className="card">
              <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-4">Scans Over Time</h2>
              <TimelineChart data={stats.scans_over_time} />
            </div>
          </div>

          {stats.top_flagged_domains?.length > 0 && (
            <div className="card">
              <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-4">Top Flagged Domains</h2>
              <div className="space-y-2">
                {stats.top_flagged_domains.map(d => (
                  <div key={d.domain} className="flex items-center gap-3">
                    <span className="font-mono text-sm text-gray-300 flex-1">{d.domain}</span>
                    <span className="text-xs text-gray-500">{d.count} hits</span>
                    <div className="w-24 h-1.5 bg-gray-800 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-red-500 rounded-full"
                        style={{ width: `${Math.min((d.count / (stats.top_flagged_domains[0]?.count || 1)) * 100, 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
