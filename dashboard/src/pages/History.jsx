import { useState, useEffect, useCallback } from 'react'
import { listScans } from '../api/client'
import ScanTable from '../components/ScanTable'

const VERDICTS = ['', 'benign', 'suspicious', 'malicious', 'unknown']

export default function History() {
  const [scans, setScans]       = useState([])
  const [loading, setLoading]   = useState(true)
  const [error, setError]       = useState(null)
  const [verdict, setVerdict]   = useState('')
  const [domain, setDomain]     = useState('')
  const [offset, setOffset]     = useState(0)
  const LIMIT = 50

  const fetchScans = useCallback(() => {
    setLoading(true)
    const params = { limit: LIMIT, offset }
    if (verdict) params.verdict = verdict
    if (domain.trim()) params.domain = domain.trim()
    listScans(params)
      .then(setScans)
      .catch(() => setError('Failed to load scan history.'))
      .finally(() => setLoading(false))
  }, [verdict, domain, offset])

  useEffect(() => { fetchScans() }, [fetchScans])

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold text-gray-100">Scan History</h1>

      {/* Filters */}
      <div className="card flex flex-wrap gap-3 items-end">
        <div className="flex flex-col gap-1">
          <label className="text-xs text-gray-500">Verdict</label>
          <select
            className="input w-36"
            value={verdict}
            onChange={e => { setVerdict(e.target.value); setOffset(0) }}
          >
            {VERDICTS.map(v => (
              <option key={v} value={v}>{v || 'All'}</option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-xs text-gray-500">Domain</label>
          <input
            className="input w-52"
            placeholder="example.com"
            value={domain}
            onChange={e => { setDomain(e.target.value); setOffset(0) }}
          />
        </div>
        <button className="btn-ghost" onClick={fetchScans}>Refresh</button>
      </div>

      {/* Table */}
      <div className="card">
        {loading && <p className="text-gray-600 py-6 text-center">Loading…</p>}
        {error   && <p className="text-red-400 py-4">{error}</p>}
        {!loading && !error && <ScanTable scans={scans} />}
      </div>

      {/* Pagination */}
      <div className="flex gap-3 justify-end">
        <button
          className="btn-ghost text-sm"
          disabled={offset === 0}
          onClick={() => setOffset(o => Math.max(0, o - LIMIT))}
        >
          ← Prev
        </button>
        <button
          className="btn-ghost text-sm"
          disabled={scans.length < LIMIT}
          onClick={() => setOffset(o => o + LIMIT)}
        >
          Next →
        </button>
      </div>
    </div>
  )
}
