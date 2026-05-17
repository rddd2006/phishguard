import { useNavigate } from 'react-router-dom'
import RiskBadge from './RiskBadge'

export default function ScanTable({ scans = [] }) {
  const nav = useNavigate()
  if (!scans.length) return (
    <p className="text-gray-600 py-8 text-center">No scans found.</p>
  )
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-gray-500 text-xs uppercase tracking-wider border-b border-gray-800">
            <th className="pb-3 pr-4">URL</th>
            <th className="pb-3 pr-4">Domain</th>
            <th className="pb-3 pr-4">Score</th>
            <th className="pb-3 pr-4">Verdict</th>
            <th className="pb-3 pr-4">Time</th>
            <th className="pb-3"></th>
          </tr>
        </thead>
        <tbody>
          {scans.map(s => (
            <tr key={s.scan_id} className="table-row">
              <td className="py-3 pr-4 max-w-xs truncate text-gray-300">
                {s.raw_url}
              </td>
              <td className="py-3 pr-4 text-gray-400">{s.registered_domain ?? '—'}</td>
              <td className="py-3 pr-4">
                <span className="font-mono font-semibold text-gray-200">
                  {s.final_risk_score ?? '—'}
                </span>
              </td>
              <td className="py-3 pr-4">
                <RiskBadge verdict={s.verdict} />
              </td>
              <td className="py-3 pr-4 text-gray-500 text-xs whitespace-nowrap">
                {s.created_at ? new Date(s.created_at).toLocaleString() : '—'}
              </td>
              <td className="py-3">
                <button
                  onClick={() => nav(`/scans/${s.scan_id}`)}
                  className="text-indigo-400 hover:text-indigo-300 text-xs font-medium"
                >
                  Details →
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
