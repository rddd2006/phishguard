export default function RiskGauge({ score = 0 }) {
  const pct = Math.min(Math.max(score, 0), 100)
  const color =
    pct >= 70 ? '#ef4444' :
    pct >= 40 ? '#f59e0b' :
    '#10b981'

  const r = 54
  const circ = 2 * Math.PI * r
  const dash = circ * (1 - pct / 100)

  return (
    <div className="flex flex-col items-center gap-2">
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r={r} fill="none" stroke="#1f2937" strokeWidth="12" />
        <circle
          cx="70" cy="70" r={r}
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeDasharray={circ}
          strokeDashoffset={dash}
          strokeLinecap="round"
          transform="rotate(-90 70 70)"
          style={{ transition: 'stroke-dashoffset 0.6s ease' }}
        />
        <text x="70" y="75" textAnchor="middle" fill={color} fontSize="28" fontWeight="bold">
          {pct}
        </text>
        <text x="70" y="94" textAnchor="middle" fill="#6b7280" fontSize="11">
          / 100
        </text>
      </svg>
      <p className="text-xs text-gray-500 uppercase tracking-wider">Risk Score</p>
    </div>
  )
}
