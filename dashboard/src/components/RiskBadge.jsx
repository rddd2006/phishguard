const styles = {
  benign:     'bg-emerald-900/60 text-emerald-300 border border-emerald-700',
  suspicious: 'bg-amber-900/60  text-amber-300  border border-amber-700',
  malicious:  'bg-red-900/60    text-red-300    border border-red-700',
  unknown:    'bg-gray-800      text-gray-400   border border-gray-600',
}

export default function RiskBadge({ verdict = 'unknown' }) {
  const cls = styles[verdict] ?? styles.unknown
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wide ${cls}`}>
      {verdict}
    </span>
  )
}
