import { PieChart, Pie, Cell, Tooltip, Legend, ResponsiveContainer } from 'recharts'

const COLORS = { Benign: '#10b981', Suspicious: '#f59e0b', Malicious: '#ef4444' }

export default function RiskDistributionChart({ data = [] }) {
  if (!data.length) return <p className="text-gray-600 text-sm">No data yet.</p>
  return (
    <ResponsiveContainer width="100%" height={240}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={80} label>
          {data.map((entry) => (
            <Cell key={entry.name} fill={COLORS[entry.name] ?? '#6366f1'} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={{ background: '#111827', border: '1px solid #374151', borderRadius: 8 }}
          labelStyle={{ color: '#e5e7eb' }}
        />
        <Legend />
      </PieChart>
    </ResponsiveContainer>
  )
}
