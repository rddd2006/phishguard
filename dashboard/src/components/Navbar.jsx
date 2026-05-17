import { NavLink } from 'react-router-dom'

const links = [
  { to: '/dashboard', label: 'Dashboard' },
  { to: '/history',   label: 'History' },
  { to: '/settings',  label: 'Settings' },
]

export default function Navbar() {
  return (
    <nav className="bg-gray-900 border-b border-gray-800 px-6 py-3 flex items-center gap-8">
      <span className="text-indigo-400 font-bold text-lg tracking-wide flex items-center gap-2">
        🛡 PhishGuard
      </span>
      <div className="flex gap-1">
        {links.map(({ to, label }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              `px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ` +
              (isActive
                ? 'bg-indigo-600 text-white'
                : 'text-gray-400 hover:text-gray-100 hover:bg-gray-800')
            }
          >
            {label}
          </NavLink>
        ))}
      </div>
    </nav>
  )
}
