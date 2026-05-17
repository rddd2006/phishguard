export default function Settings() {
  const base = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1'
  return (
    <div className="space-y-5 max-w-2xl">
      <h1 className="text-2xl font-bold text-gray-100">Settings</h1>
      <div className="card space-y-4">
        <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider">Backend</h2>
        <div>
          <label className="text-xs text-gray-500">API Base URL</label>
          <p className="font-mono text-sm text-gray-300 mt-1">{base}</p>
          <p className="text-xs text-gray-600 mt-1">
            Set <code className="text-indigo-400">VITE_API_BASE_URL</code> in your <code className="text-indigo-400">.env</code> file to change this.
          </p>
        </div>
      </div>
      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider">About</h2>
        <p className="text-sm text-gray-400">
          PhishGuard is a hybrid phishing detection platform combining machine learning with
          live cyber threat intelligence to detect suspicious and newly created phishing URLs in real time.
        </p>
        <p className="text-xs text-gray-600">Version 1.0.0 — For defensive use only.</p>
      </div>
    </div>
  )
}
