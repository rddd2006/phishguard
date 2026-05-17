import { useState, useEffect } from 'react'
import { useParams, Link } from 'react-router-dom'
import { getScan, getReport, downloadReport } from '../api/client'
import RiskBadge from '../components/RiskBadge'
import RiskGauge from '../components/RiskGauge'

function Section({ title, children }) {
  return (
    <div className="card space-y-3">
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider">{title}</h3>
      {children}
    </div>
  )
}

function KV({ label, value }) {
  return (
    <div className="flex gap-2">
      <span className="text-gray-500 text-sm w-40 shrink-0">{label}</span>
      <span className="text-gray-200 text-sm font-mono break-all">{value ?? '—'}</span>
    </div>
  )
}

function statusValue(provider, presentValue, emptyLabel = '—') {
  if (!provider || Object.keys(provider).length === 0) return 'Skipped'
  if (provider.enabled === false) return 'Disabled'
  if (provider.status === 'missing_api_key') return 'Missing API key'
  if (provider.status === 'auth_error') return 'Authentication failed'
  if (provider.status === 'missing_api_key') return 'Missing API key'
  if (provider.status === 'timeout') return 'Lookup timed out'
  if (provider.status === 'error') return 'Lookup failed'
  return presentValue ?? emptyLabel
}

function dnsResolvedValue(dns) {
  if (!dns || Object.keys(dns).length === 0) return 'Skipped'
  if (dns.errors?.length && !dns.resolved) return 'Lookup failed'
  return dns.resolved ? '✓ Yes' : '✗ No'
}

export default function ScanDetail() {
  const { id } = useParams()
  const [scan, setScan]     = useState(null)
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError]   = useState(null)

  useEffect(() => {
    Promise.all([getScan(id), getReport(id).catch(() => null)])
      .then(([s, r]) => { setScan(s); setReport(r) })
      .catch(() => setError('Could not load scan.'))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <p className="text-gray-600 py-10 text-center">Loading scan…</p>
  if (error)   return <p className="text-red-400 py-10 text-center">{error}</p>
  if (!scan)   return <p className="text-gray-600 py-10 text-center">Not found.</p>

  const enrich = scan.enrichment ?? {}
  const typo   = enrich.typosquatting ?? {}
  const dns    = enrich.dns ?? {}
  const whois  = enrich.whois ?? {}
  const vt     = enrich.virustotal ?? {}
  const uh     = enrich.urlhaus ?? {}
  const typoDetected = Boolean(typo.detected)

  return (
    <div className="space-y-5 max-w-5xl">
      <div className="flex items-center gap-3 flex-wrap">
        <Link to="/history" className="text-indigo-400 hover:text-indigo-300 text-sm">← Back</Link>
        <h1 className="text-xl font-bold text-gray-100 font-mono break-all">{scan.raw_url}</h1>
      </div>

      {/* Hero */}
      <div className="card flex flex-wrap gap-8 items-center">
        <RiskGauge score={scan.final_risk_score ?? 0} />
        <div className="flex-1 space-y-3">
          <div className="flex items-center gap-3">
            <RiskBadge verdict={scan.verdict} />
            <span className="text-gray-500 text-sm">{scan.status}</span>
          </div>
          <p className="text-sm text-gray-400">
            {report?.executive_summary ?? 'No summary available.'}
          </p>
          <div className="flex flex-wrap gap-2 mt-2">
            {(scan.reasons ?? []).map((r, i) => (
              <span key={i} className="text-xs bg-gray-800 text-gray-300 px-2 py-1 rounded-full">
                {r}
              </span>
            ))}
          </div>
        </div>
        <div className="flex flex-col gap-2">
          <a
            href={downloadReport(id, 'json')}
            target="_blank"
            rel="noopener noreferrer"
            className="btn-ghost text-sm text-center"
          >
            ↓ Export JSON
          </a>
          <a
            href={downloadReport(id, 'csv')}
            target="_blank"
            rel="noopener noreferrer"
            className="btn-ghost text-sm text-center"
          >
            ↓ Export CSV
          </a>
        </div>
      </div>

      <div className="grid md:grid-cols-2 gap-5">
        <Section title="URL Details">
          <KV label="Raw URL"         value={scan.raw_url} />
          <KV label="Normalized"      value={scan.normalized_url} />
          <KV label="Decoded"         value={scan.decoded_url} />
          <KV label="Domain"          value={scan.domain} />
          <KV label="Registered"      value={scan.registered_domain} />
          <KV label="Response time"   value={scan.response_time_ms != null ? `${scan.response_time_ms}ms` : null} />
        </Section>

        <Section title="ML Analysis">
          <KV label="ML Score"        value={scan.ml_score != null ? scan.ml_score.toFixed(4) : null} />
          <KV label="ML Prediction"   value={scan.ml_prediction} />
          <KV label="CTI Component"   value={scan.cti_score} />
          <KV label="Final Score"     value={scan.final_risk_score} />
        </Section>

        <Section title="Threat Intelligence">
          <KV label="URLhaus Hit"       value={statusValue(uh, uh.hit ? '✅ Match found' : '✗ No match')} />
          <KV label="URLhaus Threat"    value={statusValue(uh, uh.threat)} />
          <KV label="VT Malicious"      value={statusValue(vt, vt.malicious)} />
          <KV label="VT Suspicious"     value={statusValue(vt, vt.suspicious)} />
          <KV label="VT Harmless"       value={statusValue(vt, vt.harmless)} />
        </Section>

        <Section title="Typosquatting">
          <KV label="Detected"         value={typoDetected ? '⚠ Yes' : '✓ No'} />
          <KV label="Matched Brand"    value={typoDetected ? typo.matched_brand : 'No brand match'} />
          <KV label="Brand Domain"     value={typoDetected ? typo.brand_domain : 'N/A'} />
          <KV label="Similarity"       value={typoDetected && typo.similarity != null ? `${(typo.similarity * 100).toFixed(0)}%` : 'N/A'} />
          <KV label="Pattern"          value={typoDetected ? typo.pattern : 'N/A'} />
        </Section>

        <Section title="WHOIS">
          <KV label="Registrar"       value={statusValue(whois, whois.registrar)} />
          <KV label="Created"         value={statusValue(whois, whois.creation_date)} />
          <KV label="Expires"         value={statusValue(whois, whois.expiration_date)} />
          <KV label="Domain Age"      value={statusValue(whois, whois.domain_age_days != null ? `${whois.domain_age_days} days` : null)} />
          <KV label="New Domain"      value={statusValue(whois, whois.is_new_domain ? '⚠ Yes' : 'No')} />
        </Section>

        <Section title="DNS">
          <KV label="Resolved"        value={dnsResolvedValue(dns)} />
          <KV label="A Records"       value={statusValue(dns, (dns.a_records ?? []).join(', ') || '—')} />
          <KV label="NS Records"      value={statusValue(dns, (dns.ns_records ?? []).join(', ') || '—')} />
          <KV label="MX Records"      value={statusValue(dns, (dns.mx_records ?? []).join(', ') || '—')} />
        </Section>
      </div>

      {report?.evidence?.length > 0 && (
        <Section title="Evidence">
          <div className="space-y-2">
            {report.evidence.map((ev, i) => (
              <div key={i} className="flex gap-3 items-start text-sm">
                <span className={`font-semibold shrink-0 ${ev.severity === 'high' ? 'text-red-400' : ev.severity === 'medium' ? 'text-amber-400' : 'text-gray-400'}`}>
                  [{ev.severity?.toUpperCase()}]
                </span>
                <span className="text-gray-500">{ev.source}:</span>
                <span className="text-gray-300">{ev.message}</span>
              </div>
            ))}
          </div>
        </Section>
      )}

      {report?.iocs && (
        <Section title="Indicators of Compromise (IoCs)">
          <KV label="URLs"        value={(report.iocs.urls ?? []).join(', ') || '—'} />
          <KV label="Domains"     value={(report.iocs.domains ?? []).join(', ') || '—'} />
          <KV label="IPs"         value={(report.iocs.ips ?? []).join(', ') || '—'} />
          <KV label="Nameservers" value={(report.iocs.nameservers ?? []).join(', ') || '—'} />
        </Section>
      )}
    </div>
  )
}
