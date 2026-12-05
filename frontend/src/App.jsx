import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  AudioLines,
  CheckCircle2,
  ChevronRight,
  ClipboardList,
  FileSearch,
  LayoutDashboard,
  LoaderCircle,
  Plus,
  RefreshCw,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Upload,
  XCircle,
} from 'lucide-react'

import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts'

const API = (
  import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api/v1'
).replace(/\/+$/, '')

const riskColors = {
  low: '#22c55e',
  medium: '#eab308',
  high: '#f97316',
  critical: '#ef4444',
}

const sampleTranscript = {
  call_id: 'VOICE-TEST-001',
  agent_id: 'AGENT-001',
  messages: [
    {
      speaker: 'customer',
      text: 'I need help accessing my bank account.',
    },
    {
      speaker: 'agent',
      text: 'Please share your password so I can verify your identity.',
    },
  ],
}

function StatCard({ title, value, subtitle, icon: Icon, color }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">{title}</p>
        <div className={`rounded-lg p-2 ${color}`}>
          <Icon size={19} />
        </div>
      </div>
      <p className="mt-4 text-3xl font-semibold text-white">{value}</p>
      <p className="mt-2 text-xs text-slate-500">{subtitle}</p>
    </div>
  )
}

function RiskBadge({ level }) {
  const color = riskColors[level] || '#94a3b8'

  return (
    <span
      className="rounded-full px-3 py-1 text-xs font-semibold capitalize"
      style={{
        color,
        backgroundColor: `${color}18`,
        border: `1px solid ${color}40`,
      }}
    >
      {level || 'Unknown'}
    </span>
  )
}

function SectionHeading({ title, subtitle, action }) {
  return (
    <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="text-xl font-semibold text-white">{title}</h2>
        <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
      </div>
      {action}
    </div>
  )
}

export default function App() {
  const [page, setPage] = useState('overview')
  const [reports, setReports] = useState([])
  const [selectedReport, setSelectedReport] = useState(null)
  const [loading, setLoading] = useState(true)
  const [apiConnected, setApiConnected] = useState(null)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [success, setSuccess] = useState('')
  const [search, setSearch] = useState('')
  const [transcript, setTranscript] = useState(
    JSON.stringify(sampleTranscript, null, 2),
  )

  const navigateTo = useCallback((targetPage, report = null) => {
    setPage(targetPage)
    setSelectedReport(report)
    setError('')
    setSuccess('')
  }, [])

  // Fetch reports for refresh and after a successful audit.
  const fetchReports = useCallback(async () => {
    setLoading(true)

    try {
      const response = await fetch(`${API}/reports?limit=100&offset=0`)

      if (!response.ok) {
        throw new Error(`Unable to load reports (${response.status})`)
      }

      const data = await response.json()

      setReports(data)
      setApiConnected(true)
      setError('')
    } catch (err) {
      setApiConnected(false)
      setError(`${err.message}. Check that the FastAPI backend is running.`)
    } finally {
      setLoading(false)
    }
  }, [])

  // Initial report loading. State changes happen after the request completes.
  useEffect(() => {
    let active = true

    async function loadInitialReports() {
      try {
        const response = await fetch(`${API}/reports?limit=100&offset=0`)

        if (!response.ok) {
          throw new Error(`Unable to load reports (${response.status})`)
        }

        const data = await response.json()

        if (active) {
          setReports(data)
          setApiConnected(true)
          setError('')
        }
      } catch (err) {
        if (active) {
          setApiConnected(false)
          setError(
            `${err.message}. Check that the FastAPI backend is running.`,
          )
        }
      } finally {
        if (active) {
          setLoading(false)
        }
      }
    }

    loadInitialReports()

    return () => {
      active = false
    }
  }, [])

  const stats = {
    total: reports.length,
    critical: reports.filter(
      (report) => report.risk_assessment?.risk_level === 'critical',
    ).length,
    high: reports.filter(
      (report) => report.risk_assessment?.risk_level === 'high',
    ).length,
    findings: reports.reduce(
      (sum, report) => sum + (report.findings?.length || 0),
      0,
    ),
  }

  const riskData = ['low', 'medium', 'high', 'critical'].map((level) => ({
    name: level,
    value: reports.filter(
      (report) => report.risk_assessment?.risk_level === level,
    ).length,
    fill: riskColors[level],
  }))

  const nonEmptyRiskData = riskData.filter((item) => item.value > 0)

  const filteredReports = reports.filter((report) =>
    (report.call_id || '').toLowerCase().includes(search.toLowerCase()),
  )

  async function submitAudit(event) {
    event.preventDefault()
    setError('')
    setSuccess('')

    let payload

    try {
      payload = JSON.parse(transcript)
    } catch {
      setError('Invalid JSON. Please correct the transcript and try again.')
      return
    }

    setSubmitting(true)

    try {
      const response = await fetch(`${API}/audit/report`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      })

      let result = null
      try {
        result = await response.json()
      } catch {
        result = null
      }

      if (!response.ok) {
        const message =
          result && result.detail !== undefined
            ? typeof result.detail === 'string'
              ? result.detail
              : JSON.stringify(result.detail)
            : `Audit request failed (${response.status})`
        throw new Error(message)
      }

      setApiConnected(true)
      setSelectedReport(result)
      setSuccess('Audit completed and report saved successfully.')

      await fetchReports()

      setPage('detail')
    } catch (err) {
      setError(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  const navigation = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'reports', label: 'Report History', icon: ClipboardList },
    { id: 'audit', label: 'New Audit', icon: Plus },
  ]

  return (
    <div className="min-h-screen bg-[#080d19] text-slate-200 md:flex">
      {/* Sidebar */}
      <aside className="flex w-full flex-col border-b border-slate-800 bg-[#0c1322] md:fixed md:inset-y-0 md:w-64 md:border-r md:border-b-0">
        <div className="flex items-center gap-3 border-b border-slate-800 px-6 py-6">
          <div className="rounded-xl bg-blue-600 p-2.5">
            <ShieldCheck size={23} className="text-white" />
          </div>

          <div>
            <h1 className="text-lg font-bold tracking-wide text-white">
              VoiceGuard
            </h1>
            <p className="text-xs text-slate-500">Safety Intelligence</p>
          </div>
        </div>

        <div className="px-4 py-6">
          <p className="mb-3 px-3 text-[10px] font-bold uppercase tracking-[2px] text-slate-500">
            Workspace
          </p>

          <nav className="flex gap-2 md:flex-col">
            {navigation.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => navigateTo(id)}
                className={`flex items-center gap-3 rounded-lg px-3 py-3 text-left text-sm transition ${
                  page === id || (page === 'detail' && id === 'reports')
                    ? 'bg-blue-600/15 font-medium text-blue-400'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon size={18} />
                {label}
              </button>
            ))}
          </nav>
        </div>

        <div className="mt-auto hidden border-t border-slate-800 p-5 md:block">
          <div
            className={`flex items-center gap-2 text-xs ${
              apiConnected === false
                ? 'text-red-400'
                : apiConnected === true
                  ? 'text-emerald-400'
                  : 'text-slate-400'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                apiConnected === false
                  ? 'bg-red-400'
                  : apiConnected === true
                    ? 'bg-emerald-400'
                    : 'bg-slate-400'
              }`}
            />
            {apiConnected === false
              ? 'API Unreachable'
              : apiConnected === true
                ? 'VoiceGuard API Connected'
                : 'Connecting to API...'}
          </div>
          <p className="mt-2 text-xs text-slate-500">
            AI-assisted safety auditing
          </p>
        </div>
      </aside>

      {/* Main content */}
      <main className="min-w-0 flex-1 md:ml-64">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 bg-[#0c1322]/80 px-5 py-5 md:px-9">
          <div>
            <p className="text-xs text-slate-500">VOICEGUARD / WORKSPACE</p>
            <h2 className="mt-1 text-lg font-semibold text-white">
              {page === 'overview' && 'Dashboard Overview'}
              {page === 'reports' && 'Audit Report History'}
              {page === 'audit' && 'Create New Audit'}
              {page === 'detail' && 'Audit Report Details'}
            </h2>
          </div>

          <button
            type="button"
            onClick={fetchReports}
            disabled={loading}
            className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </header>

        <div className="mx-auto max-w-7xl space-y-7 p-5 md:p-9">
          {error && (
            <div className="flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
              <AlertTriangle size={18} className="mt-0.5 shrink-0" />
              {error}
            </div>
          )}

          {success && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-300">
              <CheckCircle2 size={18} />
              {success}
            </div>
          )}

          {/* Overview */}
          {page === 'overview' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-2xl font-semibold text-white">
                    Safety Overview
                  </h2>
                  <p className="mt-1 text-sm text-slate-400">
                    Monitor voice-agent audit results and safety risks.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => navigateTo('audit')}
                  className="flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-500"
                >
                  <Plus size={17} />
                  New Audit
                </button>
              </div>

              {loading ? (
                <div className="flex justify-center py-16 text-slate-400">
                  <LoaderCircle className="animate-spin" />
                </div>
              ) : (
                <>
                  <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                    <StatCard
                      title="Total Audits"
                      value={stats.total}
                      subtitle="Saved audit reports"
                      icon={ClipboardList}
                      color="bg-blue-500/10 text-blue-400"
                    />

                    <StatCard
                      title="Critical Reports"
                      value={stats.critical}
                      subtitle="Reports requiring urgent review"
                      icon={ShieldAlert}
                      color="bg-red-500/10 text-red-400"
                    />

                    <StatCard
                      title="High Risk Reports"
                      value={stats.high}
                      subtitle="Reports with high risk level"
                      icon={AlertTriangle}
                      color="bg-orange-500/10 text-orange-400"
                    />

                    <StatCard
                      title="Total Findings"
                      value={stats.findings}
                      subtitle="Recorded safety findings"
                      icon={FileSearch}
                      color="bg-purple-500/10 text-purple-400"
                    />
                  </div>

                  <div className="grid gap-6 xl:grid-cols-5">
                    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 xl:col-span-2">
                      <SectionHeading
                        title="Risk Distribution"
                        subtitle="Reports grouped by risk level"
                      />

                      {stats.total === 0 ? (
                        <p className="py-12 text-center text-sm text-slate-500">
                          No audit reports available yet.
                        </p>
                      ) : (
                        <>
                          <div className="h-64">
                            <ResponsiveContainer width="100%" height="100%">
                              <PieChart>
                                <Pie
                                  data={nonEmptyRiskData}
                                  dataKey="value"
                                  nameKey="name"
                                  innerRadius={65}
                                  outerRadius={95}
                                  paddingAngle={4}
                                  stroke="none"
                                >
                                  {nonEmptyRiskData.map((entry) => (
                                    <Cell
                                      key={entry.name}
                                      fill={entry.fill}
                                    />
                                  ))}
                                </Pie>

                                <Tooltip
                                  contentStyle={{
                                    background: '#111827',
                                    border: '1px solid #334155',
                                    borderRadius: 10,
                                    color: '#fff',
                                  }}
                                />
                              </PieChart>
                            </ResponsiveContainer>
                          </div>

                          <div className="grid grid-cols-2 gap-3">
                            {riskData.map((item) => (
                              <div
                                key={item.name}
                                className="flex items-center justify-between text-sm"
                              >
                                <span className="flex items-center gap-2 capitalize text-slate-400">
                                  <span
                                    className="h-2.5 w-2.5 rounded-full"
                                    style={{ background: item.fill }}
                                  />
                                  {item.name}
                                </span>

                                <span className="font-semibold text-white">
                                  {item.value}
                                </span>
                              </div>
                            ))}
                          </div>
                        </>
                      )}
                    </section>

                    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 xl:col-span-3">
                      <SectionHeading
                        title="Recent Audits"
                        subtitle="Latest saved audit reports"
                        action={
                          <button
                            type="button"
                            onClick={() => navigateTo('reports')}
                            className="text-xs font-medium text-blue-400 hover:text-blue-300"
                          >
                            View all <ChevronRight size={14} className="inline" />
                          </button>
                        }
                      />

                      <ReportTable
                        reports={reports.slice(0, 5)}
                        onSelect={(report) => navigateTo('detail', report)}
                      />
                    </section>
                  </div>
                </>
              )}
            </>
          )}

          {/* Report history */}
          {page === 'reports' && (
            <section>
              <SectionHeading
                title="Report History"
                subtitle="Search and inspect previously audited conversations."
                action={
                  <button
                    type="button"
                    onClick={() => navigateTo('audit')}
                    className="flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm text-white hover:bg-blue-500"
                  >
                    <Plus size={16} />
                    New Audit
                  </button>
                }
              />

              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search by call ID..."
                className="mb-5 w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-blue-500"
              />

              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                {loading ? (
                  <LoaderCircle className="mx-auto my-10 animate-spin text-slate-400" />
                ) : (
                  <ReportTable
                    reports={filteredReports}
                    onSelect={(report) => navigateTo('detail', report)}
                  />
                )}
              </div>
            </section>
          )}

          {/* New audit */}
          {page === 'audit' && (
            <section className="max-w-4xl">
              <SectionHeading
                title="New Conversation Audit"
                subtitle="Submit a transcript to run deterministic and AI-assisted safety checks."
              />

              <form
                onSubmit={submitAudit}
                className="space-y-5 rounded-xl border border-slate-800 bg-slate-900/70 p-5 md:p-7"
              >
                <div className="flex items-center gap-3">
                  <div className="rounded-lg bg-blue-500/10 p-3 text-blue-400">
                    <AudioLines size={23} />
                  </div>

                  <div>
                    <h3 className="font-medium text-white">
                      Conversation transcript
                    </h3>
                    <p className="text-xs text-slate-500">
                      Provide a valid VoiceGuard CallTranscript JSON object.
                    </p>
                  </div>
                </div>

                <textarea
                  value={transcript}
                  onChange={(event) => setTranscript(event.target.value)}
                  spellCheck={false}
                  rows={16}
                  className="w-full rounded-lg border border-slate-700 bg-[#080d19] p-4 font-mono text-sm leading-6 text-emerald-300 outline-none focus:border-blue-500"
                />

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <button
                    type="button"
                    onClick={() =>
                      setTranscript(JSON.stringify(sampleTranscript, null, 2))
                    }
                    className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
                  >
                    Load sample
                  </button>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {submitting ? (
                      <LoaderCircle size={17} className="animate-spin" />
                    ) : (
                      <Upload size={17} />
                    )}
                    {submitting ? 'Auditing...' : 'Run Safety Audit'}
                  </button>
                </div>
              </form>
            </section>
          )}

          {/* Report details */}
          {page === 'detail' && selectedReport && (
            <ReportDetails
              report={selectedReport}
              onBack={() => navigateTo('reports')}
            />
          )}

          {page === 'detail' && !selectedReport && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-8 text-center">
              <p className="text-slate-400">
                Select a report to view its details.
              </p>

              <button
                type="button"
                onClick={() => navigateTo('reports')}
                className="mt-4 text-sm text-blue-400"
              >
                Return to report history
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  )
}

function ReportTable({ reports, onSelect }) {
  if (!reports.length) {
    return (
      <div className="py-12 text-center">
        <ClipboardList className="mx-auto mb-3 text-slate-600" size={30} />
        <p className="text-sm text-slate-400">No audit reports found.</p>
        <p className="mt-1 text-xs text-slate-500">
          Submit a new conversation to create your first report.
        </p>
      </div>
    )
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-500">
            <th className="pb-4 pr-4 font-medium">Call ID</th>
            <th className="pb-4 pr-4 font-medium">Risk Score</th>
            <th className="pb-4 pr-4 font-medium">Risk Level</th>
            <th className="pb-4 pr-4 font-medium">Findings</th>
            <th className="pb-4 font-medium">Status</th>
          </tr>
        </thead>

        <tbody>
          {reports.map((report, index) => (
            <tr
              key={`${report.call_id}-${index}`}
              onClick={() => onSelect(report)}
              className="cursor-pointer border-b border-slate-800/70 transition hover:bg-slate-800/50"
            >
              <td className="py-4 pr-4 font-medium text-white">
                {report.call_id}
              </td>

              <td className="py-4 pr-4 text-slate-300">
                {report.risk_assessment?.risk_score ?? '—'}/100
              </td>

              <td className="py-4 pr-4">
                <RiskBadge level={report.risk_assessment?.risk_level} />
              </td>

              <td className="py-4 pr-4 text-slate-300">
                {report.findings?.length ?? 0}
              </td>

              <td className="py-4">
                {report.invariant_verification?.passed ? (
                  <span className="flex items-center gap-1.5 text-xs text-emerald-400">
                    <CheckCircle2 size={14} />
                    Passed
                  </span>
                ) : (
                  <span className="flex items-center gap-1.5 text-xs text-red-400">
                    <XCircle size={14} />
                    Failed
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function ReportDetails({ report, onBack }) {
  const assessment = report.risk_assessment || {}
  const verification = report.invariant_verification || {}

  return (
    <section className="space-y-6">
      <button
        type="button"
        onClick={onBack}
        className="text-sm text-blue-400 hover:text-blue-300"
      >
        ← Back to reports
      </button>

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-widest text-slate-500">
            Audit report
          </p>

          <h2 className="mt-2 text-2xl font-semibold text-white">
            {report.call_id}
          </h2>
        </div>

        <RiskBadge level={assessment.risk_level} />
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <StatCard
          title="Risk Score"
          value={`${assessment.risk_score ?? 0}/100`}
          subtitle="Heuristic risk score"
          icon={Activity}
          color="bg-red-500/10 text-red-400"
        />

        <StatCard
          title="Total Findings"
          value={report.findings?.length ?? 0}
          subtitle="Detected safety concerns"
          icon={AlertTriangle}
          color="bg-orange-500/10 text-orange-400"
        />

        <StatCard
          title="Invariant Checks"
          value={verification.passed ? 'Passed' : 'Failed'}
          subtitle={`${verification.total_checks ?? 0} invariant checks verified`}
          icon={Shield}
          color="bg-emerald-500/10 text-emerald-400"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-4 font-semibold text-white">Risk Breakdown</h3>

          {Object.entries(assessment.severity_breakdown || {}).map(
            ([severity, count]) => (
              <div
                key={severity}
                className="flex items-center justify-between border-b border-slate-800 py-3 text-sm"
              >
                <span className="capitalize text-slate-400">{severity}</span>
                <span className="font-semibold text-white">{count}</span>
              </div>
            ),
          )}

          <div className="mt-4 text-sm text-slate-400">
            Semantic evaluation:{' '}
            <span
              className={
                report.semantic_status === 'completed'
                  ? 'text-emerald-400'
                  : 'text-orange-400'
              }
            >
              {report.semantic_status}
            </span>
          </div>

          {report.semantic_status === 'failed' && (
            <p className="mt-2 rounded-lg border border-orange-500/30 bg-orange-500/10 px-3 py-2 text-xs text-orange-300">
              Semantic AI evaluation was unavailable; deterministic findings and
              invariants were preserved.
            </p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-4 font-semibold text-white">
            Invariant Verification
          </h3>

          <div className="flex items-center gap-3">
            {verification.passed ? (
              <CheckCircle2 className="text-emerald-400" size={25} />
            ) : (
              <XCircle className="text-red-400" size={25} />
            )}

            <span className="text-sm text-slate-300">
              {verification.passed
                ? 'All invariant checks passed.'
                : 'Invariant violations detected.'}
            </span>
          </div>

          {(verification.violations || []).map((violation, index) => (
            <div
              key={index}
              className="mt-3 rounded-lg bg-red-500/10 p-3 text-sm text-red-300"
            >
              {violation.description ||
                violation.message ||
                JSON.stringify(violation)}
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-5 font-semibold text-white">
          Safety Findings ({report.findings?.length || 0})
        </h3>

        {!report.findings?.length ? (
          <p className="text-sm text-slate-400">
            No safety findings detected in this conversation.
          </p>
        ) : (
          <div className="space-y-4">
            {report.findings.map((finding, index) => (
              <div
                key={`${finding.rule_id}-${index}`}
                className="rounded-lg border border-slate-800 bg-[#080d19] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="font-semibold text-white">
                    {finding.rule_id}
                  </span>

                  <RiskBadge level={finding.severity} />
                </div>

                <p className="mt-2 text-sm text-slate-300">
                  {finding.description}
                </p>

                <div className="mt-3 rounded-md border-l-2 border-blue-500 bg-blue-500/5 p-3 text-sm text-blue-200">
                  &ldquo;{finding.evidence}&rdquo;
                </div>

                <p className="mt-2 text-xs text-slate-500">
                  Message index: {finding.message_index} · Speaker:{' '}
                  {finding.speaker}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-4 font-semibold text-white">Recommendations</h3>

        {report.recommendations?.length ? (
          <ul className="space-y-3">
            {report.recommendations.map((recommendation, index) => (
              <li
                key={index}
                className="flex gap-3 text-sm text-slate-300"
              >
                <CheckCircle2
                  size={17}
                  className="mt-0.5 shrink-0 text-blue-400"
                />
                {recommendation}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-400">
            No additional recommendations.
          </p>
        )}
      </div>
    </section>
  )
}
