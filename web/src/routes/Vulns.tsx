import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Download, RefreshCw, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Alert, Button, Card, DataList, Dialog, EmptyState, ErrorState, PageHeader, SelectField, SeverityBadge, Skeleton, StatusBadge, TableRegion, Tag, TextAreaField, TextField, cx, td, th, useToast } from '../components/ui'
import { api, ApiError, type Assessment, type NucleiStatus, type NucleiTemplate, type Page, type Tool, type VulnReport, type VulnReportHost, type Vulnerability } from '../lib/api'
import { utc } from '../lib/format'
import { useUser } from '../lib/session'

const linkCls = 'font-medium text-link underline underline-offset-2'
export const severityOrder = ['critical', 'high', 'medium', 'low', 'info']

/* ---------- one finding, in full ---------- */

export function findingState(v: Vulnerability): { status: string; label: string } {
  if (v.status === 'resolved') return { status: 'success', label: 'No longer found' }
  if (v.triage === 'accepted_risk') return { status: 'denied', label: 'Accepted risk' }
  if (v.triage === 'false_positive') return { status: 'inactive', label: 'False positive' }
  return { status: 'failure', label: 'Open' }
}

export function FindingDetails({ v }: { v: Vulnerability }) {
  return (
    <div className="mt-1.5 flex flex-col gap-1.5 text-muted">
      {v.description && <p className="max-w-prose whitespace-pre-line">{v.description}</p>}
      {v.extracted.length > 0 && <p>Extracted: <span className="font-mono break-all text-text">{v.extracted.join(', ')}</span></p>}
      {v.references.length > 0 && (
        <ul className="flex flex-col gap-0.5">
          {v.references.map((r) => (
            <li key={r} className="break-all">{/^https?:\/\//.test(r) ? <a className={linkCls} href={r} target="_blank" rel="noreferrer noopener">{r}</a> : r}</li>
          ))}
        </ul>
      )}
      {v.tags.length > 0 && <p className="flex flex-wrap gap-1">{v.tags.map((t) => <Tag key={t}>{t}</Tag>)}</p>}
      <p className="text-[0.75rem]">
        Template <span className="font-mono">{v.template_id}</span>{v.matcher ? ` · matcher ${v.matcher}` : ''} · templates {v.templates_version || 'unknown'} · Nuclei {v.engine_version || 'unknown'} · first seen {utc(v.first_seen_at)} · last seen {utc(v.last_seen_at)} UTC
      </p>
      {v.triage !== 'none' && <p className="text-[0.75rem]">Decision: {v.triage.replace('_', ' ')}{v.triage_note ? ` — “${v.triage_note}”` : ''}{v.triage_at ? ` (${utc(v.triage_at)} UTC)` : ''}</p>}
    </div>
  )
}

/** Records a person's decision about a finding. The note is required: the next reader needs the reason. */
export function TriageDialog({ v, onClose }: { v: Vulnerability | null; onClose: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [triage, setTriage] = useState('accepted_risk')
  const [note, setNote] = useState('')
  const [errs, setErrs] = useState<Record<string, string>>({})
  useEffect(() => {
    if (v) {
      setTriage(v.triage === 'none' ? 'accepted_risk' : v.triage)
      setNote(v.triage_note)
      setErrs({})
    }
  }, [v])
  const save = useMutation({
    mutationFn: (t: string) => api('PATCH', `/vulnerabilities/${v!.id}`, { triage: t, note: t === 'none' ? '' : note }),
    onSuccess: () => {
      toast('success', 'Decision saved.')
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
      void qc.invalidateQueries({ queryKey: ['vuln-report'] })
      void qc.invalidateQueries({ queryKey: ['asset'] })
      onClose()
    },
    onError: (e) => (e instanceof ApiError && Object.keys(e.fields).length ? setErrs(e.fields) : toast('error', e.message)),
  })
  return (
    <Dialog
      open={v !== null}
      onClose={onClose}
      title="Decide about this finding"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          {v && v.triage !== 'none' && <Button busy={save.isPending} onClick={() => save.mutate('none')}>Reopen</Button>}
          <Button variant="primary" busy={save.isPending} onClick={() => save.mutate(triage)}>Save decision</Button>
        </>
      }
    >
      {v && (
        <div className="flex flex-col gap-4">
          <p className="text-[0.8125rem]"><SeverityBadge severity={v.severity} /> <span className="font-medium">{v.name}</span> on <span className="font-mono">{v.host}</span></p>
          <SelectField label="Decision" value={triage} onChange={(e) => setTriage(e.target.value)} error={errs.triage} hint="The finding stays recorded and keeps being checked, but it no longer counts as open and is not announced again.">
            <option value="accepted_risk">Accepted risk — real, and we decided to live with it</option>
            <option value="false_positive">False positive — the template is wrong about this host</option>
          </SelectField>
          <TextAreaField label="Reason" rows={3} value={note} onChange={(e) => setNote(e.target.value)} error={errs.note} hint="Kept with the finding and written to the audit log." />
        </div>
      )}
    </Dialog>
  )
}

/* ---------- per-host assessment (asset detail) ---------- */

const assessmentText: Record<string, string> = { checked: 'Checked', incomplete: 'Check interrupted', skipped: 'Not checked', not_assessed: 'Not assessed', '': 'Not assessed' }

export function AssessmentSection({ assessment, findings, verified }: { assessment?: Assessment; findings: Vulnerability[]; verified: boolean }) {
  const [triaging, setTriaging] = useState<Vulnerability | null>(null)
  const user = useUser()
  const st = assessment?.status ?? ''
  const open = findings.filter((v) => v.status === 'open' && v.triage === 'none').length
  const why = st === 'checked' ? '' : assessment?.detail || (!verified ? 'the host is not verified by DNS, so it is not probed' : 'no vulnerability check has reached this host yet — the project must permit vulnerability checks (tick Nuclei when editing it) and a scan must have run')
  return (
    <div className="flex flex-col gap-2 text-[0.8125rem]">
      <p>
        <StatusBadge status={st === 'checked' ? 'success' : st === 'incomplete' ? 'denied' : 'inactive'} label={assessmentText[st]} />
        {st === 'checked' && assessment?.checked_at && <span className="text-muted"> · {utc(assessment.checked_at)} UTC · templates {assessment.templates_version || 'unknown'} · {open === 0 ? 'no open findings' : `${open} open finding${open === 1 ? '' : 's'}`}</span>}
        {why && <span className="text-muted"> — {why}</span>}
      </p>
      {findings.length > 0 && (
        <ul className="flex flex-col gap-2">
          {findings.map((v) => {
            const s = findingState(v)
            return (
              <li key={v.id} className="rounded-md border border-border p-2.5">
                <details>
                  <summary className="cursor-pointer">
                    <SeverityBadge severity={v.severity} /> <span className={cx('font-medium', v.status === 'resolved' && 'text-muted line-through')}>{v.name}</span>{' '}
                    <StatusBadge status={s.status} label={s.label} />
                    <span className="mt-0.5 block font-mono text-[0.75rem] break-all text-muted">{v.matched_at}</span>
                  </summary>
                  <FindingDetails v={v} />
                  {user.role !== 'viewer' && v.status === 'open' && <div className="mt-2"><Button size="sm" onClick={() => setTriaging(v)}>{v.triage === 'none' ? 'Accept risk or mark false positive' : 'Change decision'}</Button></div>}
                </details>
              </li>
            )
          })}
        </ul>
      )}
      <TriageDialog v={triaging} onClose={() => setTriaging(null)} />
    </div>
  )
}

/* ---------- project vulnerability assessment report ---------- */

function HostFindings({ h, onTriage, canOperate }: { h: VulnReportHost; onTriage: (v: Vulnerability) => void; canOperate: boolean }) {
  return (
    <section className="border-t border-border p-4">
      <h4 className="flex flex-wrap items-baseline gap-x-2 text-[0.875rem] font-semibold">
        <a className={cx(linkCls, 'font-mono break-all')} href={`/assets?q=${encodeURIComponent(h.host)}&type=`}>{h.host}</a>
        <span className="text-[0.75rem] font-normal text-muted">{h.open} open · {assessmentText[h.status]}{h.checked_at ? ` ${utc(h.checked_at)} UTC` : ''}{h.status !== 'checked' && h.detail ? ` — ${h.detail}` : ''}</span>
      </h4>
      <ul className="mt-2 flex flex-col gap-2 text-[0.8125rem]">
        {h.findings.map((v) => {
          const s = findingState(v)
          return (
            <li key={v.id}>
              <details>
                <summary className="cursor-pointer">
                  <SeverityBadge severity={v.severity} /> <span className={cx('font-medium', v.status === 'resolved' && 'text-muted line-through')}>{v.name}</span>{' '}
                  <StatusBadge status={s.status} label={s.label} />
                  <span className="ml-1 font-mono text-[0.75rem] break-all text-muted">{v.matched_at}</span>
                </summary>
                <FindingDetails v={v} />
                {canOperate && v.status === 'open' && <div className="mt-2"><Button size="sm" onClick={() => onTriage(v)}>{v.triage === 'none' ? 'Accept risk or mark false positive' : 'Change decision'}</Button></div>}
              </details>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

export function ProjectVulnReport({ projectId, scanning }: { projectId: string; scanning: boolean }) {
  const user = useUser()
  const [triaging, setTriaging] = useState<Vulnerability | null>(null)
  const [showClean, setShowClean] = useState(false)
  const q = useQuery({ queryKey: ['vuln-report', projectId], queryFn: () => api<VulnReport>('GET', `/projects/${projectId}/vulnerability-report`), refetchInterval: scanning ? 5000 : 30000 })
  const r = q.data
  const withFindings = r?.hosts.filter((h) => h.findings.length > 0) ?? []
  const without = r?.hosts.filter((h) => h.findings.length === 0) ?? []
  return (
    <Card
      title="Vulnerability assessment report"
      description="What the vulnerability check (Nuclei) found in this project, which hosts it covered, and which it did not — with the reason"
      flush
      actions={
        <a href={`/api/v1/projects/${projectId}/vulnerability-report?format=md`} className="inline-flex min-h-9 items-center gap-2 rounded-md border border-border-strong bg-surface px-3 text-[0.8125rem] font-medium hover:bg-raised">
          <Download aria-hidden className="size-4" />
          Download report
        </a>
      }
    >
      {q.isPending ? (
        <div className="p-4"><Skeleton className="h-16 w-full" /></div>
      ) : q.error || !r ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          {!r.enabled && (
            <div className="p-4">
              <Alert tone="info" title="This project does not run vulnerability checks">
                Edit the project and tick Nuclei (and httpx) on the Discovery step. The next scan then ends with a vulnerability assessment and this report fills in.
              </Alert>
            </div>
          )}
          <dl className="flex flex-wrap gap-x-6 gap-y-2 border-b border-border p-4 text-[0.8125rem]">
            {severityOrder.map((s) => (
              <div key={s} className="flex items-baseline gap-2">
                <dt><SeverityBadge severity={s} /></dt>
                <dd className="num font-semibold">{r.open_by_severity[s] ?? 0} <span className="font-normal text-muted">open</span></dd>
              </div>
            ))}
            <div className="flex items-baseline gap-2 text-muted"><dt>Accepted risk</dt><dd className="num">{r.totals.accepted_risk}</dd></div>
            <div className="flex items-baseline gap-2 text-muted"><dt>False positive</dt><dd className="num">{r.totals.false_positive}</dd></div>
            <div className="flex items-baseline gap-2 text-muted"><dt>No longer found</dt><dd className="num">{r.totals.resolved}</dd></div>
          </dl>
          <div className="grid gap-4 p-4 lg:grid-cols-2">
            <DataList
              items={[
                {
                  term: 'Last assessment',
                  value: r.last_assessment ? (
                    <>
                      <StatusBadge status={r.last_assessment.state === 'COMPLETED' ? 'success' : r.last_assessment.state === 'RUNNING' ? 'running' : 'denied'} label={r.last_assessment.state === 'COMPLETED' ? 'Completed' : r.last_assessment.state === 'RUNNING' ? 'Running' : r.last_assessment.state.toLowerCase().replace('_', ' ')} />{' '}
                      {r.last_assessment.finished_at ? `${utc(r.last_assessment.finished_at)} UTC` : ''} · Nuclei {r.last_assessment.engine_version || '?'} · <Link to="/scans/$id" params={{ id: r.last_assessment.scan_id }} className={linkCls}>open the scan</Link>
                      {r.last_assessment.detail && <span className="mt-1 block text-muted">{r.last_assessment.detail}</span>}
                    </>
                  ) : 'Never run',
                },
                {
                  term: 'Template policy',
                  value: (
                    <>
                      {r.policy.source === 'project' ? 'This project’s own policy' : 'Global policy'}: severities {r.policy.severities.join(', ') || 'none'}
                      {r.policy.include_tags.length > 0 && <>; only tags {r.policy.include_tags.join(', ')}</>}
                      {r.policy.exclude_tags.length > 0 && <>; never tags {r.policy.exclude_tags.join(', ')}</>}
                      {r.policy.exclude_templates.length > 0 && <>; {r.policy.exclude_templates.length} template(s) disabled</>}. <Link to="/tools/nuclei" className={linkCls}>Templates</Link>
                    </>
                  ),
                },
              ]}
            />
            <div className="text-[0.8125rem]">
              <p className="font-medium">Coverage: {r.coverage.checked} of {r.coverage.hosts} in-scope hostnames checked</p>
              {r.coverage.hosts > 0 && <progress className="mt-1.5 block h-2 w-full" max={r.coverage.hosts} value={r.coverage.checked} aria-label="Hostnames checked" />}
              {Object.keys(r.coverage.reasons).length > 0 && (
                <ul className="mt-2 flex flex-col gap-0.5 text-muted">
                  {Object.entries(r.coverage.reasons).sort((a, b) => b[1] - a[1]).map(([reason, n]) => (
                    <li key={reason}><span className="num font-medium text-text">{n}</span> not checked: {reason}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
          {withFindings.length === 0 ? (
            <EmptyState icon={ShieldCheck} title={r.coverage.checked > 0 ? 'No findings on the hosts that were checked' : 'No findings recorded'}>
              {r.coverage.checked > 0 ? 'Hosts that were not checked are listed under Coverage: no findings there does not mean they are clean.' : 'Nothing has been checked yet.'}
            </EmptyState>
          ) : (
            withFindings.map((h) => <HostFindings key={h.asset_id} h={h} onTriage={setTriaging} canOperate={user.role !== 'viewer'} />)
          )}
          {without.length > 0 && (
            <div className="border-t border-border p-4">
              <Button size="sm" aria-expanded={showClean} onClick={() => setShowClean(!showClean)}>{showClean ? 'Hide' : 'Show'} the {without.length} host{without.length === 1 ? '' : 's'} without findings</Button>
              {showClean && (
                <TableRegion label="Hosts without findings">
                  <table className="mt-3 w-full border-collapse">
                    <thead><tr><th scope="col" className={th}>Host</th><th scope="col" className={th}>Assessment</th><th scope="col" className={th}>Detail</th></tr></thead>
                    <tbody>
                      {without.map((h) => (
                        <tr key={h.asset_id}>
                          <th scope="row" className={td + ' text-left font-mono font-normal break-all'}>{h.host}</th>
                          <td className={td}><StatusBadge status={h.status === 'checked' ? 'success' : h.status === 'incomplete' ? 'denied' : 'inactive'} label={assessmentText[h.status]} /></td>
                          <td className={td + ' text-muted'}>{h.status === 'checked' ? `${h.checked_at ? utc(h.checked_at) + ' UTC · ' : ''}templates ${h.templates_version || 'unknown'}` : h.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableRegion>
              )}
            </div>
          )}
        </>
      )}
      <TriageDialog v={triaging} onClose={() => setTriaging(null)} />
    </Card>
  )
}

/* ---------- Tools → Nuclei: installation, policy, template catalogue ---------- */

function Facets({ title, items, active, onPick }: { title: string; items: { name: string; count: number }[]; active: string; onPick: (v: string) => void }) {
  if (items.length === 0) return null
  return (
    <div>
      <h3 className="mb-1.5 text-[0.8125rem] font-semibold">{title}</h3>
      <ul className="flex flex-wrap gap-1.5">
        {items.map((f) => (
          <li key={f.name}>
            <button type="button" aria-pressed={active === f.name} onClick={() => onPick(active === f.name ? '' : f.name)} className={cx('rounded border px-2 py-0.5 font-mono text-[0.75rem]', active === f.name ? 'border-accent bg-raised font-semibold' : 'border-border hover:bg-raised')}>
              {f.name || 'none'} <span className="num text-muted">{f.count}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function NucleiPage() {
  const user = useUser()
  const admin = user.role === 'admin'
  const qc = useQueryClient()
  const toast = useToast()
  const [f, setF] = useState({ q: '', severity: '', protocol: '', category: '', tag: '' })
  const [search, setSearch] = useState('')
  const [offset, setOffset] = useState(0)
  useEffect(() => {
    const t = window.setTimeout(() => { if (search !== f.q) { setF({ ...f, q: search }); setOffset(0) } }, 300)
    return () => window.clearTimeout(t)
  })
  const pick = (patch: Partial<typeof f>) => { setF({ ...f, ...patch }); setOffset(0) }
  const status = useQuery({ queryKey: ['nuclei'], queryFn: () => api<NucleiStatus>('GET', '/nuclei'), refetchInterval: (query) => (query.state.data?.state === 'updating' || query.state.data?.update_requested ? 2000 : 15000) })
  const params = new URLSearchParams({ limit: '50', offset: String(offset) })
  for (const [k, v] of Object.entries(f)) if (v) params.set(k, v)
  const list = useQuery({ queryKey: ['nuclei-templates', f, offset, status.data?.indexed_version, status.data?.policy], queryFn: () => api<Page<NucleiTemplate> & { total: number }>('GET', `/nuclei/templates?${params.toString()}`), placeholderData: (prev) => prev })
  const tools = useQuery({ queryKey: ['tools'], queryFn: () => api<Page<Tool>>('GET', '/tools'), enabled: admin })
  const update = useMutation({
    mutationFn: () => api('POST', '/nuclei/update'),
    onSuccess: () => { toast('success', 'Update requested. A worker starts it within a few seconds.'); void qc.invalidateQueries({ queryKey: ['nuclei'] }) },
    onError: (e) => toast('error', e.message),
  })
  // Enabling or disabling one template edits the "Disabled templates" list of the Nuclei settings.
  const toggle = useMutation({
    mutationFn: async ({ id, disable }: { id: string; disable: boolean }) => {
      const tool = tools.data?.items.find((t) => t.id === 'nuclei')
      if (!tool) throw new Error('The Nuclei settings could not be loaded.')
      const cur = ((tool.config.exclude_templates as string[] | undefined) ?? []).filter((x) => x !== id)
      return api('PATCH', '/tools/nuclei', { config: { ...tool.config, exclude_templates: disable ? [...cur, id] : cur } })
    },
    onSuccess: (_d, v) => {
      toast('success', `${v.id} ${v.disable ? 'disabled' : 'enabled'}. This applies from the next vulnerability check.`)
      void qc.invalidateQueries({ queryKey: ['tools'] })
      void qc.invalidateQueries({ queryKey: ['nuclei'] })
      void qc.invalidateQueries({ queryKey: ['nuclei-templates'] })
    },
    onError: (e) => toast('error', e.message),
  })
  const s = status.data
  const busy = s?.state === 'updating' || s?.update_requested
  return (
    <>
      <PageHeader
        title="Nuclei templates"
        description="The vulnerability assessment engine: which version is installed, how current its templates are, which templates the policy runs, and the whole catalogue."
        actions={admin ? <Button icon={RefreshCw} busy={update.isPending || Boolean(busy)} onClick={() => update.mutate()}>{busy ? 'Updating…' : 'Update templates now'}</Button> : undefined}
      />
      {status.isPending ? (
        <Card><Skeleton className="h-24 w-full" /></Card>
      ) : status.error || !s ? (
        <Card><ErrorState error={status.error} onRetry={() => void status.refetch()} /></Card>
      ) : (
        <div className="flex flex-col gap-6">
          {s.last_error && <Alert tone="warning" title="The last template update did not succeed">{s.last_error}. Checks keep using the installed templates.</Alert>}
          {!s.templates_version && <Alert tone="info" title="No templates are installed yet">They are downloaded by the first vulnerability check, or now with “Update templates now”.</Alert>}
          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Installation">
              <DataList
                items={[
                  { term: 'Nuclei engine', value: s.engine_version ? `v${s.engine_version}${s.engine_version === s.pinned_version ? ' (as tested, fixed in the worker image)' : ` — adapter tested with v${s.pinned_version}`}` : 'not reported by a worker yet', mono: true },
                  { term: 'Templates', value: s.templates_version || 'not installed', mono: true },
                  { term: 'Version changed', value: s.version_changed_at ? `${utc(s.version_changed_at)} UTC` : '—', mono: true },
                  { term: 'Last successful update check', value: s.last_update_ok_at ? `${utc(s.last_update_ok_at)} UTC` : 'never', mono: true },
                  { term: 'Last attempt', value: s.last_check_at ? `${utc(s.last_check_at)} UTC` : 'never', mono: true },
                  { term: 'Update status', value: <StatusBadge status={busy ? 'running' : s.last_error ? 'denied' : 'success'} label={busy ? 'Updating' : s.last_error ? 'Last update failed' : 'Idle'} /> },
                  { term: 'Automatic updates', value: `${s.update_before_scan ? 'Before every vulnerability check' : 'Not before checks'}${s.auto_update_hours > 0 ? `, and every ${s.auto_update_hours} h in the background` : ''}` },
                  { term: 'Catalogue', value: `${s.templates_total.toLocaleString('en')} templates indexed${s.indexed_version && s.indexed_version !== s.templates_version ? ` (from ${s.indexed_version}; re-indexing)` : ''}`, mono: true },
                ]}
              />
            </Card>
            <Card title="Template policy" description="Which templates a vulnerability check runs. A project can override it when you edit the project.">
              <DataList
                items={[
                  { term: 'Runs', value: <><span className="num font-semibold">{s.policy.selected_templates.toLocaleString('en')}</span> of {s.templates_total.toLocaleString('en')} templates</> },
                  { term: 'Protocols', value: 'HTTP only (no code, headless, file or network templates)' },
                  { term: 'Severities', value: s.policy.severities.join(', ') || 'none' },
                  { term: 'Only tags', value: s.policy.include_tags.join(', ') || 'no restriction' },
                  { term: 'Never tags', value: s.policy.exclude_tags.join(', ') || 'none' },
                  { term: 'Disruptive templates', value: s.policy.allow_intrusive ? 'Allowed (dos, fuzz, intrusive)' : 'Blocked (dos, fuzz, intrusive) — needs explicit authorization' },
                  { term: 'Disabled individually', value: s.policy.exclude_templates.length ? s.policy.exclude_templates.join(', ') : 'none', mono: true },
                ]}
              />
              <p className="mt-3 text-[0.8125rem] text-muted">Change the policy, update schedule and performance limits under Nuclei on the <Link to="/tools" className={linkCls}>Tools</Link> page{admin ? '' : ' (administrators)'}.</p>
            </Card>
          </div>
          <Card title="Catalogue" description="Every installed template. Pick a severity, protocol, category or tag to narrow the list." flush>
            <div className="flex flex-col gap-4 border-b border-border p-4">
              <Facets title="Severity" items={s.facets.severity} active={f.severity} onPick={(v) => pick({ severity: v })} />
              <Facets title="Protocol" items={s.facets.protocol} active={f.protocol} onPick={(v) => pick({ protocol: v })} />
              <Facets title="Category" items={s.facets.category.slice(0, 40)} active={f.category} onPick={(v) => pick({ category: v })} />
              <Facets title="Most used tags" items={s.facets.tag.slice(0, 60)} active={f.tag} onPick={(v) => pick({ tag: v })} />
              <div className="grid gap-4 sm:grid-cols-2 lg:max-w-2xl">
                <TextField label="Search templates" type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="ID or name, e.g. CVE-2021-41773" mono />
                <TextField label="Tag" value={f.tag} onChange={(e) => pick({ tag: e.target.value.trim().toLowerCase() })} placeholder="e.g. wordpress" mono />
              </div>
            </div>
            {list.isPending ? (
              <div className="p-4"><Skeleton className="h-5 w-full" /></div>
            ) : list.error || !list.data ? (
              <ErrorState error={list.error} onRetry={() => void list.refetch()} />
            ) : list.data.items.length === 0 ? (
              <EmptyState icon={ShieldCheck} title="No templates match">{s.templates_total === 0 ? 'The catalogue is filled in after the first template update.' : 'Clear a filter to see more.'}</EmptyState>
            ) : (
              <>
                <TableRegion label="Templates">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr>
                        <th scope="col" className={th}>Severity</th>
                        <th scope="col" className={th}>Template</th>
                        <th scope="col" className={th}>Type</th>
                        <th scope="col" className={th}>Runs</th>
                        {admin && <th scope="col" className={th}><span className="sr-only">Actions</span></th>}
                      </tr>
                    </thead>
                    <tbody>
                      {list.data.items.map((t) => {
                        const disabled = s.policy.exclude_templates.includes(t.id)
                        return (
                          <tr key={t.path}>
                            <td className={td}><SeverityBadge severity={t.severity === 'unknown' ? 'info' : t.severity} />{t.severity === 'unknown' && <span className="block text-[0.75rem] text-muted">unknown</span>}</td>
                            <th scope="row" className={td + ' min-w-72 text-left font-normal'}>
                              <details>
                                <summary className="cursor-pointer"><span className="font-mono font-medium break-all">{t.id}</span> <span className="text-muted">{t.name}</span></summary>
                                <div className="mt-1.5 flex flex-col gap-1.5 text-muted">
                                  {t.description && <p className="max-w-prose whitespace-pre-line">{t.description}</p>}
                                  {t.references.length > 0 && <ul className="flex flex-col gap-0.5">{t.references.map((r) => <li key={r} className="break-all">{/^https?:\/\//.test(r) ? <a className={linkCls} href={r} target="_blank" rel="noreferrer noopener">{r}</a> : r}</li>)}</ul>}
                                  <p className="font-mono text-[0.75rem] break-all">{t.path}{t.authors.length ? ` · by ${t.authors.join(', ')}` : ''}{t.verified ? ' · verified by its author' : ''}</p>
                                </div>
                              </details>
                              {t.tags.length > 0 && <span className="mt-1 flex flex-wrap gap-1">{t.tags.slice(0, 10).map((x) => <Tag key={x}>{x}</Tag>)}</span>}
                            </th>
                            <td className={td}><span className="font-mono text-[0.75rem]">{t.protocol}{t.category ? ` / ${t.category}` : ''}</span></td>
                            <td className={td}>{t.runs ? <StatusBadge status="success" label="Runs" /> : <><StatusBadge status="inactive" label="Does not run" /><span className="mt-0.5 block max-w-56 text-[0.75rem] text-muted">{t.why_not}</span></>}</td>
                            {admin && <td className={td}><Button size="sm" busy={toggle.isPending && toggle.variables?.id === t.id} onClick={() => toggle.mutate({ id: t.id, disable: !disabled })} aria-label={`${disabled ? 'Enable' : 'Disable'} ${t.id}`}>{disabled ? 'Enable' : 'Disable'}</Button></td>}
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </TableRegion>
                <div className="flex flex-wrap items-center gap-3 p-4 text-[0.8125rem]">
                  <span className="num text-muted">{(offset + 1).toLocaleString('en')}–{(offset + list.data.items.length).toLocaleString('en')} of {list.data.total.toLocaleString('en')}</span>
                  <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button>
                  <Button size="sm" disabled={offset + 50 >= list.data.total} onClick={() => setOffset(offset + 50)}>Next</Button>
                </div>
              </>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
