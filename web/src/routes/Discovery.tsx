import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from '@tanstack/react-router'
import { BellRing, Boxes, Cloud, Download, ExternalLink, Gauge, Globe, History, Network, Plug, Radar, Search, Server, ShieldAlert, ShieldCheck, type LucideIcon } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { AIReviewPanel, AIVerdictBadge, useAIReviews } from '../components/AIReview'
import { ScanProgress } from '../components/ScanProgress'
import { FilterBar, FilterInput, FilterSearch, FilterSelect, Pagination } from '../components/filters'
import { ScanWorkflow } from '../components/ScanWorkflow'
import { Alert, Button, Card, DataList, Dialog, EmptyState, ErrorState, PageHeader, SeverityBadge, Skeleton, StatusBadge, TableRegion, Tag, TextAreaField, cx, td, th, useToast } from '../components/ui'
import { api, ApiError, type AlertItem, type AlertKind, type AlertList, type Asset, type AssetDetail, type HostProfile, type Page, type Project, type Scan, type ToolExecution, type Vulnerability, type VulnerabilityList, type WatchEvent } from '../lib/api'
import { assetTypeLabels, elapsed, eventLabels, portService, utc } from '../lib/format'
import { useUser } from '../lib/session'
import { AssessmentSection, FindingDetails, findingState, severityOrder, TriageDialog } from './Vulns'
import { ScreenshotFigure } from './Screenshots'

const linkCls = 'font-medium text-link underline underline-offset-2'

/**
 * The web address to open for a hostname: the one the HTTP probe found, or else HTTPS on the name.
 * The stored address comes from a scan, so anything that is not plain http(s) is ignored.
 */
function hostLink(a: { value: string; type: string; profile?: HostProfile | null }): string | null {
  const found = a.profile?.http_up ? a.profile.http_url : ''
  // An address is only worth opening when a web server was found on it.
  if (a.type === 'ip_address') return /^https?:\/\/[^\s"'<>]+$/i.test(found) ? found : null
  if (a.type !== 'subdomain' && a.type !== 'root_domain') return null
  return /^https?:\/\/[^\s"'<>]+$/i.test(found) ? found : `https://${a.value}`
}

/** A link that looks like a small button and opens the host's web page in a new tab. */
function OpenHostLink({ a, label = 'Open', compact }: { a: { value: string; type: string; profile?: HostProfile | null }; label?: string; compact?: boolean }) {
  const href = hostLink(a)
  if (!href) return null
  if (compact) {
    // A small icon right after the hostname: it takes no column of its own.
    return (
      <a
        href={href}
        target="_blank"
        rel="noreferrer noopener"
        title={`Open ${href} in a new tab`}
        className="ml-1.5 inline-flex size-6 shrink-0 items-center justify-center rounded align-middle text-muted transition-colors hover:bg-raised hover:text-text"
      >
        <ExternalLink aria-hidden className="size-3.5" />
        <span className="sr-only">Open {a.value} in a new tab</span>
      </a>
    )
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      title={href}
      className="inline-flex min-h-8 items-center justify-center gap-2 rounded-md border border-border-strong bg-surface px-2.5 text-[0.8125rem] font-medium whitespace-nowrap text-text transition-colors hover:bg-raised"
    >
      <ExternalLink aria-hidden className="size-4" />
      {label}
      <span className="sr-only"> {a.value} in a new tab</span>
    </a>
  )
}

/** Sites a web server serves under this name although DNS does not point the name at it. */
function VHostList({ host, items }: { host: string; items: NonNullable<AssetDetail['vhosts']> }) {
  return (
    <div className="flex flex-col gap-2 text-[0.8125rem]">
      <ul className="flex flex-col gap-2">
        {items.map((v) => {
          const std = (v.scheme === 'https' && v.port === 443) || (v.scheme === 'http' && v.port === 80)
          const url = `${v.scheme}://${host}${std ? '' : `:${v.port}`}/`
          return (
            <li key={`${v.ip}:${v.port}`} className="flex flex-col gap-1">
              <span className="flex flex-wrap items-baseline gap-x-2">
                <Tag>{v.kind === 'origin' ? 'Served directly' : 'Hidden site'}</Tag>
                <span className="font-mono break-all">{v.scheme}://{v.ip}:{v.port}</span>
                <span className="num font-mono">→ {v.status}</span>
                {v.title && <span className="text-muted">“{v.title}”</span>}
              </span>
              <span className="text-muted">
                {v.kind === 'origin'
                  ? 'DNS points this name at other addresses (usually a CDN or WAF), but this address serves it too: the protection in front can be bypassed by going there directly.'
                  : 'This name does not resolve in DNS, but this address serves a site of its own for it.'}
                {' '}First seen {utc(v.first_seen_at)}, last seen {utc(v.last_seen_at)} UTC.
              </span>
              <code className="block overflow-x-auto rounded-md border border-border bg-bg px-2 py-1 font-mono text-[0.75rem] whitespace-pre">curl -sk --resolve {host}:{v.port}:{v.ip} {url}</code>
            </li>
          )
        })}
      </ul>
      <p className="text-[0.75rem] text-muted">Found by asking the address for this name and comparing the answer with the answer for names that do not exist. The command shows the page from your own computer.</p>
    </div>
  )
}

/** Filters live in the URL so a filtered view can be bookmarked and shared. */
function useUrlFilters<T extends Record<string, string>>(defaults: T): [T, (patch: Partial<T>) => void] {
  const read = (): T => {
    const sp = new URLSearchParams(window.location.search)
    const out = { ...defaults }
    for (const k of Object.keys(defaults)) if (sp.has(k)) (out as Record<string, string>)[k] = sp.get(k) ?? ''
    return out
  }
  const [state, setState] = useState<T>(read)
  const update = (patch: Partial<T>) => {
    // A list that has pages goes back to the first one whenever a filter changes.
    const next = { ...state, ...('page' in state && !('page' in patch) ? { page: '' } : {}), ...patch }
    setState(next)
    const sp = new URLSearchParams()
    for (const [k, v] of Object.entries(next)) if (v) sp.set(k, v)
    const qs = sp.toString()
    window.history.replaceState(null, '', qs ? `?${qs}` : window.location.pathname)
  }
  return [state, update]
}

function query(filters: Record<string, string>, extra: Record<string, string> = {}) {
  const sp = new URLSearchParams()
  // scope=all is the page's way of saying "no scope filter"; the API simply gets no scope parameter.
  for (const [k, v] of Object.entries({ ...filters, ...extra })) if (v && k !== 'page' && !(k === 'scope' && v === 'all')) sp.set(k, v)
  return sp.toString()
}

function useProjects() {
  return useQuery({ queryKey: ['projects'], queryFn: () => api<Page<Project>>('GET', '/projects'), staleTime: 30_000 })
}

function ProjectSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const projects = useProjects()
  return <FilterSelect label="Project" value={value} onChange={onChange} options={[{ value: '', label: 'All projects', short: 'All' }, ...(projects.data?.items.map((p) => ({ value: p.id, label: p.name })) ?? [])]} />
}

const PAGE_SIZE = 50

/** The page number kept in the address bar ("" is page 1). */
function pageOf(v: string) {
  const n = Number.parseInt(v, 10)
  return Number.isFinite(n) && n > 1 ? n : 1
}

/** limit and offset for the list request of the given page. */
function paging(page: number) {
  return { limit: String(PAGE_SIZE), offset: String((page - 1) * PAGE_SIZE) }
}

type Paged = { items: unknown[]; total?: number } | undefined

const lastPage = (data: Paged) => Math.max(1, Math.ceil((data?.total ?? 0) / PAGE_SIZE))

/** When the list shrank, or a link names a page that does not exist, go to the last page there is. */
function useExistingPage(data: Paged, page: number, onPage: (page: string) => void) {
  const last = lastPage(data)
  const beyond = Boolean(data) && page > last
  useEffect(() => {
    if (beyond) onPage(last > 1 ? String(last) : '')
  }, [beyond, last]) // eslint-disable-line react-hooks/exhaustive-deps
}

/** The page numbers under a list. */
function Pages({ data, page, noun, busy, onPage }: { data: Paged; page: number; noun: string; busy: boolean; onPage: (page: string) => void }) {
  const total = data?.total ?? 0
  const last = lastPage(data)
  if (!data) return null
  return <Pagination page={Math.min(page, last)} pageSize={PAGE_SIZE} total={total} shown={data.items.length} noun={noun} busy={busy} onPage={(p) => onPage(p > 1 ? String(p) : '')} />
}

/* ---------- scans ---------- */

export function ScansPage() {
  const [f, setF] = useUrlFilters({ project_id: '', page: '' })
  const page = pageOf(f.page)
  const q = useQuery({
    queryKey: ['scans', 'list', f],
    queryFn: () => api<Page<Scan>>('GET', `/scans?${query(f, paging(page))}`),
    placeholderData: keepPreviousData,
    refetchInterval: 4000,
  })
  useExistingPage(q.data, page, (v) => setF({ page: v }))
  const rows = q.data?.items ?? []
  const now = Date.now()
  return (
    <>
      <PageHeader title="Scans" description="Every discovery run: queued, running and finished." />
      <Card flush>
        <FilterBar label="Filter scans">
          <ProjectSelect value={f.project_id} onChange={(v) => setF({ project_id: v })} />
        </FilterBar>
        {q.isPending ? (
          <div className="p-4"><Skeleton className="h-5 w-full" /></div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={Radar} title="No scans yet">Start one from a project page, or give a project a schedule.</EmptyState>
        ) : (
          <>
            <TableRegion label="Scans">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Started (UTC)</th>
                    <th scope="col" className={th}>Project</th>
                    <th scope="col" className={th}>State</th>
                    <th scope="col" className={th}>Progress</th>
                    <th scope="col" className={th}>Took</th>
                    <th scope="col" className={th}>Trigger</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((s) => (
                    <tr key={s.id} className="hover:bg-raised">
                      <td className={td + ' num font-mono'}>
                        <Link to="/scans/$id" params={{ id: s.id }} className={linkCls}>{utc(s.started_at ?? s.created_at)}</Link>
                      </td>
                      <td className={td}>
                        <Link to="/projects/$id" params={{ id: s.project_id }} className={linkCls}>{s.project_name}</Link>
                      </td>
                      <td className={td}><StatusBadge status={s.state} /></td>
                      <td className={td + ' min-w-40'}>
                        <progress className="wt-progress" max={100} value={s.progress} aria-label={`Progress of scan started ${utc(s.started_at ?? s.created_at)}`} aria-valuetext={`${s.progress}%, ${s.tools_done} of ${s.tools_total} tool runs`} />
                        <span className="num mt-1 block font-mono text-[0.75rem] text-muted">{s.tools_done}/{s.tools_total} tool runs</span>
                      </td>
                      <td className={td + ' num font-mono text-muted'}>{elapsed(s.started_at, s.finished_at, now)}</td>
                      <td className={td + ' text-muted'}>{s.trigger}{s.is_baseline ? ' · first scan' : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
            <Pages data={q.data} page={page} noun="scans" busy={q.isPlaceholderData} onPage={(v) => setF({ page: v })} />
          </>
        )}
      </Card>
    </>
  )
}

export function ScanDetailPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const user = useUser()
  const qc = useQueryClient()
  const toast = useToast()
  const [log, setLog] = useState<ToolExecution | null>(null)
  const q = useQuery({
    queryKey: ['scan', id],
    queryFn: () => api<{ scan: Scan; tool_executions: ToolExecution[]; server_time: string }>('GET', `/scans/${id}`),
    refetchInterval: (query) => (['QUEUED', 'RUNNING'].includes(query.state.data?.scan.state ?? '') ? 1500 : false),
  })
  const events = useQuery({ queryKey: ['events', 'scan', id, q.data?.scan.state], queryFn: () => api<Page<WatchEvent>>('GET', `/events?scan_id=${id}&limit=100`), enabled: Boolean(q.data) })
  const cancel = useMutation({
    mutationFn: () => api('POST', `/scans/${id}/cancel`),
    onSuccess: () => {
      toast('success', 'Cancellation requested. Running tools are being stopped.')
      void qc.invalidateQueries({ queryKey: ['scan', id] })
    },
    onError: (e) => toast('error', e.message),
  })
  // Announce the end of the scan to assistive technology without repeating every poll.
  const [announce, setAnnounce] = useState('')
  const state = q.data?.scan.state
  useEffect(() => {
    if (state && !['QUEUED', 'RUNNING'].includes(state)) setAnnounce(`Scan ${state.toLowerCase().replace(/_/g, ' ')}.`)
  }, [state])

  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!q.data) {
    return (
      <>
        <PageHeader title="Scan" />
        <Card><Skeleton className="h-32 w-full" /></Card>
      </>
    )
  }
  const { scan, tool_executions: execs } = q.data
  const now = new Date(q.data.server_time).getTime()
  const active = scan.state === 'QUEUED' || scan.state === 'RUNNING'
  const warnings = scan.stats.warnings ?? []
  // The list shows changes to the attack surface; bookkeeping events are left out.
  const changeEvents = (events.data?.items ?? []).filter((e) => e.type !== 'ASSET_VERIFIED' && e.type !== 'SCAN_COMPLETED')
  return (
    <>
      <PageHeader
        title={`Scan of ${scan.project_name}`}
        description={<>Started {utc(scan.started_at ?? scan.created_at)} UTC · {scan.trigger === 'schedule' ? 'scheduled' : 'started manually'}{scan.is_baseline ? ' · first (baseline) scan' : ''}{scan.attempt > 1 ? ` · attempt ${scan.attempt}` : ''}</>}
        actions={active && ['admin', 'operator'].includes(user.role) && <Button variant="danger" busy={cancel.isPending} disabled={scan.cancel_requested} onClick={() => cancel.mutate()}>{scan.cancel_requested ? 'Cancelling…' : 'Cancel scan'}</Button>}
      />
      <p role="status" className="sr-only">{announce}</p>
      <div className="flex flex-col gap-6">
        <Card>
          <ScanProgress scan={scan} now={now} linkTo={false} />
          {scan.error && <div className="mt-4"><Alert tone={scan.state === 'CANCELLED' ? 'info' : 'error'} title={scan.error} /></div>}
          {warnings.length > 0 && (
            <div className="mt-4">
              <Alert tone="warning" title={`${warnings.length} warning${warnings.length === 1 ? '' : 's'}`}>
                <ul className="list-disc pl-4">{warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
              </Alert>
            </div>
          )}
          {scan.recovery === 'restored' && <p className="mt-4 text-[0.8125rem] text-muted">This scan was interrupted and started again from the state saved before it. It reports what an uninterrupted scan would have reported.</p>}
          {scan.recovery === 'lost' && <div className="mt-4"><Alert tone="warning" title="The project has no starting point until its next scan">This scan could not go back to the state saved before it. The next scan of the project sets a new starting point and reports no changes; changes are reported again from the scan after that.</Alert></div>}
          {scan.is_baseline && !active && <p className="mt-4 text-[0.8125rem] text-muted">This scan set the project&rsquo;s starting point: what it found is the baseline. Notifications are sent for changes found by later scans.</p>}
          <p className="mt-4 text-[0.8125rem]">
            <Link to="/projects/$id" params={{ id: scan.project_id }} className={linkCls}>Go to project</Link>
            <span className="mx-2 text-muted">·</span>
            <a href={`/assets?project_id=${scan.project_id}`} className={linkCls}>View its assets</a>
          </p>
        </Card>

        <Card title="Workflow" description="The steps of this scan, left to right. Subdomain sources run side by side. Press a step to see its output." flush>
          {execs.length === 0 ? (
            <EmptyState icon={Radar} title={active ? 'Planning the steps…' : 'No step was run'} />
          ) : (
            <ScanWorkflow scan={scan} execs={execs} now={now} onOpen={setLog} />
          )}
        </Card>

        <Card title="Tool runs" description="Each tool Watchtower ran in this scan, in order" flush>
          {execs.length === 0 ? (
            <EmptyState icon={Radar} title={active ? 'Planning tool runs…' : 'No tool was run'} />
          ) : (
            <TableRegion label="Tool runs">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>#</th>
                    <th scope="col" className={th}>Tool</th>
                    <th scope="col" className={th}>Input</th>
                    <th scope="col" className={th}>State</th>
                    <th scope="col" className={th}>Took</th>
                    <th scope="col" className={th}>Accepted</th>
                    <th scope="col" className={th}>Rejected</th>
                    <th scope="col" className={th}><span className="sr-only">Details</span></th>
                  </tr>
                </thead>
                <tbody>
                  {execs.map((e) => (
                    <tr key={e.id}>
                      <td className={td + ' num font-mono text-muted'}>{e.seq}</td>
                      <td className={td}>
                        <span className="font-mono font-medium">{e.tool_id}</span>
                        <span className="block text-[0.75rem] text-muted">{e.module_id}{e.tool_version && e.tool_version !== 'built-in' ? ` · v${e.tool_version}` : ''}</span>
                      </td>
                      <td className={td + ' font-mono text-muted'}>{e.input}</td>
                      <td className={td}>
                        <StatusBadge status={e.state} />
                        {(e.detail || e.error) && <span className="mt-1 block max-w-xs text-[0.75rem] text-muted">{e.detail || e.error}</span>}
                      </td>
                      <td className={td + ' num font-mono text-muted'}>{elapsed(e.started_at, e.finished_at, now)}</td>
                      <td className={td + ' num font-mono'}>{e.findings}</td>
                      <td className={td + ' num font-mono text-muted'}>{e.rejected}</td>
                      <td className={td + ' text-right'}>
                        {(e.stderr_tail || e.error) && (
                          <Button size="sm" variant="ghost" onClick={() => setLog(e)} aria-label={`Output of ${e.tool_id} for ${e.input}`}>Output</Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          )}
          <p className="border-t border-border px-4 py-3 text-[0.75rem] text-muted">“Rejected” counts output lines that were malformed, duplicates outside the requested domain, or wildcard matches. They are never silently dropped.</p>
        </Card>

        <Card title="Changes found by this scan" flush>
          {events.isPending ? (
            <div className="p-4"><Skeleton className="h-5 w-full" /></div>
          ) : changeEvents.length === 0 ? (
            <EmptyState icon={History} title={active ? 'Nothing yet' : 'No changes'}>{active ? 'Changes appear here as the scan stores its results.' : 'This scan found nothing new and nothing different.'}</EmptyState>
          ) : (
            <EventTable events={changeEvents} showProject={false} />
          )}
        </Card>
      </div>
      <Dialog open={log !== null} onClose={() => setLog(null)} title={log ? `${log.tool_id} — ${log.input}` : ''} footer={<Button onClick={() => setLog(null)}>Close</Button>}>
        {log && (
          <div className="flex flex-col gap-3">
            <DataList items={[{ term: 'State', value: <StatusBadge status={log.state} /> }, { term: 'What happened', value: log.detail || '—' }, { term: 'Results', value: `${log.findings} accepted, ${log.rejected} rejected`, mono: true }, { term: 'Took', value: elapsed(log.started_at, log.finished_at, Date.now()), mono: true }, { term: 'Exit code', value: log.exit_code ?? '—', mono: true }, { term: 'Error', value: log.error || '—' }]} />
            <div>
              <h3 className="mb-1.5 text-[0.8125rem] font-medium text-muted">Last lines of the tool&rsquo;s error output (secrets removed)</h3>
              <pre tabIndex={0} className="max-h-72 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-[0.75rem] whitespace-pre-wrap text-text">{log.stderr_tail || '(empty)'}</pre>
            </div>
          </div>
        )}
      </Dialog>
    </>
  )
}

/* ---------- events ---------- */

function EventTable({ events, showProject }: { events: WatchEvent[]; showProject: boolean }) {
  return (
    <TableRegion label="Events">
      <table className="w-full border-collapse">
        <thead>
          <tr>
            <th scope="col" className={th}>Time (UTC)</th>
            {showProject && <th scope="col" className={th}>Project</th>}
            <th scope="col" className={th}>Event</th>
            <th scope="col" className={th}>Severity</th>
            <th scope="col" className={th}>What happened</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className="hover:bg-raised">
              <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(e.occurred_at)}</td>
              {showProject && <td className={td}><Link to="/projects/$id" params={{ id: e.project_id }} className={linkCls}>{e.project_name}</Link></td>}
              <td className={td + ' whitespace-nowrap'}>
                {eventLabels[e.type] ?? e.type}
                {e.baseline && <span className="ml-2"><Tag>baseline</Tag></span>}
              </td>
              <td className={td}><SeverityBadge severity={e.severity} /></td>
              <td className={td}>
                {e.summary}
                {e.scan_id && showProject && (
                  <Link to="/scans/$id" params={{ id: e.scan_id }} className={cx(linkCls, 'ml-2 text-[0.75rem]')}>scan<span className="sr-only"> that found this</span></Link>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableRegion>
  )
}

export function EventsPage() {
  const [f, setF] = useUrlFilters({ project_id: '', type: '', page: '' })
  const page = pageOf(f.page)
  const q = useQuery({
    queryKey: ['events', 'list', f],
    queryFn: () => api<Page<WatchEvent>>('GET', `/events?${query(f, paging(page))}`),
    placeholderData: keepPreviousData,
    refetchInterval: 10_000,
  })
  useExistingPage(q.data, page, (v) => setF({ page: v }))
  const rows = q.data?.items ?? []
  return (
    <>
      <PageHeader title="Events" description="Every change Watchtower detected, newest first. Events from a project's first scan are marked baseline." />
      <Card flush>
        <FilterBar label="Filter events" active={(f.project_id ? 1 : 0) + (f.type ? 1 : 0)} onReset={() => setF({ project_id: '', type: '' })}>
          <ProjectSelect value={f.project_id} onChange={(v) => setF({ project_id: v })} />
          <FilterSelect label="Event" value={f.type} onChange={(v) => setF({ type: v })} options={[{ value: '', label: 'All types', short: 'All' }, ...Object.entries(eventLabels).map(([k, v]) => ({ value: k, label: v }))]} />
        </FilterBar>
        {q.isPending ? (
          <div className="p-4"><Skeleton className="h-5 w-full" /></div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={History} title="No events match">Events are created when a scan finds something new or different.</EmptyState>
        ) : (
          <>
            <EventTable events={rows} showProject />
            <Pages data={q.data} page={page} noun="events" busy={q.isPlaceholderData} onPage={(v) => setF({ page: v })} />
          </>
        )}
      </Card>
    </>
  )
}

/* ---------- alerts ---------- */

const alertMeta: Record<AlertKind, { label: string; icon: LucideIcon; what: string }> = {
  new_port: { label: 'New open port', icon: Plug, what: 'A port that was closed in earlier scans is open on a host that was already known.' },
  new_ip: { label: 'New IP address', icon: Network, what: 'A known host now resolves to an address it did not have before.' },
  new_vulnerability: { label: 'New vulnerability', icon: ShieldAlert, what: 'The vulnerability check reported a finding for the first time.' },
  http_status: { label: 'HTTP status changed', icon: Gauge, what: 'A host answers with a different status code, started answering, or stopped.' },
  new_subdomain: { label: 'New subdomain', icon: Globe, what: 'A hostname that was not known before.' },
}

/** The addresses a host gained, from an address-change alert. */
function addedAddresses(a: AlertItem): string[] {
  const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])
  const before = new Set(list(a.previous.addresses))
  return list(a.current.addresses).filter((x) => !before.has(x))
}

/** Asks why an alert is closed. The reason is kept with the alert in the history. */
function CloseAlertDialog({ alert, onClose }: { alert: AlertItem | null; onClose: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [reason, setReason] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    if (alert) {
      setReason('')
      setError('')
    }
  }, [alert])
  const close = useMutation({
    mutationFn: () => api('POST', `/alerts/${alert!.id}/close`, { reason: reason.trim() }),
    onSuccess: () => {
      toast('success', 'Alert closed. It is now in the history of closed alerts.')
      void qc.invalidateQueries({ queryKey: ['alerts'] })
      onClose()
    },
    onError: (e) => (e instanceof ApiError && e.fields.reason ? setError(e.fields.reason) : toast('error', e.message)),
  })
  const submit = () => {
    if (reason.trim().length < 3) {
      setError('Say why the alert is closed (at least 3 characters).')
      return
    }
    close.mutate()
  }
  return (
    <Dialog
      open={alert !== null}
      onClose={onClose}
      title="Close this alert?"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={close.isPending} onClick={submit}>Close alert</Button>
        </>
      }
    >
      {alert && (
        <div className="flex flex-col gap-4">
          <p className="text-[0.8125rem]">
            <span className="font-medium">{alertMeta[alert.kind]?.label ?? alert.kind}</span>
            {alert.asset_value && <> on <span className="font-mono break-all">{alert.asset_value}</span></>}
            <span className="mt-1 block text-muted">{alert.summary}</span>
          </p>
          <TextAreaField
            label="Reason"
            value={reason}
            onChange={(e) => { setReason(e.target.value); setError('') }}
            error={error}
            rows={3}
            maxLength={500}
            hint="For example: expected change, fixed, false alarm. The reason, your name and the time are kept in the history of closed alerts, and the alert can be reopened from there."
          />
        </div>
      )}
    </Dialog>
  )
}

export function AlertsPage() {
  const [f, setF] = useUrlFilters({ project_id: '', kind: '', state: '', page: '' })
  const [open, setOpen] = useState<string | null>(null)
  const [closing, setClosing] = useState<AlertItem | null>(null)
  const canOperate = useUser().role !== 'viewer'
  const qc = useQueryClient()
  const toast = useToast()
  const history = f.state === 'closed'
  const page = pageOf(f.page)
  const q = useQuery({
    queryKey: ['alerts', 'list', f],
    queryFn: () => api<AlertList>('GET', `/alerts?${query(f, paging(page))}`),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  })
  const reopen = useMutation({
    mutationFn: (a: AlertItem) => api('POST', `/alerts/${a.id}/reopen`),
    onSuccess: () => {
      toast('success', 'Alert reopened.')
      void qc.invalidateQueries({ queryKey: ['alerts'] })
    },
    onError: (e) => toast('error', e.message),
  })
  useExistingPage(q.data, page, (v) => setF({ page: v }))
  const rows = q.data?.items ?? []
  const first = q.data
  const counts = first?.counts ?? []
  const tab = (state: '' | 'closed', label: string, n: number | undefined) => (
    <button
      type="button"
      role="tab"
      aria-selected={f.state === state}
      onClick={() => setF({ state })}
      className={cx('-mb-px border-b-2 px-3 py-2 text-sm font-medium', f.state === state ? 'border-accent text-text' : 'border-transparent text-muted hover:text-text')}
    >
      {label}
      {n !== undefined && <span className="num ml-2 font-mono text-[0.75rem] text-muted">{n}</span>}
    </button>
  )
  return (
    <>
      <PageHeader
        title="Alerts"
        description="The changes worth a look right away: new open ports, new IP addresses, new vulnerabilities, HTTP status changes and new subdomains. Only what changed after a project's first scan is listed. The same alerts are sent to your notification channels, first in the message after each scan. Close an alert when it is dealt with; closed alerts stay in the history with the reason."
      />
      <ul className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5" aria-label="Open alerts by kind">
        {(Object.keys(alertMeta) as AlertKind[]).map((k) => {
          const c = counts.find((x) => x.kind === k)
          const m = alertMeta[k]
          const on = f.kind === k
          return (
            <li key={k}>
              <button
                type="button"
                aria-pressed={on}
                title={m.what}
                onClick={() => setF({ kind: on ? '' : k })}
                className={cx('flex w-full flex-col gap-1 rounded-lg border bg-surface p-3 text-left transition-colors hover:bg-raised', on ? 'border-accent ring-1 ring-accent' : 'border-border')}
              >
                <span className="flex items-center gap-2 text-[0.8125rem] font-medium">
                  <m.icon aria-hidden className="size-4 text-muted" />
                  {m.label}
                </span>
                <span className="num font-mono text-2xl font-semibold">{c ? c.total : '–'}</span>
                <span className="text-[0.75rem] text-muted">open · {c ? c.last_day : '–'} from the last 24 hours · {c ? c.closed : '–'} closed</span>
              </button>
            </li>
          )
        })}
      </ul>
      <Card flush>
        <div role="tablist" aria-label="Open or closed alerts" className="flex gap-1 border-b border-border px-3 pt-1">
          {tab('', 'Open', first?.open)}
          {tab('closed', 'Closed (history)', first?.closed)}
        </div>
        <FilterBar label="Filter alerts" active={(f.project_id ? 1 : 0) + (f.kind ? 1 : 0)} onReset={() => setF({ project_id: '', kind: '' })}>
          <ProjectSelect value={f.project_id} onChange={(v) => setF({ project_id: v })} />
          <FilterSelect label="Alert" value={f.kind} onChange={(v) => setF({ kind: v })} options={[{ value: '', label: 'All alerts', short: 'All' }, ...(Object.keys(alertMeta) as AlertKind[]).map((k) => ({ value: k, label: alertMeta[k].label }))]} />
        </FilterBar>
        {q.isPending ? (
          <div className="p-4"><Skeleton className="h-5 w-full" /></div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          history ? (
            <EmptyState icon={BellRing} title="No closed alerts">Alerts you close appear here with the reason, who closed them and when.</EmptyState>
          ) : (
            <EmptyState icon={BellRing} title={f.kind || f.project_id ? 'No open alerts match' : 'No open alerts'}>
              Alerts appear when a scan after a project's first one finds a new open port, a new IP address, a new vulnerability, a changed HTTP status or a new subdomain.
            </EmptyState>
          )
        ) : (
          <>
            <TableRegion label={history ? 'Closed alerts' : 'Open alerts'}>
              <table className="w-full border-collapse">
                <caption className="sr-only">{history ? 'Closed alerts with the reason, newest alert first' : 'Open alerts, newest first'}</caption>
                <thead>
                  <tr>
                    <th scope="col" className={th}>Time (UTC)</th>
                    <th scope="col" className={th}>Alert</th>
                    <th scope="col" className={th}>Host</th>
                    <th scope="col" className={th}>What happened</th>
                    <th scope="col" className={th}>Severity</th>
                    {history && <th scope="col" className={th}>Closed</th>}
                    {(history || canOperate) && <th scope="col" className={th}><span className="sr-only">Actions</span></th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => {
                    const m = alertMeta[a.kind]
                    const added = a.kind === 'new_ip' ? addedAddresses(a) : []
                    return (
                      <tr key={a.id} className="hover:bg-raised">
                        <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(a.occurred_at)}</td>
                        <td className={td + ' whitespace-nowrap'}>
                          <span className="inline-flex items-center gap-2 font-medium">
                            {m && <m.icon aria-hidden className="size-4 text-muted" />}
                            {m?.label ?? a.kind}
                          </span>
                        </td>
                        <th scope="row" className={td + ' min-w-48 text-left font-normal'}>
                          {a.asset_id && a.asset_value ? (
                            <button type="button" onClick={() => setOpen(a.asset_id)} className={cx(linkCls, 'font-mono [overflow-wrap:anywhere] text-left')}>{a.asset_value}</button>
                          ) : (
                            <span className="text-muted">—</span>
                          )}
                          {!f.project_id && <Link to="/projects/$id" params={{ id: a.project_id }} className="block text-[0.75rem] text-muted underline-offset-2 hover:underline">{a.project_name}</Link>}
                        </th>
                        <td className={td}>
                          {a.summary}
                          {added.length > 0 && (
                            <span className="mt-1 flex flex-wrap items-center gap-1.5 text-[0.75rem] text-muted">
                              New: {added.map((ip) => <Tag key={ip}>{ip}</Tag>)}
                            </span>
                          )}
                        </td>
                        <td className={td}><SeverityBadge severity={a.severity} /></td>
                        {history && (
                          <td className={td + ' max-w-80 min-w-56'}>
                            <span className="block [overflow-wrap:anywhere]">{a.close_reason}</span>
                            <span className="mt-0.5 block text-[0.75rem] text-muted">
                              {a.closed_by || 'a deleted user'} · <span className="num font-mono">{a.closed_at ? utc(a.closed_at) : ''}</span> UTC
                            </span>
                          </td>
                        )}
                        {(history || canOperate) && (
                          <td className={td + ' text-right whitespace-nowrap'}>
                            {canOperate && (history ? (
                              <Button size="sm" busy={reopen.isPending && reopen.variables?.id === a.id} onClick={() => reopen.mutate(a)} aria-label={`Reopen the alert ${m?.label ?? a.kind} on ${a.asset_value}`}>Reopen</Button>
                            ) : (
                              <Button size="sm" onClick={() => setClosing(a)} aria-label={`Close the alert ${m?.label ?? a.kind} on ${a.asset_value}`}>Close</Button>
                            ))}
                          </td>
                        )}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </TableRegion>
            <Pages data={q.data} page={page} noun={history ? 'closed alerts' : 'alerts'} busy={q.isPlaceholderData} onPage={(v) => setF({ page: v })} />
          </>
        )}
      </Card>
      <CloseAlertDialog alert={closing} onClose={() => setClosing(null)} />
      <AssetDetailDialog id={open} onClose={() => setOpen(null)} onOpen={setOpen} />
    </>
  )
}

/* ---------- vulnerabilities ---------- */


function VulnRow({ v, showProject, onTriage }: { v: Vulnerability; showProject: boolean; onTriage?: (v: Vulnerability) => void }) {
  const st = findingState(v)
  return (
    <tr>
      <td className={td}><SeverityBadge severity={v.severity} /></td>
      <th scope="row" className={td + ' min-w-64 text-left font-normal'}>
        <details>
          <summary className="cursor-pointer font-medium">{v.name}</summary>
          <FindingDetails v={v} />
        </details>
        <span className="mt-0.5 block font-mono text-[0.75rem] text-muted">{v.template_id}{v.matcher ? ` · ${v.matcher}` : ''}</span>
        <AIVerdictBadge kind="finding" subjectId={v.id} className="mt-0.5" />
      </th>
      <td className={td}>
        <span className="font-mono whitespace-nowrap">{v.host}</span>
        {showProject && <span className="block text-[0.75rem] text-muted">{v.project_name}</span>}
      </td>
      <td className={td + ' max-w-96 min-w-56'}><span className="font-mono text-[0.75rem] break-all">{v.matched_at}</span></td>
      <td className={td}>
        <StatusBadge status={st.status} label={st.label} />
        {onTriage && v.status === 'open' && <Button size="sm" className="mt-1.5" onClick={() => onTriage(v)} aria-label={`Decide about ${v.name} on ${v.host}`}>{v.triage === 'none' ? 'Decide' : 'Change'}</Button>}
      </td>
      <td className={td + ' num whitespace-nowrap'}>{utc(v.first_seen_at)}</td>
      <td className={td + ' num whitespace-nowrap'}>{utc(v.last_seen_at)}</td>
    </tr>
  )
}

export function VulnerabilitiesPage() {
  const [f, setF] = useUrlFilters({ project_id: '', severity: '', status: 'open', triage: '', q: '' })
  const [triaging, setTriaging] = useState<Vulnerability | null>(null)
  const viewer = useUser().role === 'viewer'
  const [search, setSearch] = useState(f.q)
  useEffect(() => {
    const t = setTimeout(() => { if (search !== f.q) setF({ q: search }) }, 300)
    return () => clearTimeout(t)
  }, [search]) // eslint-disable-line react-hooks/exhaustive-deps
  const { status, ...rest } = f
  const q = useQuery({
    queryKey: ['vulnerabilities', f],
    queryFn: () => api<VulnerabilityList>('GET', `/vulnerabilities?${query(rest, status === 'all' ? {} : { status })}`),
    refetchInterval: 10_000,
  })
  const rows = q.data?.items ?? []
  const open = q.data?.open_by_severity ?? {}
  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="What the vulnerability check (Nuclei) found on in-scope hostnames, most severe first. A finding is marked “no longer found” after several completed checks in a row stop reporting it. The check runs only in projects that permit vulnerability checks."
      />
      <Card flush>
        <dl className="flex flex-wrap gap-x-6 gap-y-2 border-b border-border p-4 text-[0.8125rem]">
          {severityOrder.map((s) => (
            <div key={s} className="flex items-baseline gap-2">
              <dt><SeverityBadge severity={s} /></dt>
              <dd className="num font-semibold">{open[s] ?? 0} <span className="font-normal text-muted">open</span></dd>
            </div>
          ))}
        </dl>
        <FilterBar
          label="Filter vulnerabilities"
          search={<FilterSearch label="Search vulnerabilities" value={search} onChange={setSearch} placeholder="Search by name, template or host" />}
          active={[f.q, f.project_id, f.severity, f.triage, f.status === 'open' ? '' : f.status].filter(Boolean).length}
          onReset={() => { setSearch(''); setF({ q: '', project_id: '', severity: '', status: 'open', triage: '' }) }}
        >
          <ProjectSelect value={f.project_id} onChange={(v) => setF({ project_id: v })} />
          <FilterSelect label="Severity" value={f.severity} onChange={(v) => setF({ severity: v })} options={[{ value: '', label: 'All severities', short: 'All' }, ...severityOrder.map((x) => ({ value: x, label: x.charAt(0).toUpperCase() + x.slice(1) }))]} />
          <FilterSelect label="Status" value={f.status} neutral="open" onChange={(v) => setF({ status: v })} options={[{ value: 'open', label: 'Open' }, { value: 'resolved', label: 'No longer found' }, { value: 'all', label: 'All' }]} />
          <FilterSelect label="Decision" value={f.triage} onChange={(v) => setF({ triage: v })} options={[{ value: '', label: 'Any' }, { value: 'none', label: 'Undecided' }, { value: 'accepted_risk', label: 'Accepted risk' }, { value: 'false_positive', label: 'False positive' }]} />
        </FilterBar>
        {q.isPending ? (
          <div className="p-4"><Skeleton className="h-5 w-full" /></div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={ShieldCheck} title="No vulnerabilities match">
            Findings appear here after a scan of a project that permits vulnerability checks. Set that under “What may this project do?” when you edit a project.
          </EmptyState>
        ) : (
          <>
            <TableRegion label="Vulnerabilities">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Severity</th>
                    <th scope="col" className={th}>Finding</th>
                    <th scope="col" className={th}>Host</th>
                    <th scope="col" className={th}>Where</th>
                    <th scope="col" className={th}>Status</th>
                    <th scope="col" className={th}>First seen (UTC)</th>
                    <th scope="col" className={th}>Last seen (UTC)</th>
                  </tr>
                </thead>
                <tbody>{rows.map((v) => <VulnRow key={v.id} v={v} showProject={!f.project_id} onTriage={viewer ? undefined : setTriaging} />)}</tbody>
              </table>
            </TableRegion>
            {q.data?.truncated && <p className="p-4 text-[0.8125rem] text-muted">Showing the first {rows.length} findings. Narrow the filters to see the rest.</p>}
            <TriageDialog v={triaging} onClose={() => setTriaging(null)} />
          </>
        )}
      </Card>
    </>
  )
}

/* ---------- assets ---------- */

/** Where a hostname points and whether a CDN or WAF sits in front of it. */
function AddressCell({ p }: { p: HostProfile | null }) {
  if (!p || p.ips.length === 0) return <span className="text-muted">—</span>
  return (
    <span className="block">
      <span className="num block font-mono text-text">
        {p.ips.slice(0, 3).join(', ')}
        {p.ips.length > 3 ? ` +${p.ips.length - 3}` : ''}
      </span>
      {p.cdn_checked &&
        (p.cdn_name ? (
          <span className="mt-1 inline-flex items-center gap-1.5 text-[0.75rem] text-warning">
            <Cloud aria-hidden className="size-3.5" />
            Behind {p.cdn_name} (CDN/WAF)
          </span>
        ) : (
          <span className="mt-1 inline-flex items-center gap-1.5 text-[0.75rem] text-muted">
            <Server aria-hidden className="size-3.5" />
            Direct — no CDN detected
          </span>
        ))}
    </span>
  )
}

function HttpCell({ p }: { p: HostProfile | null }) {
  if (!p || !p.http_checked_at) return <span className="text-muted">Not checked</span>
  if (!p.http_up) return <StatusBadge status="down" label="No HTTP response" />
  const tone = p.http_status >= 500 ? 'failure' : p.http_status >= 400 ? 'denied' : 'success'
  return (
    <span className="block">
      <StatusBadge status={tone} label={`Up · HTTP ${p.http_status}`} />
      {p.http_title && <span className="mt-0.5 block max-w-52 truncate text-[0.75rem] text-muted" title={p.http_title}>{p.http_title}</span>}
    </span>
  )
}

function PortsCell({ p }: { p: HostProfile | null }) {
  if (!p) return <span className="text-muted">—</span>
  if (p.ports_skipped) return <span className="text-[0.75rem] text-muted">Not scanned: {p.ports_skipped}</span>
  if (!p.ports_checked_at) return <span className="text-muted">Not scanned</span>
  if (p.ports.length === 0) return <span className="text-muted">None open</span>
  return <span className="num font-mono text-text">{p.ports.join(', ')}</span>
}

function HostProfileSection({ p }: { p: HostProfile }) {
  return (
    <DataList
      items={[
        { term: 'IP addresses', value: p.ips.join(', ') || '—', mono: true },
        { term: 'CDN / WAF', value: !p.cdn_checked ? 'Not checked' : p.cdn_name ? `Behind ${p.cdn_name}` : 'None detected — the addresses are the real ones' },
        {
          term: 'HTTP',
          value: !p.http_checked_at ? (
            'Not checked (the project does not permit HTTP probing, or no scan has run since it was enabled)'
          ) : !p.http_up ? (
            <StatusBadge status="down" label="No HTTP response" />
          ) : (
            <ul className="flex flex-col gap-1">
              {(p.http_endpoints?.length ? p.http_endpoints : [{ url: p.http_url, status: p.http_status, title: p.http_title, server: p.http_server, tech: [] }]).map((e) => (
                <li key={e.url}>
                  <span className="font-mono break-all">{e.url}</span> <span className="num font-mono">→ {e.status}</span>
                  {e.title && <span className="text-muted"> “{e.title}”</span>}
                  {e.server && <span className="text-muted"> · {e.server}</span>}
                  {'final_url' in e && e.final_url && <span className="block text-[0.75rem] text-muted">after a redirect to <span className="font-mono break-all">{e.final_url}</span></span>}
                </li>
              ))}
            </ul>
          ),
        },
        {
          term: 'Open ports',
          value: p.ports_skipped ? (
            `Not scanned: ${p.ports_skipped}`
          ) : !p.ports_checked_at ? (
            'Not scanned'
          ) : p.ports.length === 0 ? (
            'None of the scanned ports is open'
          ) : (
            <ul className="flex flex-wrap gap-1.5">
              {p.ports.map((port) => {
                // An identified service is stated; otherwise the usual service of the port number, as a guess.
                const known = p.port_services?.find((x) => x.port === port)
                const label = known ? known.product || known.name : ''
                return (
                  <li key={port}>
                    <Tag>
                      {port}
                      {label ? ` ${label}` : portService[port] ? ` ${portService[port]}?` : ''}
                    </Tag>
                  </li>
                )
              })}
            </ul>
          ),
        },
        ...(p.services_checked_at
          ? [{
              term: 'Services on open ports',
              value: !p.port_services || p.port_services.length === 0 ? (
                'The service scan found nothing to report on the ports that are not web servers.'
              ) : (
                <ul className="flex flex-col gap-2">
                  {p.port_services.map((svc) => (
                    <li key={svc.port}>
                      <span className="num font-mono font-medium">{svc.port}</span>{' '}
                      <span>{[svc.product, svc.version].filter(Boolean).join(' ') || svc.name || 'not identified'}</span>
                      {svc.name && svc.product && <span className="text-muted"> · {svc.name}{svc.tls ? ' over TLS' : ''}</span>}
                      {svc.info && <span className="text-muted"> · {svc.info}</span>}
                      {svc.scripts.length > 0 && (
                        <details className="mt-1">
                          <summary className="cursor-pointer text-[0.75rem] text-muted">What Nmap’s checks reported ({svc.scripts.length})</summary>
                          <ul className="mt-1 flex flex-col gap-1.5">
                            {svc.scripts.map((sc) => (
                              <li key={sc.id}>
                                <span className="font-mono text-[0.75rem] font-medium">{sc.id}</span>
                                <pre className="mt-0.5 max-h-48 overflow-auto rounded-md border border-border bg-bg p-2 font-mono text-[0.75rem] whitespace-pre-wrap text-text">{sc.output}</pre>
                              </li>
                            ))}
                          </ul>
                        </details>
                      )}
                    </li>
                  ))}
                </ul>
              ),
            }]
          : []),
        { term: 'Technologies', value: p.tech.length ? <span className="flex flex-wrap gap-1.5">{p.tech.map((t) => <Tag key={t}>{t}</Tag>)}</span> : p.http_checked_at ? 'None recognised' : '—' },
      ]}
    />
  )
}

/** The AI reading of a host's Nmap service scan. Nothing is shown when there is no scan result, or when AI is not connected and nothing was read before. */
function ServiceScanOpinion({ id, profile }: { id: string; profile: HostProfile | null | undefined }) {
  const reviews = useAIReviews()
  const canAsk = useUser().role !== 'viewer'
  if (!profile?.services_checked_at || !profile.port_services || profile.port_services.length === 0) return null
  const exists = reviews.data?.items.some((i) => i.kind === 'services' && i.subject_id === id)
  if (!exists && !(reviews.data?.available && canAsk)) return null
  return <AIReviewPanel kind="services" subjectId={id} title="AI reading of the service scan" />
}

function AssetDetailDialog({ id, onClose, onOpen }: { id: string | null; onClose: () => void; onOpen: (id: string) => void }) {
  const q = useQuery({ queryKey: ['asset', id], queryFn: () => api<AssetDetail>('GET', `/assets/${id}`), enabled: id !== null })
  const d = q.data
  const section = (title: string, children: ReactNode) => (
    <section>
      <h3 className="mb-1.5 text-[0.8125rem] font-semibold">{title}</h3>
      {children}
    </section>
  )
  return (
    <Dialog open={id !== null} onClose={onClose} title={d ? d.asset.value : 'Asset'} footer={<Button onClick={onClose}>Close</Button>}>
      {q.error ? (
        <ErrorState error={q.error} />
      ) : !d ? (
        <Skeleton className="h-40 w-full" />
      ) : (
        <div className="flex flex-col gap-5">
          <DataList
            items={[
              { term: 'Type', value: assetTypeLabels[d.asset.type] ?? d.asset.type },
              { term: 'Project', value: d.asset.project_name },
              { term: 'Status', value: <StatusBadge status={d.asset.status} /> },
              { term: 'Verification', value: <StatusBadge status={d.asset.verification} /> },
              { term: 'Scope', value: <StatusBadge status={d.asset.scope_status} /> },
              { term: 'First seen', value: `${utc(d.asset.first_seen_at)} UTC`, mono: true },
              { term: 'Last seen', value: `${utc(d.asset.last_seen_at)} UTC`, mono: true },
              { term: 'Last verified', value: d.asset.last_verified_at ? `${utc(d.asset.last_verified_at)} UTC` : 'never', mono: true },
              ...(d.asset.missed_checks > 0 ? [{ term: 'Missed checks', value: String(d.asset.missed_checks), mono: true }] : []),
              ...(d.asset.attributes.wildcard_match ? [{ term: 'Note', value: 'Resolves to its zone’s wildcard answer. It is kept because an outside source (certificate logs or passive DNS) reported the name; guessed names that only match the wildcard are discarded.' }] : []),
              ...(Array.isArray(d.asset.attributes.ptr) && d.asset.attributes.ptr.length > 0 ? [{ term: 'Reverse DNS (PTR)', value: (d.asset.attributes.ptr as unknown[]).filter((x): x is string => typeof x === 'string').join(', '), mono: true }] : []),
              ...(d.asset.attributes.wildcard_dns ? [{ term: 'Note', value: 'This zone answers for any name (wildcard DNS).' }] : []),
            ]}
          />
          {hostLink(d.asset) && (
            <div className="flex flex-wrap items-center gap-2">
              <OpenHostLink a={{ ...d.asset, profile: d.profile }} label="Open in a new tab" />
              <span className="font-mono text-[0.75rem] break-all text-muted">{hostLink({ ...d.asset, profile: d.profile })}</span>
            </div>
          )}
          {d.profile && section('Host profile', <><HostProfileSection p={d.profile} /><p className="mt-2 text-[0.75rem] text-muted">A service name with a question mark is the usual service for that port number, not a verified identification.</p></>)}
          <ServiceScanOpinion id={d.asset.id} profile={d.profile} />
          {section(
            `Found by (${d.sources.length})`,
            d.sources.length === 0 ? <p className="text-[0.8125rem] text-muted">Added as a project target.</p> : (
              <ul className="flex flex-col gap-1 text-[0.8125rem]">
                {d.sources.map((s) => (
                  <li key={s.tool + s.provider} className="flex flex-wrap items-baseline gap-x-2">
                    <span className="font-mono font-medium">{s.tool}</span>
                    {s.provider && <Tag>{s.provider}</Tag>}
                    <span className="num font-mono text-[0.75rem] text-muted">first {utc(s.first_seen_at)} · last {utc(s.last_seen_at)} · seen {s.observation_count}×</span>
                  </li>
                ))}
              </ul>
            ),
          )}
          {d.vhosts && d.vhosts.length > 0 && section(`Virtual hosts (${d.vhosts.length})`, <VHostList host={d.asset.value} items={d.vhosts} />)}
          {d.screenshot && section(
            'Screenshot',
            d.screenshot.available ? (
              <div className="flex flex-col gap-2">
                <ScreenshotFigure assetId={d.asset.id} host={d.asset.value} takenAt={d.screenshot.taken_at} url={d.screenshot.url} />
                {d.screenshot.error && <p className="text-[0.8125rem] text-muted">The last attempt to take a new picture failed ({d.screenshot.error}); this is the previous one.</p>}
              </div>
            ) : (
              <p className="text-[0.8125rem] text-muted">No picture yet: {d.screenshot.error || 'the page has not been photographed'}.</p>
            ),
          )}
          {(d.asset.type === 'subdomain' || d.asset.type === 'root_domain') && section(
            'Vulnerability assessment',
            <AssessmentSection assessment={d.assessment} findings={d.vulnerabilities} verified={d.asset.verification === 'verified'} />,
          )}
          {d.relations.length > 0 && section(
            `Related assets (${d.relations.length})`,
            <ul className="flex flex-col gap-1 text-[0.8125rem]">
              {d.relations.map((r) => (
                <li key={r.direction + r.relation + r.id} className="flex flex-wrap items-baseline gap-x-2">
                  <span className="text-muted">{r.direction === 'outgoing' ? r.relation.replace(/_/g, ' ') : `${r.relation.replace(/_/g, ' ')} (from)`}</span>
                  <button type="button" onClick={() => onOpen(r.id)} className={cx(linkCls, 'font-mono break-all text-left')}>{r.value}</button>
                  {r.status === 'inactive' && <StatusBadge status="inactive" />}
                  {r.scope_status !== 'in_scope' && <StatusBadge status={r.scope_status} />}
                </li>
              ))}
            </ul>,
          )}
          {d.events.length > 0 && section(
            'Change history',
            <ul className="flex flex-col gap-1 text-[0.8125rem]">
              {d.events.map((e) => (
                <li key={e.id}>
                  <span className="num font-mono text-[0.75rem] text-muted">{utc(e.occurred_at)}</span> {e.summary}
                </li>
              ))}
            </ul>,
          )}
          {section(
            `Observations (latest ${d.observations.length})`,
            d.observations.length === 0 ? <p className="text-[0.8125rem] text-muted">None recorded.</p> : (
              <ul className="flex flex-col gap-1 text-[0.8125rem]">
                {d.observations.map((o) => (
                  <li key={o.id} className="flex flex-wrap items-baseline gap-x-2">
                    <span className="num font-mono text-[0.75rem] text-muted">{utc(o.observed_at)}</span>
                    <span className="font-mono">{o.tool}</span>
                    {o.provider && <span className="text-muted">{o.provider}</span>}
                    <Link to="/scans/$id" params={{ id: o.scan_id }} className={cx(linkCls, 'text-[0.75rem]')}>scan</Link>
                  </li>
                ))}
              </ul>
            ),
          )}
        </div>
      )}
    </Dialog>
  )
}

export function AssetsPage() {
  const [f, setF] = useUrlFilters({ q: '', project_id: '', type: 'host', status: '', verification: '', scope: 'in_scope', tool: '', new_within_hours: '', service: '', cdn: '', http: '', http_status: '', port: '', page: '' })
  const facets = useQuery({ queryKey: ['asset-services', f.project_id], queryFn: () => api<{ items: { name: string; hosts: number }[] }>('GET', `/assets/services${f.project_id ? `?project_id=${f.project_id}` : ''}`), refetchInterval: 30_000 })
  const [port, setPort] = useState(f.port)
  const [code, setCode] = useState(f.http_status)
  const [search, setSearch] = useState(f.q)
  const [open, setOpen] = useState<string | null>(null)
  const user = useUser()
  const canOperate = user.role !== 'viewer'
  const qc = useQueryClient()
  const toast = useToast()
  const [promoting, setPromoting] = useState<Asset | null>(null)
  const promote = useMutation({
    mutationFn: (a: Asset) => api<{ target: string; scan_started: boolean }>('POST', `/assets/${a.id}/promote`),
    onSuccess: (res) => {
      toast('success', res.scan_started ? `${res.target} added to the scope. A scan of its project has started.` : `${res.target} added to the scope. A scan of its project is already running; the name is covered by it or by the next one.`)
      setPromoting(null)
      void qc.invalidateQueries({ queryKey: ['assets'] })
    },
    onError: (e) => toast('error', e.message),
  })
  // Debounce typing so each keystroke does not hit the API.
  useEffect(() => {
    const t = window.setTimeout(() => {
      if (search !== f.q) setF({ q: search })
      const cleanPort = /^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535 ? port : ''
      if (cleanPort !== f.port) setF({ port: cleanPort })
      const cleanCode = /^[0-9xX|()[\]^$.*+?{},\\d-]{1,60}$/.test(code.trim()) ? code.trim() : ''
      if (cleanCode !== f.http_status) setF({ http_status: cleanCode })
    }, 300)
    return () => window.clearTimeout(t)
  })
  const page = pageOf(f.page)
  const q = useQuery({
    queryKey: ['assets', f],
    queryFn: () => api<Page<Asset>>('GET', `/assets?${query(f, paging(page))}`),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  })
  useExistingPage(q.data, page, (v) => setF({ page: v }))
  const rows = q.data?.items ?? []
  // The menu shows the full wording; the pill shows the part before the dash.
  const sel = (label: string, key: keyof typeof f, options: [string, string][], neutral = '') => (
    <FilterSelect label={label} value={f[key]} neutral={neutral} onChange={(v) => setF({ [key]: v } as Partial<typeof f>)} options={options.map(([value, text]) => ({ value, label: text, short: text.split(' — ')[0] }))} />
  )
  const active = Object.entries(f).filter(([k, v]) => v && k !== 'page' && !(k === 'type' && v === 'host') && !(k === 'scope' && v === 'in_scope')).length
  // DNS records get their own column (type and value) instead of being squeezed into the asset name.
  const showRecord = f.type === 'dns_record' || (f.type === '' && rows.some((a) => a.type === 'dns_record'))
  // Hostnames, and addresses (an address that is a target of its own is probed like a hostname).
  const showHost = f.type === '' || f.type === 'host' || f.type === 'subdomain' || f.type === 'root_domain' || f.type === 'ip_address'
  return (
    <>
      <PageHeader
        title="Assets"
        description="Everything discovery has found. Assets are never deleted when they disappear; they become inactive."
        actions={
          <a href={`/api/v1/assets/export?${query(f)}`} className="inline-flex min-h-10 items-center gap-2 rounded-md border border-border-strong bg-surface px-4 text-sm font-medium hover:bg-raised">
            <Download aria-hidden className="size-4" />
            Export CSV
          </a>
        }
      />
      <Card flush>
        <FilterBar
          label="Filter assets"
          search={<FilterSearch label="Search assets" value={search} onChange={setSearch} placeholder="Search by part of a hostname or record, or an exact IP address" mono />}
          active={active}
          onReset={() => { setSearch(''); setPort(''); setCode(''); setF({ q: '', project_id: '', type: 'host', status: '', verification: '', scope: 'in_scope', tool: '', new_within_hours: '', service: '', cdn: '', http: '', http_status: '', port: '' }) }}
        >
          <ProjectSelect value={f.project_id} onChange={(v) => setF({ project_id: v })} />
          {sel('Type', 'type', [['host', 'Hosts — hostnames and scanned IP addresses'], ['', 'All types'], ['subdomain', 'Subdomains'], ['root_domain', 'Root domains'], ['dns_record', 'DNS records'], ['ip_address', 'IP addresses']], 'host')}
          {sel('Status', 'status', [['', 'Any — active and inactive'], ['active', 'Active'], ['inactive', 'Inactive']])}
          {sel('Verification', 'verification', [['', 'Any — verified and unverified'], ['verified', 'Verified — confirmed by DNS'], ['unverified', 'Unverified']])}
          {sel('Scope', 'scope', [['in_scope', 'In scope — your authorized targets'], ['out_of_scope', 'Out of scope — third parties your names point to'], ['excluded', 'Excluded — by you'], ['all', 'Any scope']], 'in_scope')}
          {sel('Found by', 'tool', [['', 'Any tool'], ['subfinder', 'Subfinder'], ['crtsh', 'crt.sh'], ['wayback', 'Wayback Machine'], ['amass', 'Amass'], ['dnsx-bruteforce', 'dnsx brute force'], ['dnsx', 'dnsx'], ['dnsx-ptr', 'Reverse DNS (PTR)'], ['naabu', 'Port scan — address ranges'], ['vhost', 'Virtual host scan']])}
          {sel('First seen', 'new_within_hours', [['', 'Any time'], ['24', 'Last 24 hours'], ['168', 'Last 7 days'], ['720', 'Last 30 days']])}
          <FilterSelect
            label="Technology"
            title={facets.data && facets.data.items.length === 0 ? 'Filled in once hosts have been probed.' : 'A technology or service seen on the host'}
            value={f.service}
            onChange={(v) => setF({ service: v })}
            options={[{ value: '', label: 'Any' }, ...(facets.data?.items.map((x) => ({ value: x.name, label: `${x.name} (${x.hosts})`, short: x.name })) ?? [])]}
          />
          {sel('Hosting', 'cdn', [['', 'Any'], ['no', 'Direct — real IP address'], ['yes', 'CDN — behind a CDN or WAF']])}
          {sel('HTTP', 'http', [['', 'Any'], ['up', 'Up — answers HTTP'], ['down', 'Down — no HTTP response']])}
          <FilterInput label="Status code" value={code} onChange={setCode} placeholder="200, 5xx, 30[12]" hint="A code (404), a class (4xx), or a regular expression over the three digits: 30[12], 200|404, 4.. , 5\d\d." mono width="w-32" />
          <FilterInput label="Open port" value={port} onChange={setPort} placeholder="5432" inputMode="numeric" mono width="w-16" />
        </FilterBar>
        {q.isPending ? (
          <div className="flex flex-col gap-2.5 p-4" role="status" aria-label="Loading assets">
            {Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-5 w-full" />)}
          </div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={active ? Search : Boxes} title={active ? 'No assets match these filters' : 'No in-scope assets yet'}>
            {active ? 'Change or reset the filters above.' : 'Assets appear here after a project has been scanned. Third-party names your hosts point to are under Scope → Out of scope.'}
          </EmptyState>
        ) : (
          <>
            <TableRegion label="Assets">
              <table className="w-full border-collapse">
                <caption className="sr-only">Assets matching the filters, newest first</caption>
                <thead>
                  <tr>
                    <th scope="col" className={th}>{f.type === 'dns_record' ? 'Hostname' : 'Asset'}</th>
                    {showRecord && <th scope="col" className={th}>DNS record</th>}
                    {showHost && <th scope="col" className={th}>IP address</th>}
                    {showHost && <th scope="col" className={th}>HTTP</th>}
                    {showHost && <th scope="col" className={th}>Open ports</th>}
                    {(f.type === '' || f.type === 'host') && <th scope="col" className={th}>Type</th>}
                    <th scope="col" className={th}>Status</th>
                    <th scope="col" className={th}>Verification</th>
                    <th scope="col" className={th}>Scope</th>
                    <th scope="col" className={th}><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => (
                    <tr key={a.id} className="hover:bg-raised">
                      <th scope="row" className={td + ' min-w-64 text-left font-normal'}>
                        <button type="button" onClick={() => setOpen(a.id)} aria-label={a.value} className={cx(linkCls, 'font-mono [overflow-wrap:anywhere] text-left')}>
                          {a.type === 'dns_record' && typeof a.attributes.host === 'string' ? a.attributes.host : a.value}
                        </button>
                        <OpenHostLink a={a} compact />
                        {/* What reverse DNS says this address is called. */}
                        {a.type === 'ip_address' && Array.isArray(a.attributes.ptr) && a.attributes.ptr.length > 0 && (
                          <span className="block font-mono text-[0.75rem] [overflow-wrap:anywhere] text-muted">PTR: {(a.attributes.ptr as unknown[]).filter((x): x is string => typeof x === 'string').join(', ')}</span>
                        )}
                        {!f.project_id && <span className="block text-[0.75rem] text-muted">{a.project_name}</span>}
                      </th>
                      {showRecord && (
                        <td className={td + ' max-w-md'}>
                          {a.type === 'dns_record' ? (
                            <span className="flex items-start gap-2">
                              <Tag>{String(a.attributes.type ?? '')}</Tag>
                              <span className="min-w-0 font-mono break-all text-text">{String(a.attributes.data ?? '')}</span>
                            </span>
                          ) : (
                            <span className="text-muted">—</span>
                          )}
                        </td>
                      )}
                      {showHost && a.scope_status !== 'in_scope' && (
                        <td colSpan={3} className={td + ' text-[0.75rem] text-muted'}>
                          {a.scope_status === 'excluded'
                            ? 'Excluded by this project: not resolved, probed or scanned.'
                            : a.type === 'ip_address'
                              ? 'An address one of your hostnames resolves to. It is not probed on its own unless you add it as a target.'
                              : 'A third-party name one of your hosts points to. Not resolved, probed or scanned unless you add it to the scope.'}
                        </td>
                      )}
                      {showHost && a.scope_status === 'in_scope' && <td className={td + ' whitespace-nowrap'}><AddressCell p={a.profile} /></td>}
                      {showHost && a.scope_status === 'in_scope' && <td className={td}><HttpCell p={a.profile} /></td>}
                      {showHost && a.scope_status === 'in_scope' && <td className={td + ' max-w-44'}><PortsCell p={a.profile} /></td>}
                      {(f.type === '' || f.type === 'host') && <td className={td + ' whitespace-nowrap'}>{assetTypeLabels[a.type] ?? a.type}</td>}
                      <td className={td}><StatusBadge status={a.status} /></td>
                      <td className={td}><StatusBadge status={a.verification} /></td>
                      <td className={td}><StatusBadge status={a.scope_status} /></td>
                      <td className={td + ' text-right whitespace-nowrap'}>
                        <span className="inline-flex items-center justify-end gap-2">
                        {canOperate && a.scope_status === 'out_of_scope' && (a.type === 'subdomain' || a.type === 'root_domain') && (
                          <Button size="sm" icon={Radar} onClick={() => setPromoting(a)} aria-label={`Add ${a.value} to the scope and scan it`}>
                            Scan this
                          </Button>
                        )}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
            <Pages data={q.data} page={page} noun="assets" busy={q.isPlaceholderData} onPage={(v) => setF({ page: v })} />
          </>
        )}
      </Card>
      <AssetDetailDialog id={open} onClose={() => setOpen(null)} onOpen={setOpen} />
      <Dialog
        open={promoting !== null}
        onClose={() => setPromoting(null)}
        title="Add to the scope and scan?"
        footer={
          <>
            <Button onClick={() => setPromoting(null)}>Cancel</Button>
            <Button variant="primary" busy={promote.isPending} onClick={() => promoting && promote.mutate(promoting)}>
              I am authorized — add and scan
            </Button>
          </>
        }
      >
        <p>
          <strong className="font-mono font-semibold break-all">{promoting?.value}</strong> will become a target of the project <strong className="font-semibold">{promoting?.project_name}</strong> (this name only, not names beneath it), and a scan of that project starts.
        </p>
        <p className="mt-2 text-[0.8125rem] text-muted">
          Watchtower found this name because one of your hosts points to it; it may belong to another company (a hosting, e-mail or CDN provider). Once it is in scope it is resolved and, if the project permits active probing, its web pages are requested and its ports are scanned. Only continue if it is yours or you have permission to test it. The change is recorded in the audit log, and you can remove the target again under Projects → Edit.
        </p>
      </Dialog>
    </>
  )
}
