import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CalendarClock, Cpu, Database, ExternalLink, HardDrive, History, MemoryStick, Radar, Server, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { ScanProgress } from '../components/ScanProgress'
import { Button, Card, DataList, EmptyState, ErrorState, PageHeader, SeverityBadge, Skeleton, Stat, StatusBadge, TableRegion, cx, td, th } from '../components/ui'
import { api, type Dashboard, type HostUsage, type SystemStatus } from '../lib/api'
import { duration, elapsed, eventLabels, fromNow, size, utc, utcTime } from '../lib/format'
import { REPOSITORY_LABEL, REPOSITORY_URL } from '../lib/project'

const componentIcon: Record<string, LucideIcon> = { api: Server, database: Database, scheduler: CalendarClock, workers: Cpu }
const linkCls = 'font-medium text-link underline underline-offset-2'

/** One resource of the server: a percentage with a bar, the figures behind it, and a worded warning when it is high. */
function ResourceTile({ id, icon: Icon, label, percent, valueText, detail, warning }: { id: string; icon: LucideIcon; label: string; percent: number | null; valueText: string; detail: string; warning?: string | false }) {
  return (
    <div className="h-full rounded-lg border border-border bg-surface p-4">
      <div className="flex items-center justify-between gap-3">
        <label htmlFor={id} className="flex items-center gap-2 text-[0.8125rem] text-muted">
          <Icon aria-hidden className="size-4" />
          {label}
        </label>
        {warning && <StatusBadge status="degraded" label={warning} />}
      </div>
      <p className="num mt-1 font-mono text-2xl font-semibold tracking-tight text-text">{percent === null ? '—' : `${Math.round(percent)}%`}</p>
      <progress id={id} className="wt-progress mt-2" max={100} value={percent ?? 0} aria-valuetext={valueText} />
      <p className="num mt-2 text-[0.75rem] text-muted">{detail}</p>
    </div>
  )
}

const unread = 'Could not be read on this server'

/** Processor, memory, storage and disk activity of the server, as its kernel reports them. */
function ServerResources({ host }: { host: HostUsage | undefined }) {
  const { cpu, memory: mem, storage: st, disk_io: io } = host ?? { cpu: null, memory: null, storage: null, disk_io: null }
  const waiting = host && host.available && host.interval_seconds === 0 ? 'Measuring…' : unread
  return (
    <section aria-labelledby="resources-heading">
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 id="resources-heading" className="text-sm font-semibold">Server resources</h2>
        <p className="text-[0.75rem] text-muted">
          The whole server that runs Watchtower, not only Watchtower itself
          {host?.sampled_at && <> · measured <span className="num font-mono">{utcTime(host.sampled_at)} UTC</span></>}
        </p>
      </div>
      {!host ? (
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }, (_, i) => (
            <li key={i} className="rounded-lg border border-border bg-surface p-4">
              <Skeleton className="h-4 w-24" />
              <Skeleton className="mt-3 h-7 w-16" />
            </li>
          ))}
        </ul>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <li>
            <ResourceTile
              id="res-cpu"
              icon={Cpu}
              label="CPU"
              percent={cpu ? cpu.used_percent : null}
              valueText={cpu ? `${Math.round(cpu.used_percent)} percent of ${cpu.cores} processors in use` : waiting}
              detail={cpu ? `${cpu.cores} processor${cpu.cores === 1 ? '' : 's'} · load ${cpu.load_1m.toFixed(2)} (1 min), ${cpu.load_5m.toFixed(2)} (5 min)` : waiting}
              warning={cpu !== null && cpu.used_percent >= 90 && 'High'}
            />
          </li>
          <li>
            <ResourceTile
              id="res-memory"
              icon={MemoryStick}
              label="Memory"
              percent={mem ? mem.used_percent : null}
              valueText={mem ? `${size(mem.used_bytes)} of ${size(mem.total_bytes)} in use` : unread}
              detail={mem ? `${size(mem.used_bytes)} of ${size(mem.total_bytes)} in use · ${size(mem.available_bytes)} available${mem.swap_total_bytes ? ` · swap ${size(mem.swap_used_bytes)} of ${size(mem.swap_total_bytes)}` : ''}` : unread}
              warning={mem !== null && mem.used_percent >= 90 && 'High'}
            />
          </li>
          <li>
            <ResourceTile
              id="res-storage"
              icon={HardDrive}
              label="Storage"
              percent={st ? st.used_percent : null}
              valueText={st ? `${size(st.used_bytes)} of ${size(st.total_bytes)} used, ${size(st.available_bytes)} free` : unread}
              detail={st ? `${size(st.used_bytes)} of ${size(st.total_bytes)} used · ${size(st.available_bytes)} free` : unread}
              warning={st !== null && st.used_percent >= 90 && 'Almost full'}
            />
          </li>
          <li>
            <ResourceTile
              id="res-io"
              icon={Database}
              label="Disk I/O"
              percent={io ? io.busy_percent : null}
              valueText={io ? `Disk busy ${Math.round(io.busy_percent)} percent of the time; reading ${size(io.read_bytes_per_second)} and writing ${size(io.write_bytes_per_second)} per second` : waiting}
              detail={io ? `busy time of ${io.devices.join(', ')} · read ${size(io.read_bytes_per_second)}/s · write ${size(io.write_bytes_per_second)}/s${cpu ? ` · CPU waiting for disk ${cpu.iowait_percent.toFixed(1)}%` : ''}` : waiting}
              warning={io !== null && io.busy_percent >= 90 && 'Saturated'}
            />
          </li>
        </ul>
      )}
    </section>
  )
}

/** Last scan, next scan and live progress — all read from the scan queue, nothing estimated. */
function DiscoveryActivity({ d, now }: { d: Dashboard; now: number }) {
  const { active_scans: active, last_scan: last, next_scan_at: next } = d.discovery
  return (
    <Card title="Discovery activity" description="Running scans, the last finished scan and the next scheduled one">
      <div className="flex flex-col gap-5">
        {active.length > 0 ? (
          <ul className="flex flex-col gap-5">
            {active.map((s) => (
              <li key={s.id}>
                <ScanProgress scan={s} now={now} />
              </li>
            ))}
          </ul>
        ) : (
          <div>
            <div className="mb-1.5 flex items-center justify-between gap-3 text-[0.8125rem]">
              <label htmlFor="scan-progress" className="flex items-center gap-2 text-muted">
                <Radar aria-hidden className="size-4" />
                Current scan progress
              </label>
              <span className="num font-mono text-muted">no scan running</span>
            </div>
            <progress id="scan-progress" className="wt-progress" max={100} value={0} aria-valuetext="No scan is running" />
          </div>
        )}
        <div className="grid gap-5 border-t border-border pt-4 sm:grid-cols-2">
          <div>
            <p className="flex items-center gap-2 text-[0.8125rem] text-muted">
              <History aria-hidden className="size-4" />
              Last scan
            </p>
            {last ? (
              <div className="mt-1">
                <Link to="/scans/$id" params={{ id: last.id }} className={linkCls}>
                  {last.project_name}
                </Link>
                <span className="num ml-2 font-mono text-[0.8125rem]">{utc(last.finished_at)} UTC</span>
                <span className="mt-1 flex flex-wrap items-center gap-2 text-[0.8125rem] text-muted">
                  <StatusBadge status={last.state} /> took {elapsed(last.started_at, last.finished_at, now)}
                </span>
              </div>
            ) : (
              <p className="mt-1 font-medium text-text">No scans have run yet</p>
            )}
          </div>
          <div>
            <p className="flex items-center gap-2 text-[0.8125rem] text-muted">
              <CalendarClock aria-hidden className="size-4" />
              Next scheduled scan
            </p>
            {next ? (
              <p className="mt-1 font-medium text-text">
                <span className="num font-mono">{utc(next)} UTC</span> <span className="text-[0.8125rem] font-normal text-muted">({fromNow(next, now)})</span>
              </p>
            ) : (
              <p className="mt-1 font-medium text-text">Nothing is scheduled</p>
            )}
          </div>
        </div>
        {d.projects.total === 0 && (
          <p className="text-[0.8125rem] text-muted">
            <Link to="/projects/new" className={linkCls}>Create a project</Link> to start discovering assets.
          </p>
        )}
      </div>
    </Card>
  )
}

/** The last 30 days, one entry per day (UTC), with 0 for the days on which nothing new was found. */
type GrowthDay = { day: string; total: number; projects: { id: string; name: string; total: number }[] }

function dailySeries(points: Dashboard['asset_growth'], now: number): GrowthDay[] {
  const byDay = new Map(points.map((p) => [p.day, p]))
  const out: GrowthDay[] = []
  const today = new Date(now)
  for (let back = 29; back >= 0; back--) {
    const day = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - back)).toISOString().slice(0, 10)
    const p = byDay.get(day)
    out.push({ day, total: p?.total ?? 0, projects: p?.projects ?? [] })
  }
  return out
}

/** A round number at or above n, for the top of the value axis. */
function niceCeil(n: number): number {
  if (n <= 4) return 4
  const pow = 10 ** Math.floor(Math.log10(n))
  for (const m of [1, 2, 2.5, 5, 10]) if (m * pow >= n) return m * pow
  return 10 * pow
}

/**
 * New subdomains per day as a line with a filled area, in the accent colour. Moving the pointer (or
 * the arrow keys, once the chart has focus) reads off one day; the table view holds the same numbers.
 */
type DailyChartText = {
  id: string
  title: string
  description: string
  column: string
  one: string
  many: string
  caption: string
}

const SUBDOMAIN_CHART: DailyChartText = {
  id: 'subdomains',
  title: 'New subdomains per day',
  description: 'Subdomains first seen in the last 30 days, after each project’s first scan.',
  column: 'New subdomains',
  one: 'new subdomain',
  many: 'new subdomains',
  caption: 'A project’s first scan is its starting point and is not counted.',
}

const PORT_CHART: DailyChartText = {
  id: 'ports',
  title: 'New open ports per day',
  description: 'Ports that opened in the last 30 days, after each host’s first port scan.',
  column: 'New open ports',
  one: 'new open port',
  many: 'new open ports',
  caption: 'What a host’s first port scan finds is its starting point and is not counted.',
}

function GrowthChart({ points, now, text }: { points: Dashboard['asset_growth']; now: number; text: DailyChartText }) {
  const [table, setTable] = useState(false)
  const [hover, setHover] = useState<number | null>(null)
  const series = dailySeries(points, now)
  const total = series.reduce((a, p) => a + p.total, 0)
  const max = Math.max(...series.map((p) => p.total))
  const top = niceCeil(max)
  const W = 560
  const H = 168
  const L = 34 // room for the value axis
  const R = 12
  const T = 12
  const B = 24 // room for the day axis
  const x = (i: number) => L + (i / (series.length - 1)) * (W - L - R)
  const y = (v: number) => T + (1 - v / top) * (H - T - B)
  const line = series.map((p, i) => `${i === 0 ? 'M' : 'L'}${x(i).toFixed(1)},${y(p.total).toFixed(1)}`).join(' ')
  const area = `${line} L${x(series.length - 1).toFixed(1)},${y(0)} L${x(0).toFixed(1)},${y(0)} Z`
  const busiest = series.reduce<{ day: string; total: number }>((a, p) => (p.total > a.total ? p : a), { day: '', total: 0 })
  // The projects of the day under the pointer: the largest few by name, the rest as one line.
  const SHOWN = 4
  const clip = (name: string) => (name.length > 22 ? name.slice(0, 21) + '…' : name)
  const at = hover === null ? null : series[hover]
  const ticks = [0, top / 2, top]
  const dayTicks = [0, 7, 14, 21, 29]
  const short = (day: string) => day.slice(5)
  const pick = (clientX: number, box: DOMRect) => {
    const px = ((clientX - box.left) / box.width) * W
    setHover(Math.min(series.length - 1, Math.max(0, Math.round(((px - L) / (W - L - R)) * (series.length - 1)))))
  }
  return (
    <Card title={text.title} className="h-full">
      {/* Both charts share this layout exactly — the description and the caption keep room for two
          lines, and the table view takes the chart's place at the chart's size — so the two cards
          are always the same height, whatever their texts and whichever view is shown. */}
      <div className="mb-3 flex items-start justify-between gap-3">
        <p className="min-h-[2.5rem] text-[0.8125rem] leading-5 text-muted">{text.description}</p>
        <Button size="sm" variant="secondary" className="shrink-0" aria-pressed={table} onClick={() => setTable((t) => !t)}>{table ? 'Show chart' : 'Show as table'}</Button>
      </div>
      {table ? (
        <div className="aspect-[560/168] overflow-y-auto rounded-md border border-border">
        <TableRegion label={text.title}>
          <table className="w-full border-collapse">
            <thead>
              <tr>
                <th scope="col" className={th}>Day (UTC)</th>
                <th scope="col" className={th}>{text.column}</th>
                <th scope="col" className={th}>Projects</th>
              </tr>
            </thead>
            <tbody>
              {[...series].reverse().map((p) => (
                <tr key={p.day}>
                  <td className={td + ' num font-mono'}>{p.day}</td>
                  <td className={td + ' num font-mono'}>{p.total}</td>
                  <td className={td}>{p.projects.length === 0 ? <span className="text-muted">—</span> : p.projects.map((x) => `${x.name} (${x.total})`).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableRegion>
        </div>
      ) : (
        <figure>
          <svg
            viewBox={`0 0 ${W} ${H}`}
            role="img"
            tabIndex={0}
            aria-label={total === 0 ? `No ${text.many} in the last 30 days.` : `${total} ${total === 1 ? text.one : text.many} in the last 30 days; the busiest day was ${busiest.day} with ${busiest.total}. Use the arrow keys to read single days and their projects.`}
            className="h-auto w-full touch-none rounded-md"
            onPointerMove={(e) => pick(e.clientX, e.currentTarget.getBoundingClientRect())}
            onPointerDown={(e) => pick(e.clientX, e.currentTarget.getBoundingClientRect())}
            onPointerLeave={() => setHover(null)}
            onBlur={() => setHover(null)}
            onKeyDown={(e) => {
              if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
              e.preventDefault()
              setHover((h) => Math.min(series.length - 1, Math.max(0, (h ?? series.length - 1) + (e.key === 'ArrowRight' ? 1 : -1))))
            }}
          >
            <defs>
              <linearGradient id={`wt-growth-area-${text.id}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="var(--accent)" stopOpacity="0.32" />
                <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
              </linearGradient>
            </defs>
            {ticks.map((t) => (
              <g key={t}>
                <line x1={L} x2={W - R} y1={y(t)} y2={y(t)} stroke={t === 0 ? 'var(--border-strong)' : 'var(--border)'} strokeWidth="1" strokeDasharray={t === 0 ? undefined : '2 4'} />
                <text x={L - 6} y={y(t) + 3.5} textAnchor="end" fontSize="10" fill="var(--text-muted)" fontFamily="var(--font-mono)">{Number.isInteger(t) ? t : t.toFixed(1)}</text>
              </g>
            ))}
            {dayTicks.map((i) => (
              <text key={i} x={x(i)} y={H - 7} textAnchor={i === 0 ? 'start' : i === 29 ? 'end' : 'middle'} fontSize="10" fill="var(--text-muted)" fontFamily="var(--font-mono)">{short(series[i]?.day ?? '')}</text>
            ))}
            <path d={area} fill={`url(#wt-growth-area-${text.id})`} />
            <path d={line} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
            {/* Where the series ends today. */}
            {hover === null && <circle cx={x(series.length - 1)} cy={y(series[series.length - 1]?.total ?? 0)} r="4" fill="var(--accent)" stroke="var(--surface)" strokeWidth="2" />}
            {at && hover !== null && (() => {
              const rows = at.projects.slice(0, SHOWN)
              const rest = at.projects.slice(SHOWN)
              const lines = rows.length + (rest.length ? 1 : 0)
              const boxW = 176
              const boxH = 22 + lines * 14 + (lines ? 6 : 0)
              const bx = Math.min(W - R - boxW, Math.max(L, x(hover) + (x(hover) > W / 2 ? -boxW - 10 : 10)))
              const by = Math.min(y(0) - boxH - 4, Math.max(T, y(at.total) - boxH / 2))
              return (
                <g>
                  <line x1={x(hover)} x2={x(hover)} y1={T} y2={y(0)} stroke="var(--text-muted)" strokeWidth="1" />
                  <circle cx={x(hover)} cy={y(at.total)} r="4.5" fill="var(--accent)" stroke="var(--surface)" strokeWidth="2" />
                  <g transform={`translate(${bx},${by})`}>
                    <rect width={boxW} height={boxH} rx="5" fill="var(--raised)" stroke="var(--border-strong)" />
                    <text x="9" y="15" fontSize="10.5" fontWeight="600" fill="var(--text)" fontFamily="var(--font-mono)">{at.day}</text>
                    <text x={boxW - 9} y="15" textAnchor="end" fontSize="10.5" fontWeight="600" fill="var(--text)" fontFamily="var(--font-mono)">{at.total} new</text>
                    {lines > 0 && <line x1="9" x2={boxW - 9} y1="22" y2="22" stroke="var(--border)" />}
                    {rows.map((p, i) => (
                      <g key={p.id}>
                        <text x="9" y={36 + i * 14} fontSize="10.5" fill="var(--text-muted)" fontFamily="var(--font-sans)">{clip(p.name)}</text>
                        <text x={boxW - 9} y={36 + i * 14} textAnchor="end" fontSize="10.5" fill="var(--text)" fontFamily="var(--font-mono)">{p.total}</text>
                      </g>
                    ))}
                    {rest.length > 0 && (
                      <g>
                        <text x="9" y={36 + rows.length * 14} fontSize="10.5" fill="var(--text-muted)" fontFamily="var(--font-sans)">{rest.length} more project{rest.length === 1 ? '' : 's'}</text>
                        <text x={boxW - 9} y={36 + rows.length * 14} textAnchor="end" fontSize="10.5" fill="var(--text)" fontFamily="var(--font-mono)">{rest.reduce((a, p) => a + p.total, 0)}</text>
                      </g>
                    )}
                  </g>
                </g>
              )
            })()}
          </svg>
          {/* The same reading as the box in the chart, in words, for assistive technology. */}
          <p className="sr-only" aria-live="polite">{at ? `${at.day}: ${at.total} new${at.projects.length ? ` — ${at.projects.map((p) => `${p.name} ${p.total}`).join(', ')}` : ''}` : ''}</p>
        </figure>
      )}
      <p className="mt-2 min-h-[2.25rem] text-[0.75rem] leading-[1.125rem] text-muted">
        {total === 0 ? 'Nothing new in the last 30 days.' : `${total} in total; the busiest day was ${busiest.day} with ${busiest.total}.`} {text.caption}
      </p>
    </Card>
  )
}

export function OverviewPage() {
  const status = useQuery({ queryKey: ['system-status'], queryFn: () => api<SystemStatus>('GET', '/system/status'), refetchInterval: 5000 })
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api<Dashboard>('GET', '/dashboard'), refetchInterval: (q) => ((q.state.data?.discovery.active_scans.length ?? 0) > 0 ? 2000 : 10_000) })
  const s = status.data
  const d = dash.data
  const now = d ? new Date(d.server_time).getTime() : Date.now()
  return (
    <>
      <PageHeader title="Overview" description="Attack surface and platform health at a glance." actions={
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <a href={REPOSITORY_URL} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1.5 font-mono text-[0.75rem] font-medium text-link underline underline-offset-2">
              <ExternalLink aria-hidden className="size-3.5" />
              {REPOSITORY_LABEL}
              <span className="sr-only"> (the project on GitHub, opens in a new tab)</span>
            </a>
            {d && <p className="num font-mono text-[0.75rem] text-muted">Updated {utcTime(d.server_time)} UTC</p>}
          </div>
        }
      />
      {dash.error && !d ? (
        <ErrorState error={dash.error} onRetry={() => void dash.refetch()} />
      ) : (
        <div className="flex flex-col gap-6">
          <section aria-labelledby="numbers-heading">
            <h2 id="numbers-heading" className="sr-only">Key numbers</h2>
            <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {d ? (
                [
                  { label: 'Projects', value: d.projects.total, hint: `${d.projects.active} active`, href: '/projects' },
                  { label: 'Hostnames', value: d.assets.hostnames ?? 0, hint: `${d.assets.verified_hostnames ?? 0} verified by DNS · ${d.assets.inactive_hostnames ?? 0} inactive`, href: '/assets?type=subdomain' },
                  { label: 'New subdomains, last 24 h', value: d.assets.new_subdomains_24h ?? 0, hint: `${d.changes_24h} changes detected in total`, href: '/assets?type=subdomain&new_within_hours=24' },
                  { label: 'Scans', value: `${d.scans.running} running`, hint: `${d.scans.queued} queued · ${d.scans.completed_24h} finished and ${d.scans.failed_24h} failed in 24 h`, href: '/scans' },
                ].map((x) => (
                  <li key={x.label}>
                    <Stat label={x.label} value={x.value} hint={x.hint}>
                      <a href={x.href} className={cx(linkCls, 'mt-2 inline-block text-[0.8125rem]')}>View<span className="sr-only"> {x.label.toLowerCase()}</span></a>
                    </Stat>
                  </li>
                ))
              ) : (
                Array.from({ length: 4 }, (_, i) => (
                  <li key={i} className="rounded-lg border border-border bg-surface p-4">
                    <Skeleton className="h-4 w-24" />
                    <Skeleton className="mt-3 h-7 w-16" />
                  </li>
                ))
              )}
            </ul>
          </section>

          {!status.error && <ServerResources host={s?.host} />}

          <div className="grid items-start gap-6 xl:grid-cols-[3fr_2fr]">
            {d ? <DiscoveryActivity d={d} now={now} /> : <Card><Skeleton className="h-32 w-full" /></Card>}
            <section aria-labelledby="components-heading" className="rounded-lg border border-border bg-surface">
              <header className="border-b border-border px-4 py-3">
                <h2 id="components-heading" className="text-sm font-semibold">Platform health</h2>
              </header>
              <ul className="divide-y divide-border">
                {s
                  ? s.components.map((c) => {
                      const Icon = componentIcon[c.id] ?? Server
                      return (
                        <li key={c.id} className="flex items-start justify-between gap-4 px-4 py-2.5">
                          <span className="flex min-w-0 items-start gap-2.5">
                            <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted" />
                            <span className="min-w-0">
                              <span className="block text-[0.8125rem] font-medium">{c.name}</span>
                              <span className="block text-[0.75rem] text-muted">{c.detail}</span>
                            </span>
                          </span>
                          <StatusBadge status={c.status} />
                        </li>
                      )
                    })
                  : Array.from({ length: 4 }, (_, i) => <li key={i} className="px-4 py-3"><Skeleton className="h-4 w-full" /></li>)}
                {d && (
                  <>
                    <li className="flex items-start justify-between gap-4 px-4 py-2.5">
                      <span className="text-[0.8125rem]"><span className="block font-medium">Tools</span><span className="block text-[0.75rem] text-muted">{d.tools.installed} installed on running workers{d.tools.missing ? `, ${d.tools.missing} missing` : ''}</span></span>
                      <StatusBadge status={d.tools.missing ? 'missing' : d.tools.installed ? 'ok' : 'unknown'} label={d.tools.missing ? 'Tool missing' : d.tools.installed ? 'Operational' : undefined} />
                    </li>
                    <li className="flex items-start justify-between gap-4 px-4 py-2.5">
                      <span className="text-[0.8125rem]"><span className="block font-medium">Notifications</span><span className="block text-[0.75rem] text-muted">{d.notifications.delivered_24h} delivered and {d.notifications.failed_24h} failed in 24 h · {d.notifications.pending} waiting</span></span>
                      <StatusBadge status={d.notifications.failed_24h ? 'degraded' : 'ok'} label={d.notifications.failed_24h ? 'Failures' : 'Operational'} />
                    </li>
                  </>
                )}
              </ul>
            </section>
          </div>

          <div className="grid items-stretch gap-6 xl:grid-cols-2">
            {d ? <GrowthChart points={d.asset_growth} now={now} text={SUBDOMAIN_CHART} /> : <Card><Skeleton className="h-32 w-full" /></Card>}
            {d ? <GrowthChart points={d.port_growth ?? []} now={now} text={PORT_CHART} /> : <Card><Skeleton className="h-32 w-full" /></Card>}
          </div>

          <Card title="Recent changes" flush actions={<Link to="/events" className={cx(linkCls, 'text-[0.8125rem]')}>All events</Link>}>
            {!d ? (
              <div className="p-4"><Skeleton className="h-5 w-full" /></div>
            ) : d.recent_events.length === 0 ? (
              <EmptyState icon={History} title="No changes recorded yet">New subdomains, DNS changes and inactive assets appear here after scans.</EmptyState>
            ) : (
              <TableRegion label="Recent changes">
                <table className="w-full border-collapse">
                  <thead>
                    <tr>
                      <th scope="col" className={th}>Time (UTC)</th>
                      <th scope="col" className={th}>Project</th>
                      <th scope="col" className={th}>Event</th>
                      <th scope="col" className={th}>Severity</th>
                      <th scope="col" className={th}>What happened</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.recent_events.map((e) => (
                      <tr key={e.id}>
                        <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(e.occurred_at)}</td>
                        <td className={td}><Link to="/projects/$id" params={{ id: e.project_id }} className={linkCls}>{e.project_name}</Link></td>
                        <td className={td + ' whitespace-nowrap'}>{eventLabels[e.type] ?? e.type}</td>
                        <td className={td}><SeverityBadge severity={e.severity} /></td>
                        <td className={td}>{e.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            )}
          </Card>

          {s && (
            <Card title="Instance">
              <DataList items={[
                { term: 'Version', value: `${s.version} (${s.commit})`, mono: true },
                { term: 'Uptime', value: duration(s.uptime_seconds), mono: true },
                { term: 'Database', value: `schema v${s.database.schema_version}, ${s.database.latency_ms} ms, ${s.database.pool.in_use}/${s.database.pool.max} connections in use`, mono: true },
                { term: 'Workers', value: d ? `${d.workers.alive} running, ${d.workers.slots_used}/${d.workers.slots_total} scan slots in use` : '—', mono: true },
              ]} />
            </Card>
          )}
        </div>
      )}
    </>
  )
}
