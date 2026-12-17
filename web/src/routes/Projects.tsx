import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { FolderKanban, Pencil, Play, Plus, Trash2, Upload } from 'lucide-react'
import { useEffect, useRef, useState, type ChangeEvent } from 'react'
import { ScanProgress } from '../components/ScanProgress'
import { Alert, Button, Card, CheckField, DataList, Dialog, EmptyState, ErrorState, PageHeader, SelectField, SeverityBadge, Skeleton, Stat, StatusBadge, TableRegion, Tag, TextAreaField, TextField, cx, td, th, useToast } from '../components/ui'
import { api, ApiError, type Channel, type Meta, type Page, type Project, type Scan, type WatchEvent } from '../lib/api'
import { assetTypeLabels, elapsed, eventLabels, fromNow, interval, utc } from '../lib/format'
import { useUser } from '../lib/session'
import { ProjectVulnReport } from './Vulns'

const canOperate = (role: string) => role === 'admin' || role === 'operator'
const linkCls = 'font-medium text-link underline underline-offset-2'

/* ---------- list ---------- */

export function ProjectsPage() {
  const user = useUser()
  const q = useQuery({ queryKey: ['projects'], queryFn: () => api<Page<Project>>('GET', '/projects'), refetchInterval: 5000 })
  const now = Date.now()
  return (
    <>
      <PageHeader
        title="Projects"
        description="Each project is a set of authorized targets that Watchtower discovers and monitors."
        actions={
          canOperate(user.role) && (
            <Link to="/projects/new" className="inline-flex min-h-10 items-center gap-2 rounded-md border border-accent bg-accent px-4 text-sm font-medium text-on-accent hover:brightness-110">
              <Plus aria-hidden className="size-4" />
              New project
            </Link>
          )
        }
      />
      {!canOperate(user.role) && (
        <div className="mb-4">
          <Alert tone="info" title="Your role is read-only">
            You are signed in as a viewer, so you can look at projects but not create or change them or start scans. An administrator can make you an operator under Settings → Users.
          </Alert>
        </div>
      )}
      {q.isPending ? (
        <Card>
          <div className="flex flex-col gap-2.5">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-full" />
          </div>
        </Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <Card>
          <EmptyState icon={FolderKanban} title="No projects yet">
            {canOperate(user.role) ? 'Create a project, add a domain you are authorized to assess, and Watchtower will enumerate its subdomains, resolve them and watch for changes.' : 'Nobody has created a project yet. Projects are created by operators and administrators.'}
          </EmptyState>
        </Card>
      ) : (
        <Card flush>
          <TableRegion label="Projects">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={th}>Project</th>
                  <th scope="col" className={th}>Targets</th>
                  <th scope="col" className={th}>Subdomains</th>
                  <th scope="col" className={th}>Schedule</th>
                  <th scope="col" className={th}>Last scan</th>
                  <th scope="col" className={th}>Next scan</th>
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((p) => (
                  <tr key={p.id} className="hover:bg-raised">
                    <th scope="row" className={td + ' text-left font-normal'}>
                      <Link to="/projects/$id" params={{ id: p.id }} className={linkCls}>
                        {p.name}
                      </Link>
                      {p.status !== 'active' && (
                        <span className="ml-2">
                          <StatusBadge status={p.status} />
                        </span>
                      )}
                      {p.tags.length > 0 && <span className="mt-1 flex flex-wrap gap-1">{p.tags.map((t) => <Tag key={t}>{t}</Tag>)}</span>}
                    </th>
                    <td className={td + ' font-mono text-muted'}>
                      {p.targets.slice(0, 2).map((t) => t.value).join(', ')}
                      {p.targets.length > 2 ? ` +${p.targets.length - 2}` : ''}
                    </td>
                    <td className={td + ' num font-mono'}>
                      {(p.counts.subdomain ?? 0) + (p.counts.root_domain ?? 0)}
                      <span className="block text-[0.75rem] text-muted">{p.counts.verified_subdomains ?? 0} verified</span>
                    </td>
                    <td className={td}>{interval(p.scan_interval_seconds)}</td>
                    <td className={td}>
                      {p.active_scan ? (
                        <span className="block min-w-44">
                          <StatusBadge status={p.active_scan.state} />
                          <progress className="wt-progress mt-1.5" max={100} value={p.active_scan.progress} aria-label={`Scan progress of ${p.name}`} aria-valuetext={`${p.active_scan.progress}%`} />
                        </span>
                      ) : p.last_scan ? (
                        <>
                          <StatusBadge status={p.last_scan.state} />
                          <span className="num block font-mono text-[0.75rem] text-muted">{utc(p.last_scan.finished_at)}</span>
                        </>
                      ) : (
                        <span className="text-muted">Never scanned</span>
                      )}
                    </td>
                    <td className={td + ' num font-mono text-muted'}>{p.next_scan_at ? `${utc(p.next_scan_at)} (${fromNow(p.next_scan_at, now)})` : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableRegion>
        </Card>
      )}
    </>
  )
}

/* ---------- creation / edit wizard ---------- */

type Form = {
  name: string
  description: string
  tags: string
  timezone: string
  status: string
  targets: string
  includeSubdomains: boolean
  /** Subdomain targets stored as "the name only" (added with "Scan this"); they keep that on save. */
  nameOnly: string[]
  exclusions: string
  tools: Record<string, boolean>
  ownPolicy: boolean
  polSeverities: Record<string, boolean>
  polInclude: string
  polExclude: string
  polDisabled: string
  schedule: string // 'manual' | seconds | 'custom'
  customValue: string
  customUnit: string
  misses: string
  notifyBaseline: boolean
}

const presets: [string, string][] = [
  ['manual', 'Manual only — scans start when someone clicks “Start scan”'],
  ['3600', 'Every hour'],
  ['21600', 'Every 6 hours'],
  ['43200', 'Every 12 hours'],
  ['86400', 'Every 24 hours'],
  ['172800', 'Every 48 hours'],
  ['604800', 'Every week'],
  ['custom', 'Custom interval'],
]

const steps = ['General', 'Targets and scope', 'Discovery', 'Schedule', 'Notifications', 'Review'] as const
const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter((x) => x && !x.startsWith('#'))

function intervalSeconds(f: Form): number | null {
  if (f.schedule === 'manual') return null
  if (f.schedule === 'custom') return Math.round(Number(f.customValue) * Number(f.customUnit))
  return Number(f.schedule)
}

/** Whether a target line is an IP address or an address range rather than a hostname. */
function isAddressTarget(line: string): boolean {
  const v = line.trim()
  return /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v) || (v.includes(':') && /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(v))
}

/** Which kinds of target the project has: hostnames, addresses, or both. */
function targetKinds(targetLines: string[]): { names: boolean; addresses: boolean } {
  return { names: targetLines.some((l) => !isAddressTarget(l)), addresses: targetLines.some(isAddressTarget) }
}

type MetaTool = Meta['tools'][number]

/** A tool is offered when the project has the kind of target it works on. */
function applies(t: MetaTool, kinds: { names: boolean; addresses: boolean }): boolean {
  return t.targets === 'names' ? kinds.names : t.targets === 'addresses' ? kinds.addresses : true
}

/** What the project is permitted to do follows from the tools that are ticked (of those that apply). */
function levelOf(tools: Record<string, boolean>, meta: Meta, kinds: { names: boolean; addresses: boolean }): number {
  return Math.max(0, ...meta.tools.filter((t) => tools[t.id] && applies(t, kinds)).map((t) => t.intrusiveness))
}

const levelText = ['Passive only', 'Passive sources and DNS resolution', 'Passive sources, DNS resolution, HTTP probing and port scanning', 'Passive sources, DNS resolution, HTTP probing, port scanning and vulnerability checks']
const toolKind = ['passive', 'dns', 'active', 'vulnerability checks']

function toForm(p: Project | undefined, meta: Meta): Form {
  const tools: Record<string, boolean> = {}
  // "Include subdomains" is stored per target. A name added with "Scan this" covers only itself, and
  // one tick-box for the whole list must not change that: such targets are remembered here and keep
  // their setting when the form is saved. The tick-box applies to all other subdomain targets.
  const subTargets = p?.targets.filter((t) => t.type === 'subdomain') ?? []
  const nameOnly = subTargets.filter((t) => !t.include_subdomains).map((t) => t.value.toLowerCase())
  // A tool the project is not yet permitted to run starts unticked; ticking it grants the permission.
  const level = p?.max_intrusiveness ?? 1
  for (const t of meta.tools) tools[t.id] = t.intrusiveness <= level && (p ? (p.tools[t.id] ?? t.default_enabled) : t.default_enabled)
  const secs = p?.scan_interval_seconds ?? null
  const preset = secs === null ? (p ? 'manual' : '86400') : presets.some(([v]) => v === String(secs)) ? String(secs) : 'custom'
  const pol = p?.vuln_policy ?? null
  const sevOn = pol?.severities ?? ['critical', 'high', 'medium', 'low', 'unknown']
  return {
    name: p?.name ?? '',
    ownPolicy: pol !== null,
    polSeverities: Object.fromEntries(['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((x) => [x, sevOn.includes(x)])),
    polInclude: (pol?.include_tags ?? []).join('\n'),
    polExclude: (pol?.exclude_tags ?? []).join('\n'),
    polDisabled: (pol?.exclude_templates ?? []).join('\n'),
    description: p?.description ?? '',
    tags: p?.tags.join(', ') ?? '',
    timezone: p?.timezone ?? 'UTC',
    status: p?.status ?? 'active',
    targets: p?.targets.map((t) => t.value).join('\n') ?? '',
    includeSubdomains: subTargets.length === 0 || nameOnly.length < subTargets.length,
    nameOnly,
    exclusions: p?.exclusions.join('\n') ?? '',
    tools,
    schedule: preset,
    customValue: preset === 'custom' && secs ? String(secs % 3600 === 0 ? secs / 3600 : secs / 60) : '8',
    customUnit: preset === 'custom' && secs && secs % 3600 !== 0 ? '60' : '3600',
    misses: String(p?.inactive_after_misses ?? 3),
    notifyBaseline: p?.notify_baseline ?? false,
  }
}

type Checked = { input: string; ok: boolean; type?: string; value?: string; error?: string }

export function ProjectFormPage() {
  const params = useParams({ strict: false }) as { id?: string }
  const editing = Boolean(params.id)
  const meta = useQuery({ queryKey: ['meta'], queryFn: () => api<Meta>('GET', '/meta'), staleTime: Infinity })
  const existing = useQuery({ queryKey: ['project', params.id], queryFn: () => api<Project>('GET', `/projects/${params.id}`), enabled: editing })
  if (meta.error || existing.error) return <ErrorState error={meta.error ?? existing.error} />
  if (!meta.data || (editing && !existing.data)) {
    return (
      <>
        <PageHeader title={editing ? 'Edit project' : 'New project'} />
        <Card>
          <Skeleton className="h-40 w-full" />
        </Card>
      </>
    )
  }
  return <Wizard meta={meta.data} project={existing.data} />
}

function Wizard({ meta, project }: { meta: Meta; project?: Project }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const [f, setF] = useState<Form>(() => toForm(project, meta))
  const [step, setStep] = useState(0)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [checked, setChecked] = useState<{ targets: Checked[]; exclusions: Checked[] } | null>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const channels = useQuery({ queryKey: ['channels'], queryFn: () => api<Page<Channel>>('GET', '/notification-channels') })
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setF((x) => ({ ...x, [k]: v }))
  const kinds = targetKinds(lines(f.targets))
  // A project of addresses alone has nothing to do with subdomains: only the tools that work on addresses are shown.
  const addressesOnly = kinds.addresses && !kinds.names
  const shownTools = meta.tools.filter((t) => applies(t, kinds))
  const level = levelOf(f.tools, meta, kinds)
  // Nuclei checks the web servers httpx finds, so the two go together.
  const toggleTool = (id: string, on: boolean) =>
    setF((x) => {
      const tools = { ...x.tools, [id]: on }
      if ((id === 'nuclei' || id === 'screenshot' || id === 'vhost') && on) tools.httpx = true
      // The service scan examines the ports the port scan found.
      if (id === 'nmap' && on) tools.naabu = true
      if (id === 'naabu' && !on) tools.nmap = false
      if (id === 'httpx' && !on) { tools.nuclei = false; tools.screenshot = false; tools.vhost = false }
      return { ...x, tools }
    })

  useEffect(() => {
    heading.current?.focus()
  }, [step])

  const check = useMutation({
    mutationFn: async () => {
      const [t, e] = await Promise.all([
        api<{ items: Checked[] }>('POST', '/targets/validate', { lines: lines(f.targets), kind: 'target' }),
        api<{ items: Checked[] }>('POST', '/targets/validate', { lines: lines(f.exclusions), kind: 'exclusion' }),
      ])
      return { targets: t.items, exclusions: e.items }
    },
  })

  const payload = () => ({
    name: f.name.trim(),
    description: f.description,
    tags: lines(f.tags),
    timezone: f.timezone,
    status: f.status,
    max_intrusiveness: levelOf(f.tools, meta, kinds),
    scan_interval_seconds: intervalSeconds(f),
    inactive_after_misses: Number(f.misses),
    notify_baseline: f.notifyBaseline,
    targets: lines(f.targets).map((value) => ({ value, include_subdomains: f.includeSubdomains && !f.nameOnly.includes(value.toLowerCase().replace(/\.$/, '')) })),
    exclusions: lines(f.exclusions),
    tools: f.tools,
    vuln_policy: f.ownPolicy && f.tools.nuclei ? { severities: Object.entries(f.polSeverities).filter(([, on]) => on).map(([k]) => k), include_tags: lines(f.polInclude), exclude_tags: lines(f.polExclude), exclude_templates: lines(f.polDisabled) } : null,
  })

  const save = useMutation({
    mutationFn: () => (project ? api<Project>('PUT', `/projects/${project.id}`, payload()) : api<Project>('POST', '/projects', payload())),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ['projects'] })
      void qc.invalidateQueries({ queryKey: ['project', p.id] })
      toast('success', project ? 'Project saved.' : p.next_scan_at ? 'Project created. Its first scan starts within a few seconds.' : 'Project created. Start its first scan when you are ready.')
      void navigate({ to: '/projects/$id', params: { id: p.id } })
    },
    onError: (e) => {
      if (e instanceof ApiError && Object.keys(e.fields).length > 0) {
        setErrors(e.fields)
        const where: Record<string, number> = { name: 0, description: 0, tags: 0, timezone: 0, status: 0, targets: 1, exclusions: 1, max_intrusiveness: 2, tools: 2, vuln_policy: 2, scan_interval_seconds: 3, inactive_after_misses: 3 }
        setStep(Math.min(...Object.keys(e.fields).map((k) => where[k] ?? 5)))
      }
    },
  })

  // Validate the current step before moving on, so errors appear where they can be fixed.
  const next = async () => {
    const errs: Record<string, string> = {}
    if (step === 0) {
      if (!f.name.trim()) errs.name = 'Enter a project name.'
      if (f.name.trim().length > 80) errs.name = 'The name can be at most 80 characters.'
    }
    if (step === 1) {
      if (lines(f.targets).length === 0) errs.targets = 'Add at least one target, one per line.'
      else {
        const res = await check.mutateAsync().catch(() => null)
        if (!res) errs.targets = 'The targets could not be checked. Try again.'
        else {
          setChecked(res)
          const badT = res.targets.filter((x) => !x.ok)
          const badE = res.exclusions.filter((x) => !x.ok)
          if (badT.length) errs.targets = `${badT.length} target${badT.length === 1 ? ' is' : 's are'} not valid — see the list below.`
          // A new project of addresses alone starts with the two tools that can scan an address ticked.
          else if (!project && addressesOnly && !f.tools.naabu && !f.tools.httpx) setF((x) => ({ ...x, tools: { ...x.tools, naabu: true, httpx: true } }))
          if (badE.length) errs.exclusions = `${badE.length} exclusion${badE.length === 1 ? ' is' : 's are'} not valid — see the list below.`
        }
      }
    }
    if (step === 2) {
      if (!shownTools.some((t) => f.tools[t.id])) errs.tools = 'Tick at least one tool.'
      // An address has no DNS to look at: the only way to learn anything about it is to connect to it.
      else if (addressesOnly && !f.tools.naabu && !f.tools.httpx) errs.tools = 'IP addresses can only be scanned by connecting to them: tick the port scan (naabu) or the HTTP probe (httpx).'
    }
    if (step === 3) {
      const secs = intervalSeconds(f)
      if (secs !== null && (!Number.isFinite(secs) || secs < meta.limits.min_scan_interval_seconds || secs > meta.limits.max_scan_interval_seconds)) {
        errs.scan_interval_seconds = 'The interval must be between 5 minutes and 30 days.'
      }
      const m = Number(f.misses)
      if (!Number.isInteger(m) || m < 1 || m > 20) errs.inactive_after_misses = 'Enter a whole number between 1 and 20.'
    }
    setErrors(errs)
    if (Object.keys(errs).length === 0) setStep((s) => s + 1)
    else window.setTimeout(() => document.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), 0)
  }

  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > 512 * 1024) {
      setErrors((x) => ({ ...x, targets: 'The file is larger than 512 KB. Split it into smaller files.' }))
      return
    }
    void file.text().then((text) => {
      const added = lines(text)
      set('targets', [...lines(f.targets), ...added].join('\n'))
      toast('success', `${added.length} line${added.length === 1 ? '' : 's'} imported from ${file.name}. They are checked when you continue.`)
    })
  }

  const secs = intervalSeconds(f)
  const zones = (() => {
    try {
      return ['UTC', ...Intl.supportedValuesOf('timeZone').filter((z) => z !== 'UTC')]
    } catch {
      return ['UTC', f.timezone].filter((v, i, a) => a.indexOf(v) === i)
    }
  })()
  const applying = channels.data?.items.filter((c) => c.enabled && (c.project_id === null || c.project_id === project?.id)) ?? []

  return (
    <>
      <PageHeader title={project ? `Edit ${project.name}` : 'New project'} description="Only add targets you own or have written permission to assess." />
      <div className="grid gap-6 lg:grid-cols-[14rem_1fr]">
        <nav aria-label="Steps">
          <ol className="flex flex-wrap gap-1 lg:flex-col">
            {steps.map((s, i) => (
              <li key={s}>
                <button
                  type="button"
                  disabled={i > step}
                  aria-current={i === step ? 'step' : undefined}
                  onClick={() => setStep(i)}
                  className={cx('flex min-h-9 w-full items-center gap-2.5 rounded-md border-l-2 px-2.5 text-left text-[0.8125rem] font-medium disabled:cursor-not-allowed',
                    i === step ? 'border-accent bg-raised text-text' : i < step ? 'border-transparent text-muted hover:bg-raised hover:text-text' : 'border-transparent text-subtle')}
                >
                  <span className="num grid size-5 shrink-0 place-items-center rounded-full border border-border-strong font-mono text-[0.6875rem]">{i + 1}</span>
                  {s}
                  {i < step && <span className="sr-only"> (completed)</span>}
                </button>
              </li>
            ))}
          </ol>
        </nav>

        <Card>
          <h2 ref={heading} tabIndex={-1} className="mb-1 text-base font-semibold outline-none">
            Step {step + 1} of {steps.length}: {steps[step]}
          </h2>

          {step === 0 && (
            <div className="mt-4 flex max-w-xl flex-col gap-4">
              <TextField label="Project name" required value={f.name} onChange={(e) => set('name', e.target.value)} error={errors.name} maxLength={80} />
              <TextAreaField label="Description" value={f.description} onChange={(e) => set('description', e.target.value)} error={errors.description} hint="Optional. What this project covers and who owns it." />
              <TextField label="Tags" value={f.tags} onChange={(e) => set('tags', e.target.value)} error={errors.tags} hint="Optional, separated by commas. For example: production, external" />
              <SelectField label="Time zone" value={f.timezone} onChange={(e) => set('timezone', e.target.value)} error={errors.timezone} hint="Used when showing this project's schedule. Stored times are always UTC.">
                {zones.map((z) => (
                  <option key={z} value={z}>
                    {z}
                  </option>
                ))}
              </SelectField>
              {project && (
                <SelectField label="Status" value={f.status} onChange={(e) => set('status', e.target.value)} hint="Paused and archived projects are not scanned on schedule.">
                  <option value="active">Active</option>
                  <option value="paused">Paused</option>
                  <option value="archived">Archived</option>
                </SelectField>
              )}
            </div>
          )}

          {step === 1 && (
            <div className="mt-4 flex flex-col gap-5">
              <TextAreaField
                label="Authorized targets"
                mono
                rows={7}
                value={f.targets}
                onChange={(e) => set('targets', e.target.value)}
                error={errors.targets}
                hint="One per line. Root domains (example.com), subdomains (api.example.com), IPv4 or IPv6 addresses, or CIDR ranges (203.0.113.0/24). The type is detected automatically."
              />
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex min-h-8 cursor-pointer items-center gap-2 rounded-md border border-border-strong bg-surface px-2.5 text-[0.8125rem] font-medium hover:bg-raised focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus">
                  <Upload aria-hidden className="size-4" />
                  Import targets from a text file
                  <input type="file" accept=".txt,.csv,text/plain" className="sr-only" onChange={onFile} />
                </label>
                <CheckField label="Include subdomains of subdomain targets" checked={f.includeSubdomains} onChange={(e) => set('includeSubdomains', e.target.checked)} />
              </div>
              {f.includeSubdomains && f.nameOnly.some((n) => lines(f.targets).some((v) => v.toLowerCase().replace(/\.$/, '') === n)) && (
                <p className="text-[0.8125rem] text-muted">
                  Kept as the name only, without what is beneath it (added with &ldquo;Scan this&rdquo;):{' '}
                  <span className="font-mono text-text">{f.nameOnly.filter((n) => lines(f.targets).some((v) => v.toLowerCase().replace(/\.$/, '') === n)).join(', ')}</span>. To include the names beneath one of them, remove it
                  from the list, save, and add it again.
                </p>
              )}
              <div className="rounded-md border border-border p-4">
                <TextAreaField
                  label="Exclusions"
                  mono
                  rows={4}
                  value={f.exclusions}
                  onChange={(e) => set('exclusions', e.target.value)}
                  error={errors.exclusions}
                  placeholder={'review-*'}
                  hint="Optional, one per line. Excluded names are never resolved, never scanned and never reported. Exclusions always win over targets."
                />
                <div className="mt-4">
                  <h3 className="mb-2 text-[0.8125rem] font-semibold">How to write an exclusion</h3>
                  <TableRegion label="How to write an exclusion">
                    <table className="w-full border-collapse">
                      <thead>
                        <tr>
                          <th scope="col" className={th}>To exclude</th>
                          <th scope="col" className={th}>Write</th>
                          <th scope="col" className={th}>Example of what it matches</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[
                          ['Every name that starts with a word, such as review apps', 'review-*', 'review-fix-search.stg.example.com'],
                          ['The same, but only in one zone', 'review-*.stg.example.com', 'review-fix-search.stg.example.com (not …prod.example.com)'],
                          ['Every name that ends with a word', '*-preview.example.com', 'feature-12-preview.example.com'],
                          ['One name and everything beneath it', 'legacy.example.com', 'legacy.example.com, old.legacy.example.com'],
                          ['An IP address or a range', '203.0.113.9 or 203.0.113.128/25', 'that address, or every address in the range'],
                        ].map(([what, write, matches]) => (
                          <tr key={write}>
                            <td className={td}>{what}</td>
                            <td className={td + ' font-mono whitespace-nowrap text-text'}>{write}</td>
                            <td className={td + ' font-mono text-muted'}>{matches}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </TableRegion>
                  <ul className="mt-3 list-disc space-y-1 pl-5 text-[0.8125rem] text-muted">
                    <li>
                      The star is required for patterns: <code className="font-mono text-text">review-</code> on its own is not accepted — write <code className="font-mono text-text">review-*</code>. The star stands for “anything”.
                    </li>
                    <li>
                      <code className="font-mono text-text">review-*</code> matches names where a part <em>starts with</em> <code className="font-mono text-text">review-</code>. It does not match <code className="font-mono text-text">review.example.com</code> (no hyphen); add that name on its own line if you want it excluded too.
                    </li>
                    <li>Upper and lower case do not matter. A pattern needs at least three letters or digits, so a lone * cannot exclude everything by mistake.</li>
                    <li>Press Continue to check your entries: each line is shown with how it was understood.</li>
                  </ul>
                </div>
              </div>
              {checked && (
                <div>
                  <h3 className="mb-2 text-[0.8125rem] font-medium text-muted">Check results</h3>
                  <TableRegion label="Target check results">
                    <table className="w-full border-collapse">
                      <thead>
                        <tr>
                          <th scope="col" className={th}>Entered</th>
                          <th scope="col" className={th}>Understood as</th>
                          <th scope="col" className={th}>Result</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[...checked.targets.map((c) => ({ ...c, kind: 'Target' })), ...checked.exclusions.map((c) => ({ ...c, kind: 'Exclusion' }))].map((c, i) => (
                          <tr key={i}>
                            <td className={td + ' font-mono'}>{c.input}</td>
                            <td className={td + ' font-mono text-muted'}>{c.ok ? `${c.kind}: ${assetTypeLabels[c.type ?? ''] ?? c.type} ${c.value}` : '—'}</td>
                            <td className={td}>{c.ok ? <StatusBadge status="success" label="Valid" /> : <StatusBadge status="failure" label={c.error ?? 'Not valid'} />}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </TableRegion>
                </div>
              )}
              <Alert tone="info" title="What Watchtower does with these">
                Domains are enumerated and resolved. Addresses and ranges define what is in scope, so that discovered IP addresses can be classified; IP-based discovery modules are not built yet. Assets found along the way (a CDN a name points to, an address it resolves to) are recorded but stay out of scope unless you add them here.
              </Alert>
            </div>
          )}

          {step === 2 && (
            <div className="mt-4 flex flex-col gap-5">
              <p className="max-w-prose text-[0.8125rem] text-muted">
                Tick the tools this project should run. Passive and DNS tools are on by default. Tools marked <Tag>active</Tag> or <Tag>vulnerability checks</Tag> connect to the
                targets themselves — tick them only for systems you are authorized to test.
              </p>
              {level >= 2 ? (
                <Alert tone="warning" title={level === 3 ? 'This project will run vulnerability checks' : 'This project will actively probe its targets'}>
                  {level === 3
                    ? 'Nuclei sends thousands of requests to every in-scope hostname that answers HTTP. It is slow and plainly visible to the target.'
                    : 'Verified in-scope hostnames are contacted directly: web requests and/or a scan of common TCP ports.'}
                </Alert>
              ) : (
                <p className="text-[0.8125rem]"><span className="font-medium">This project will use:</span> {(levelText[level] ?? '').toLowerCase()}.</p>
              )}
              {addressesOnly && (
                <Alert tone="info" title="This project has only IP address targets">
                  Subdomain discovery and the DNS tools are not shown: they need a domain. The addresses are scanned directly — open ports, web pages, screenshots and, if you tick it, vulnerability checks — and reverse DNS looks up the hostname each address points back to.
                </Alert>
              )}
              {meta.modules.filter((m) => shownTools.some((t) => t.module === m.id)).map((m) => (
                <fieldset key={m.id} className="rounded-md border border-border p-4">
                  <legend className="px-1 text-[0.8125rem] font-semibold">{m.name}</legend>
                  <p className="mb-3 text-[0.8125rem] text-muted">{addressesOnly && m.id === 'dns-resolve' ? 'Looks up the hostname each scanned address points back to.' : m.description}</p>
                  <div className="flex flex-col gap-3">
                    {shownTools.filter((t) => t.module === m.id).map((t) => {
                      return (
                        <CheckField
                          key={t.id}
                          checked={f.tools[t.id] ?? false}
                          onChange={(e) => toggleTool(t.id, e.target.checked)}
                          label={<>{t.name} <Tag>{toolKind[t.intrusiveness] ?? 'active'}</Tag></>}
                          description={t.id === 'nuclei' ? <>{t.description} Needs httpx to find the web servers: ticking Nuclei also ticks httpx.</> : t.id === 'screenshot' ? <>{t.description} Needs httpx to find the web pages: ticking Screenshots also ticks httpx.</> : t.id === 'vhost' ? <>{t.description} Needs httpx to find the web servers: ticking it also ticks httpx.</> : t.description}
                        />
                      )
                    })}
                  </div>
                </fieldset>
              ))}
              {f.tools['tld-bruteforce'] && shownTools.some((t) => t.id === 'tld-bruteforce') && (
                <Alert tone="warning" title="Domains found by the TLD brute force are added to this project automatically">
                  If a domain of this project is also registered under another ending (for example.com: example.net, example.co.uk, …) and uses the same name servers, that domain
                  becomes a root domain of this project and is scanned with every tool ticked here, starting in the scan that finds it. Found domains on other name servers are
                  only listed in the scan's result. If a domain that is not yours is added all the same, remove it from the targets and add it to the exclusions on the previous
                  step: an excluded name is never looked up or added.
                </Alert>
              )}
              {errors.tools && <Alert tone="error" title={errors.tools} live />}
              {f.tools.nuclei && (
                <fieldset className="rounded-md border border-border p-4">
                  <legend className="px-1 text-[0.8125rem] font-semibold">Vulnerability template policy</legend>
                  <div className="flex flex-col gap-3">
                    <CheckField type="radio" name="policy" checked={!f.ownPolicy} onChange={() => set('ownPolicy', false)} label="Use the global policy" description={<>What administrators set under Nuclei on the Tools page. See what it runs on the <Link to="/tools/nuclei" className={linkCls}>Nuclei templates</Link> page.</>} />
                    <CheckField type="radio" name="policy" checked={f.ownPolicy} onChange={() => set('ownPolicy', true)} label="Use a policy of this project" description="Choose severities and tags for this project only. Disruptive templates (dos, fuzz, intrusive) stay blocked unless an administrator allows them globally." />
                  </div>
                  {f.ownPolicy && (
                    <div className="mt-4 flex flex-col gap-4">
                      <fieldset>
                        <legend className="mb-2 text-[0.8125rem] font-medium">Severities to run</legend>
                        <div className="flex flex-wrap gap-x-5 gap-y-2">
                          {['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((sv) => (
                            <CheckField key={sv} checked={f.polSeverities[sv] ?? false} onChange={(e) => set('polSeverities', { ...f.polSeverities, [sv]: e.target.checked })} label={sv} />
                          ))}
                        </div>
                      </fieldset>
                      <div className="grid gap-4 lg:grid-cols-3">
                        <TextAreaField label="Run only templates with these tags" rows={3} mono value={f.polInclude} onChange={(e) => set('polInclude', e.target.value)} hint="One per line, for example cve, exposure, misconfig. Empty: no restriction." />
                        <TextAreaField label="Never run templates with these tags" rows={3} mono value={f.polExclude} onChange={(e) => set('polExclude', e.target.value)} hint="One per line." />
                        <TextAreaField label="Disabled templates" rows={3} mono value={f.polDisabled} onChange={(e) => set('polDisabled', e.target.value)} hint="Template IDs, one per line." />
                      </div>
                    </div>
                  )}
                  {errors.vuln_policy && <div className="mt-3"><Alert tone="error" title={errors.vuln_policy} live /></div>}
                </fieldset>
              )}
              <p className="text-[0.8125rem] text-muted">
                Tools can also be switched off for every project, and configured, on the <Link to="/tools" className={linkCls}>Tools</Link> page.
              </p>
            </div>
          )}

          {step === 3 && (
            <div className="mt-4 flex max-w-xl flex-col gap-5">
              <fieldset>
                <legend className="mb-2 text-[0.8125rem] font-medium">How often should this project be scanned?</legend>
                <div className="flex flex-col gap-2.5">
                  {presets.map(([v, label]) => (
                    <CheckField key={v} type="radio" name="schedule" checked={f.schedule === v} onChange={() => set('schedule', v)} label={label} />
                  ))}
                </div>
              </fieldset>
              {f.schedule === 'custom' && (
                <div className="flex flex-wrap gap-3">
                  <div className="w-32">
                    <TextField label="Every" type="number" min={1} value={f.customValue} onChange={(e) => set('customValue', e.target.value)} error={errors.scan_interval_seconds} />
                  </div>
                  <div className="w-40">
                    <SelectField label="Unit" value={f.customUnit} onChange={(e) => set('customUnit', e.target.value)}>
                      <option value="60">minutes</option>
                      <option value="3600">hours</option>
                      <option value="86400">days</option>
                    </SelectField>
                  </div>
                </div>
              )}
              <Alert tone="info" title={secs === null ? 'No scans will start automatically' : project ? `Scans run ${interval(secs).toLowerCase()}` : `The first scan starts right after the project is created, then ${interval(secs).toLowerCase()}`}>
                {secs === null ? 'Use “Start scan” on the project page.' : 'A scan never starts while the previous one is still running. If Watchtower was down, missed runs collapse into a single catch-up scan.'}
              </Alert>
              <TextField
                label="Mark an asset inactive after this many consecutive “does not exist” answers"
                type="number"
                min={1}
                max={20}
                value={f.misses}
                onChange={(e) => set('misses', e.target.value)}
                error={errors.inactive_after_misses}
                hint="Only authoritative DNS answers count. Failed, cancelled or incomplete scans never do. Lower values react faster; higher values tolerate DNS flapping."
              />
            </div>
          )}

          {step === 4 && (
            <div className="mt-4 flex max-w-2xl flex-col gap-5">
              <div>
                <h3 className="mb-2 text-[0.8125rem] font-medium">Channels that will receive this project&rsquo;s changes</h3>
                {channels.isPending ? (
                  <Skeleton className="h-5 w-64" />
                ) : applying.length === 0 ? (
                  <Alert tone="warning" title="No notification channel applies to this project">
                    Changes will still be recorded under Events. To be notified by Mattermost, Telegram or a webhook, add a channel on the <Link to="/notifications" className={linkCls}>Notifications</Link> page{project ? '' : ' after creating the project'} — for all projects or for this one only.
                  </Alert>
                ) : (
                  <ul className="flex flex-col gap-1.5 text-[0.8125rem]">
                    {applying.map((c) => (
                      <li key={c.id} className="flex flex-wrap items-center gap-2">
                        <Tag>{c.kind}</Tag>
                        <span className="font-medium">{c.name}</span>
                        <span className="text-muted">— {c.project_id ? 'this project only' : 'all projects'}, {c.min_severity} severity and above; vulnerabilities {c.vuln_min_severity === 'off' ? 'not reported' : `from ${c.vuln_min_severity}`}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <CheckField
                checked={f.notifyBaseline}
                onChange={(e) => set('notifyBaseline', e.target.checked)}
                label="Also notify about everything found by the first scan"
                description="Off by default: the first scan establishes the baseline and can find hundreds of assets at once. They are always recorded under Events either way."
              />
            </div>
          )}

          {step === 5 && (
            <div className="mt-4 flex flex-col gap-5">
              <DataList
                items={[
                  { term: 'Name', value: f.name },
                  { term: 'Tags', value: lines(f.tags).join(', ') || '—' },
                  { term: 'Time zone', value: f.timezone },
                  { term: 'Targets', value: <span className="font-mono whitespace-pre-wrap">{lines(f.targets).join('\n')}</span> },
                  { term: 'Excluded', value: lines(f.exclusions).length ? <span className="font-mono whitespace-pre-wrap">{lines(f.exclusions).join('\n')}</span> : 'None' },
                  { term: 'Permitted', value: levelText[level] ?? '' },
                  { term: 'Tools', value: shownTools.filter((t) => f.tools[t.id]).map((t) => t.name).join(', ') || 'None' },
                  { term: 'Schedule', value: interval(secs) },
                  { term: 'Inactive after', value: `${f.misses} consecutive negative checks` },
                  { term: 'Notifications', value: `${applying.length} channel${applying.length === 1 ? '' : 's'}${f.notifyBaseline ? ', including the first scan' : ', not for the first scan'}` },
                ]}
              />
              {save.error && !(save.error instanceof ApiError && Object.keys(save.error.fields).length > 0) && <Alert tone="error" title={save.error.message} live />}
            </div>
          )}

          <div className="mt-6 flex flex-wrap justify-between gap-3 border-t border-border pt-4">
            <Button onClick={() => (step === 0 ? void navigate({ to: project ? '/projects/$id' : '/projects', params: project ? { id: project.id } : undefined } as never) : setStep((s) => s - 1))}>
              {step === 0 ? 'Cancel' : 'Back'}
            </Button>
            {step < steps.length - 1 ? (
              <Button variant="primary" onClick={() => void next()} busy={check.isPending}>
                Continue
              </Button>
            ) : (
              <Button variant="primary" onClick={() => save.mutate()} busy={save.isPending}>
                {project ? 'Save project' : 'Create project'}
              </Button>
            )}
          </div>
        </Card>
      </div>
    </>
  )
}

/* ---------- detail ---------- */

export function ProjectDetailPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const user = useUser()
  const qc = useQueryClient()
  const toast = useToast()
  const q = useQuery({ queryKey: ['project', id], queryFn: () => api<Project>('GET', `/projects/${id}`), refetchInterval: (query) => (query.state.data?.active_scan ? 2000 : 10000) })
  const scans = useQuery({ queryKey: ['scans', id], queryFn: () => api<Page<Scan>>('GET', `/scans?project_id=${id}&limit=8`), refetchInterval: 5000 })
  const events = useQuery({ queryKey: ['events', id], queryFn: () => api<Page<WatchEvent>>('GET', `/events?project_id=${id}&limit=10`), refetchInterval: 10000 })
  const start = useMutation({
    mutationFn: () => api('POST', `/projects/${id}/scans`),
    onSuccess: () => {
      toast('success', 'Scan queued. Progress appears below.')
      void qc.invalidateQueries({ queryKey: ['project', id] })
      void qc.invalidateQueries({ queryKey: ['scans', id] })
    },
    onError: (e) => toast('error', e.message),
  })
  const navigate = useNavigate()
  const [deleting, setDeleting] = useState(false)
  const [confirmName, setConfirmName] = useState('')
  const remove = useMutation({
    mutationFn: () => api('DELETE', `/projects/${id}`, { confirm_name: confirmName }),
    onSuccess: () => {
      toast('success', 'Project deleted.')
      void qc.invalidateQueries()
      void navigate({ to: '/projects' })
    },
    onError: (e) => toast('error', e.message),
  })
  // When a scan ends, refresh the lists it changed right away instead of waiting for their next poll.
  const wasScanning = useRef(false)
  const scanning = Boolean(q.data?.active_scan)
  useEffect(() => {
    if (wasScanning.current && !scanning) {
      void qc.invalidateQueries({ queryKey: ['scans', id] })
      void qc.invalidateQueries({ queryKey: ['events', id] })
    }
    wasScanning.current = scanning
  }, [scanning, id, qc])
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const p = q.data
  const now = Date.now()
  if (!p) {
    return (
      <>
        <PageHeader title="Project" />
        <Card>
          <Skeleton className="h-32 w-full" />
        </Card>
      </>
    )
  }
  const domainTargets = p.targets.filter((t) => t.type === 'root_domain' || t.type === 'subdomain').length
  return (
    <>
      <PageHeader
        title={p.name}
        description={p.description || 'No description.'}
        actions={
          canOperate(user.role) && (
            <>
              <Link to="/projects/$id/edit" params={{ id }} className="inline-flex min-h-10 items-center gap-2 rounded-md border border-border-strong bg-surface px-4 text-sm font-medium hover:bg-raised">
                <Pencil aria-hidden className="size-4" />
                Edit
              </Link>
              {user.role === 'admin' && (
                <Button icon={Trash2} onClick={() => { setConfirmName(''); setDeleting(true) }}>Delete</Button>
              )}
              <Button variant="primary" icon={Play} busy={start.isPending} disabled={Boolean(p.active_scan) || p.status === 'archived'} onClick={() => start.mutate()}>
                {p.active_scan ? 'Scan in progress' : 'Start scan'}
              </Button>
            </>
          )
        }
      />
      <div className="flex flex-col gap-6">
        {!canOperate(user.role) && <Alert tone="info" title="Your role is read-only">Starting scans and editing this project need the operator or administrator role.</Alert>}
        {p.status !== 'active' && <Alert tone="warning" title={`This project is ${p.status}`}>Scheduled scans do not run. Edit the project to reactivate it.</Alert>}
        {domainTargets === 0 && <Alert tone="warning" title="This project has no domain targets">Subdomain and DNS discovery need at least one domain. A scan would fail.</Alert>}

        <Card title="Scan activity" description="Progress of the current scan, when the last one ran and when the next one starts">
          <div className="flex flex-col gap-5">
            {p.active_scan ? (
              <ScanProgress scan={p.active_scan} now={now} />
            ) : (
              <p className="text-[0.8125rem] text-muted">{p.last_scan ? 'No scan is running right now.' : 'This project has not been scanned yet.'}</p>
            )}
            <div className="grid gap-5 border-t border-border pt-4 sm:grid-cols-3">
              <div>
                <p className="text-[0.8125rem] text-muted">Last scan</p>
                {p.last_scan ? (
                  <p className="mt-1">
                    <Link to="/scans/$id" params={{ id: p.last_scan.id }} className={linkCls}>
                      <span className="num font-mono">{utc(p.last_scan.finished_at)} UTC</span>
                    </Link>
                    <span className="mt-1 flex flex-wrap items-center gap-2 text-[0.8125rem] text-muted">
                      <StatusBadge status={p.last_scan.state} /> took {elapsed(p.last_scan.started_at, p.last_scan.finished_at, now)}
                    </span>
                  </p>
                ) : (
                  <p className="mt-1 font-medium">Never</p>
                )}
              </div>
              <div>
                <p className="text-[0.8125rem] text-muted">Next scan</p>
                <p className="mt-1 font-medium">{p.next_scan_at ? <><span className="num font-mono">{utc(p.next_scan_at)} UTC</span> <span className="text-[0.8125rem] font-normal text-muted">({fromNow(p.next_scan_at, now)})</span></> : p.scan_interval_seconds ? 'Not scheduled while paused' : 'Manual only'}</p>
              </div>
              <div>
                <p className="text-[0.8125rem] text-muted">Schedule</p>
                <p className="mt-1 font-medium">{interval(p.scan_interval_seconds)}</p>
              </div>
            </div>
          </div>
        </Card>

        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {[
            { label: 'Hostnames', value: (p.counts.subdomain ?? 0) + (p.counts.root_domain ?? 0), hint: `${p.counts.verified_subdomains ?? 0} subdomains verified by DNS`, search: `project_id=${id}&type=subdomain` },
            { label: 'DNS records', value: p.counts.dns_record ?? 0, hint: 'Currently active', search: `project_id=${id}&type=dns_record` },
            { label: 'IP addresses', value: p.counts.ip_address ?? 0, hint: 'Resolved from hostnames', search: `project_id=${id}&type=ip_address&scope=all` },
            { label: 'Inactive assets', value: p.counts.inactive ?? 0, hint: 'Kept for history', search: `project_id=${id}&status=inactive&scope=all&type=` },
          ].map((s) => (
            <li key={s.label}>
              <Stat label={s.label} value={s.value} hint={s.hint}>
                <a href={`/assets?${s.search}`} className={cx(linkCls, 'mt-2 inline-block text-[0.8125rem]')}>
                  View<span className="sr-only"> {s.label.toLowerCase()}</span>
                </a>
              </Stat>
            </li>
          ))}
        </ul>

        <div className="grid items-start gap-6 xl:grid-cols-2">
          <Card title="Scope" flush>
            <TableRegion label="Targets and exclusions">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Target</th>
                    <th scope="col" className={th}>Type</th>
                    <th scope="col" className={th}>Covers</th>
                  </tr>
                </thead>
                <tbody>
                  {p.targets.map((t) => (
                    <tr key={t.type + t.value}>
                      <td className={td + ' font-mono'}>{t.value}</td>
                      <td className={td}>{assetTypeLabels[t.type] ?? t.type}</td>
                      <td className={td + ' text-muted'}>{t.type === 'root_domain' || (t.type === 'subdomain' && t.include_subdomains) ? 'The name and everything beneath it' : t.type === 'subdomain' ? 'This name only' : 'Scope only (no IP discovery yet)'}</td>
                    </tr>
                  ))}
                  {p.exclusions.map((e) => (
                    <tr key={'x' + e}>
                      <td className={td + ' font-mono'}>{e}</td>
                      <td className={td}><StatusBadge status="excluded" /></td>
                      <td className={td + ' text-muted'}>{e.includes('*') ? 'Every name matching this pattern: never resolved, scanned or reported' : 'Never resolved, scanned or reported'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
            <div className="border-t border-border px-4 py-3 text-[0.8125rem] text-muted">
              {p.max_intrusiveness === 0 ? 'Passive only: nothing is sent to the targets.' : p.max_intrusiveness === 1 ? 'Passive sources and DNS resolution are permitted.' : p.max_intrusiveness === 2 ? 'Passive sources, DNS resolution, HTTP probing and port scanning are permitted.' : 'Passive sources, DNS resolution, HTTP probing, port scanning and vulnerability checks are permitted.'} Enabled tools:{' '}
              {Object.entries(p.tools).filter(([, on]) => on).map(([tid]) => tid).join(', ') || 'none'}.
            </div>
          </Card>

          <Card title="Recent scans" flush actions={<a href={`/scans?project_id=${id}`} className={cx(linkCls, 'text-[0.8125rem]')}>All scans<span className="sr-only"> of this project</span></a>}>
            {scans.isPending ? (
              <div className="p-4"><Skeleton className="h-5 w-full" /></div>
            ) : scans.error ? (
              <ErrorState error={scans.error} />
            ) : scans.data.items.length === 0 ? (
              <EmptyState icon={Play} title="No scans yet">{p.scan_interval_seconds ? 'The first scan starts within a few seconds of creating the project.' : 'Use “Start scan” to run the first one.'}</EmptyState>
            ) : (
              <TableRegion label="Recent scans">
                <table className="w-full border-collapse">
                  <thead>
                    <tr>
                      <th scope="col" className={th}>Started (UTC)</th>
                      <th scope="col" className={th}>State</th>
                      <th scope="col" className={th}>Took</th>
                      <th scope="col" className={th}>Changes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.data.items.map((s) => (
                      <tr key={s.id}>
                        <td className={td + ' num font-mono'}>
                          <Link to="/scans/$id" params={{ id: s.id }} className={linkCls}>{utc(s.started_at ?? s.created_at)}</Link>
                          <span className="block text-[0.75rem] text-muted">{s.trigger}{s.is_baseline ? ' · first scan' : ''}</span>
                        </td>
                        <td className={td}><StatusBadge status={s.state} /></td>
                        <td className={td + ' num font-mono text-muted'}>{elapsed(s.started_at, s.finished_at, now)}</td>
                        <td className={td + ' num font-mono text-muted'}>{Object.entries(s.stats.events ?? {}).filter(([k]) => !k.startsWith('SCAN_') && k !== 'ASSET_VERIFIED').reduce((a, [, v]) => a + v, 0)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            )}
          </Card>
        </div>

        <ProjectVulnReport projectId={id} scanning={scanning} />
        <Dialog
          open={deleting}
          onClose={() => setDeleting(false)}
          title={`Delete ${q.data?.name ?? 'project'}?`}
          footer={
            <>
              <Button onClick={() => setDeleting(false)}>Cancel</Button>
              <Button variant="primary" icon={Trash2} busy={remove.isPending} disabled={confirmName.trim() !== (q.data?.name ?? '')} onClick={() => remove.mutate()}>Delete project</Button>
            </>
          }
        >
          <div className="flex flex-col gap-4">
            <Alert tone="warning" title="This cannot be undone">
              The project and everything recorded for it are removed: targets and exclusions, all assets and DNS records, scans, events, vulnerability findings, and notification channels that belong only to this project.
              {q.data?.active_scan ? ' A scan is running: cancel it first.' : ''}
            </Alert>
            <TextField label={`Type the project name to confirm: ${q.data?.name ?? ''}`} value={confirmName} onChange={(e) => setConfirmName(e.target.value)} autoComplete="off" />
          </div>
        </Dialog>
        <Card title="Recent changes" flush actions={<a href={`/events?project_id=${id}`} className={cx(linkCls, 'text-[0.8125rem]')}>All events<span className="sr-only"> of this project</span></a>}>
          {events.isPending ? (
            <div className="p-4"><Skeleton className="h-5 w-full" /></div>
          ) : events.error ? (
            <ErrorState error={events.error} />
          ) : events.data.items.length === 0 ? (
            <EmptyState icon={FolderKanban} title="No events yet">Events appear after the first scan.</EmptyState>
          ) : (
            <TableRegion label="Recent changes">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Time (UTC)</th>
                    <th scope="col" className={th}>Event</th>
                    <th scope="col" className={th}>Severity</th>
                    <th scope="col" className={th}>What happened</th>
                  </tr>
                </thead>
                <tbody>
                  {events.data.items.map((e) => (
                    <tr key={e.id}>
                      <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(e.occurred_at)}</td>
                      <td className={td + ' whitespace-nowrap'}>{eventLabels[e.type] ?? e.type}{e.baseline && <span className="ml-2"><Tag>baseline</Tag></span>}</td>
                      <td className={td}><SeverityBadge severity={e.severity} /></td>
                      <td className={td}>{e.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          )}
        </Card>
      </div>
    </>
  )
}
