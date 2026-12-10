import { useQuery } from '@tanstack/react-query'
import { Camera } from 'lucide-react'
import { useState } from 'react'
import { FilterBar, FilterSearch, FilterSelect, Pagination } from '../components/filters'
import { Button, Card, Dialog, EmptyState, ErrorState, PageHeader, Skeleton, StatusBadge } from '../components/ui'
import { api, type Page, type Project, type Screenshot } from '../lib/api'
import { relative, utc } from '../lib/format'

/** Address of a host's picture. `stamp` changes when a new picture is taken, so the browser reloads it. */
export const screenshotSrc = (assetId: string, stamp?: string | null) => `/api/v1/assets/${assetId}/screenshot${stamp ? `?t=${encodeURIComponent(stamp)}` : ''}`

/** The picture of one host's web page, as shown in the host's details. */
export function ScreenshotFigure({ assetId, host, takenAt, url }: { assetId: string; host: string; takenAt: string | null; url: string }) {
  return (
    <figure className="flex flex-col gap-2">
      <a href={screenshotSrc(assetId, takenAt)} target="_blank" rel="noreferrer noopener" className="block overflow-hidden rounded-md border border-border bg-bg">
        <img src={screenshotSrc(assetId, takenAt)} alt={`Screenshot of the web page at ${host}`} loading="lazy" className="block h-auto w-full" />
        <span className="sr-only"> (opens the full picture in a new tab)</span>
      </a>
      <figcaption className="text-[0.75rem] text-muted">
        <span className="font-mono break-all">{url}</span> · taken {takenAt ? `${utc(takenAt)} UTC` : 'at an unknown time'}
      </figcaption>
    </figure>
  )
}

const pageSize = 48

export function ScreenshotsPage() {
  const [project, setProject] = useState('')
  const [search, setSearch] = useState('')
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<Screenshot | null>(null)
  const projects = useQuery({ queryKey: ['projects', 'all'], queryFn: () => api<Page<Project>>('GET', '/projects?limit=200') })
  const q = useQuery({
    queryKey: ['screenshots', project, search, offset],
    queryFn: () => {
      const p = new URLSearchParams({ limit: String(pageSize), offset: String(offset) })
      if (project) p.set('project_id', project)
      if (search.trim()) p.set('search', search.trim())
      return api<{ items: Screenshot[]; total: number }>('GET', `/screenshots?${p.toString()}`)
    },
    placeholderData: (prev) => prev,
    refetchInterval: 30_000,
  })
  const total = q.data?.total ?? 0
  return (
    <>
      <PageHeader title="Screenshots" description="A picture of every web page that answered, as a browser first rendered it. Taken during scans in projects that permit active probing." />
      <Card flush>
        <div className="[&>form]:border-b-0">
          <FilterBar
            label="Filter screenshots"
            search={<FilterSearch label="Search screenshots" placeholder="Search by part of a hostname" value={search} onChange={(v) => { setSearch(v); setOffset(0) }} />}
            active={(search.trim() ? 1 : 0) + (project ? 1 : 0)}
            onReset={() => { setSearch(''); setProject(''); setOffset(0) }}
          >
            <FilterSelect label="Project" value={project} onChange={(v) => { setProject(v); setOffset(0) }} options={[{ value: '', label: 'All projects', short: 'All' }, ...(projects.data?.items.map((p) => ({ value: p.id, label: p.name })) ?? [])]} />
          </FilterBar>
        </div>
      </Card>
      <div className="mt-6">
        {q.isPending ? (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">{Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-56" />)}</div>
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : q.data.items.length === 0 ? (
          <Card>
            <EmptyState icon={Camera} title={search || project ? 'No screenshot matches' : 'No screenshots yet'}>
              {search || project
                ? 'Change the search or the project.'
                : 'Screenshots are taken during a scan, for hosts that answer HTTP. The project must permit active probing and have Screenshots ticked, and the Tools page must show the screenshot service as installed.'}
            </EmptyState>
          </Card>
        ) : (
          <>
            <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              {q.data.items.map((s) => (
                <li key={s.asset_id}>
                  <button type="button" onClick={() => setOpen(s)} className="group flex w-full flex-col overflow-hidden rounded-lg border border-border bg-surface text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent" aria-label={`Open the screenshot of ${s.host}`}>
                    <span className="block aspect-[16/10] w-full overflow-hidden border-b border-border bg-bg">
                      <img src={screenshotSrc(s.asset_id, s.taken_at)} alt="" loading="lazy" className="block h-full w-full object-cover object-top transition-transform group-hover:scale-[1.02] motion-reduce:transition-none" />
                    </span>
                    <span className="flex flex-col gap-1 px-3 py-2">
                      <span className="font-mono text-[0.8125rem] font-medium break-all">{s.host}</span>
                      <span className="flex flex-wrap items-center gap-x-2 text-[0.75rem] text-muted">
                        {s.http_status > 0 && <span className="num font-mono">HTTP {s.http_status}</span>}
                        {s.http_title && <span className="truncate">{s.http_title}</span>}
                      </span>
                      <span className="text-[0.75rem] text-muted">{s.project_name} · {relative(s.taken_at)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="mt-2 -mx-4">
              <Pagination page={Math.floor(offset / pageSize) + 1} pageSize={pageSize} total={total} shown={q.data.items.length} noun="screenshots" busy={q.isPlaceholderData} onPage={(p) => setOffset((p - 1) * pageSize)} />
            </div>
          </>
        )}
      </div>
      <Dialog open={!!open} onClose={() => setOpen(null)} title={open ? open.host : ''} footer={<Button onClick={() => setOpen(null)}>Close</Button>}>
        {open && (
          <div className="flex flex-col gap-3">
            <ScreenshotFigure assetId={open.asset_id} host={open.host} takenAt={open.taken_at} url={open.url} />
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem]">
              <span className="text-muted">{open.project_name}</span>
              {open.http_status > 0 && <span className="num font-mono">HTTP {open.http_status}</span>}
              {open.http_title && <span>{open.http_title}</span>}
              {open.status === 'inactive' && <StatusBadge status="inactive" />}
            </p>
            <p className="text-[0.75rem] text-muted">The picture shows what the page looked like when it was taken. Open the host under Assets for its DNS records, ports and findings.</p>
          </div>
        )}
      </Dialog>
    </>
  )
}
