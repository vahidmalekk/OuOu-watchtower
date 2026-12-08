import { useInfiniteQuery } from '@tanstack/react-query'
import { ScrollText } from 'lucide-react'
import { useState } from 'react'
import { Button, Card, DataList, Dialog, EmptyState, ErrorState, PageHeader, Skeleton, StatusBadge, TableRegion, td, th } from '../components/ui'
import { api, type AuditEntry } from '../lib/api'
import { utc } from '../lib/format'

type Page = { items: AuditEntry[]; next_cursor: string | null }

export function AuditLogsPage() {
  const [selected, setSelected] = useState<AuditEntry | null>(null)
  const q = useInfiniteQuery({
    queryKey: ['audit', 'list'],
    initialPageParam: '',
    queryFn: ({ pageParam }) => api<Page>('GET', `/audit-logs?limit=50${pageParam ? `&before=${encodeURIComponent(pageParam)}` : ''}`),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  })
  const rows = q.data?.pages.flatMap((p) => p.items) ?? []
  return (
    <>
      <PageHeader title="Audit Logs" description="Append-only record of sign-ins, account changes and denied actions. Newest first." actions={<Button size="sm" onClick={() => void q.refetch()} busy={q.isRefetching && !q.isFetchingNextPage}>Refresh</Button>} />
      <Card flush>
        {q.isPending ? (
          <div className="flex flex-col gap-2.5 p-4" role="status" aria-label="Loading audit log">
            {Array.from({ length: 8 }, (_, i) => (
              <Skeleton key={i} className="h-5 w-full" />
            ))}
          </div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState icon={ScrollText} title="No audit entries yet">Entries appear here as people sign in and change settings.</EmptyState>
        ) : (
          <>
            <TableRegion label="Audit log entries">
              <table className="w-full border-collapse">
                <caption className="sr-only">Audit log entries, newest first</caption>
                <thead>
                  <tr>
                    <th scope="col" className={th}>Time (UTC)</th>
                    <th scope="col" className={th}>Actor</th>
                    <th scope="col" className={th}>Action</th>
                    <th scope="col" className={th}>Object</th>
                    <th scope="col" className={th}>Outcome</th>
                    <th scope="col" className={th}>Address</th>
                    <th scope="col" className={th}>
                      <span className="sr-only">Details</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => (
                    <tr key={a.id} className="hover:bg-raised">
                      <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(a.at)}</td>
                      <td className={td}>
                        {a.actor_label || <span className="text-muted">—</span>}
                        <span className="block text-[0.75rem] text-muted">{a.actor_type}</span>
                      </td>
                      <td className={td + ' font-mono whitespace-nowrap'}>{a.action}</td>
                      <td className={td + ' font-mono text-muted'}>
                        {a.object_type ? (
                          <>
                            {a.object_type}
                            <span className="block max-w-56 truncate text-[0.75rem]" title={a.object_id}>
                              {a.object_id}
                            </span>
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className={td}>
                        <StatusBadge status={a.outcome} />
                      </td>
                      <td className={td + ' num font-mono text-muted'}>{a.ip || '—'}</td>
                      <td className={td + ' text-right'}>
                        <Button size="sm" variant="ghost" onClick={() => setSelected(a)} aria-label={`Details of ${a.action} at ${utc(a.at)} UTC`}>
                          Details
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
            <div className="flex items-center justify-between gap-3 px-4 py-3 text-[0.8125rem] text-muted">
              <p role="status">
                Showing {rows.length} {rows.length === 1 ? 'entry' : 'entries'}
                {q.hasNextPage ? '' : ' — end of log'}
              </p>
              {q.hasNextPage && (
                <Button size="sm" onClick={() => void q.fetchNextPage()} busy={q.isFetchingNextPage}>
                  Load older entries
                </Button>
              )}
            </div>
          </>
        )}
      </Card>
      <Dialog open={selected !== null} onClose={() => setSelected(null)} title="Audit entry" footer={<Button onClick={() => setSelected(null)}>Close</Button>}>
        {selected && (
          <div className="flex flex-col gap-4">
            <DataList
              items={[
                { term: 'Time', value: `${utc(selected.at)} UTC`, mono: true },
                { term: 'Action', value: selected.action, mono: true },
                { term: 'Outcome', value: <StatusBadge status={selected.outcome} /> },
                { term: 'Actor', value: selected.actor_label ? `${selected.actor_label} (${selected.actor_type})` : selected.actor_type },
                { term: 'Object', value: selected.object_type ? `${selected.object_type} ${selected.object_id}` : '—', mono: true },
                { term: 'Address', value: selected.ip || '—', mono: true },
                { term: 'Correlation ID', value: selected.correlation_id || '—', mono: true },
                { term: 'Entry ID', value: selected.id, mono: true },
              ]}
            />
            <div>
              <h3 className="mb-1.5 text-[0.8125rem] font-medium text-muted">Details</h3>
              <pre tabIndex={0} className="max-h-64 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-[0.75rem] text-text">
                {JSON.stringify(selected.details, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Dialog>
    </>
  )
}
