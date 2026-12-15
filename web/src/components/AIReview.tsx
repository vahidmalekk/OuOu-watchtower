import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Sparkles } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, ApiError, type AIReview, type AIReviewList } from '../lib/api'
import { utc } from '../lib/format'
import { useUser } from '../lib/session'
import { AIText } from './AIText'
import { Button, StatusBadge, cx } from './ui'

type Kind = AIReview['kind']
const waiting = (state: string | undefined) => state === 'PENDING' || state === 'RUNNING'

const verdicts: Record<string, { label: string; cls: string }> = {
  likely_real: { label: 'AI: likely real', cls: 'text-warning' },
  likely_false_positive: { label: 'AI: likely a false positive', cls: 'text-muted' },
  needs_manual_check: { label: 'AI: check by hand', cls: 'text-link' },
  attention: { label: 'AI: deserves attention', cls: 'text-warning' },
  nothing_notable: { label: 'AI: nothing notable', cls: 'text-success' },
}
const providers: Record<string, string> = { claude: 'Claude', openrouter: 'OpenRouter', ollama: 'Ollama', venice: 'Venice AI', deepseek: 'DeepSeek' }

/**
 * Which findings and hosts have an AI opinion, and whether a new one can be asked for. AI is
 * optional: when no provider is connected `available` is false and the pages offer nothing.
 */
export function useAIReviews() {
  return useQuery({
    queryKey: ['ai-reviews'],
    queryFn: () => api<AIReviewList>('GET', '/ai/reviews'),
    staleTime: 10_000,
    refetchInterval: (query) => (query.state.data?.items.some((i) => waiting(i.state)) ? 2000 : 60_000),
  })
}

function useEntry(kind: Kind, subjectId: string) {
  const list = useAIReviews()
  return { available: list.data?.available ?? false, entry: list.data?.items.find((i) => i.kind === kind && i.subject_id === subjectId) }
}

/** The one-word verdict of an existing opinion, for list rows. Shows nothing when there is none. */
export function AIVerdictBadge({ kind, subjectId, className }: { kind: Kind; subjectId: string; className?: string }) {
  const { entry } = useEntry(kind, subjectId)
  if (!entry || entry.state !== 'DONE') return null
  const v = verdicts[entry.verdict]
  if (!v) return null
  return (
    <span className={cx('inline-flex items-center gap-1 text-[0.75rem] font-medium whitespace-nowrap', v.cls, className)}>
      <Sparkles aria-hidden className="size-3 shrink-0" />{v.label}
    </span>
  )
}

/**
 * The AI opinion on one finding or one host's service scan: a button to ask for it, and the
 * opinion once it exists. Renders nothing when AI is not connected and nothing was checked before.
 */
export function AIReviewPanel({ kind, subjectId, title, className }: { kind: Kind; subjectId: string; title?: string; className?: string }) {
  const qc = useQueryClient()
  const canAsk = useUser().role !== 'viewer'
  const { available, entry } = useEntry(kind, subjectId)
  const [open, setOpen] = useState(false)
  const key = ['ai-review', kind, subjectId]
  const pending = waiting(entry?.state)
  const detail = useQuery({
    queryKey: key,
    queryFn: () => api<AIReview>('GET', `/ai/reviews/${kind}/${subjectId}`),
    enabled: !!entry && (open || pending),
    refetchInterval: (query) => (waiting(query.state.data?.state) ? 1000 : false),
  })
  const ask = useMutation({
    mutationFn: () => api<AIReview>('POST', `/ai/reviews/${kind}/${subjectId}`),
    onSuccess: (r) => {
      qc.setQueryData(key, r)
      setOpen(true)
      void qc.invalidateQueries({ queryKey: ['ai-reviews'] })
    },
  })
  // When the worker finishes, the list's badge has to follow.
  const state = detail.data?.state
  useEffect(() => {
    if (state === 'DONE' || state === 'FAILED') void qc.invalidateQueries({ queryKey: ['ai-reviews'] })
  }, [state, qc])

  if (!entry && !(available && canAsk)) return null
  const r = detail.data
  const showing = (open || pending) && !!entry
  const busy = ask.isPending || pending || waiting(r?.state)
  const what = kind === 'finding' ? 'finding' : 'service scan'
  return (
    <div className={cx('rounded-md border border-border bg-bg p-3 text-[0.8125rem] text-text', className)}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="inline-flex items-center gap-1.5 font-medium"><Sparkles aria-hidden className="size-3.5 text-accent" />{title ?? 'AI opinion'}</span>
        {entry?.state === 'DONE' && <AIVerdictBadge kind={kind} subjectId={subjectId} />}
        <span className="ml-auto flex flex-wrap items-center gap-2">
          {entry && !pending && <Button size="sm" onClick={() => setOpen(!open)} aria-expanded={showing}>{showing ? 'Hide' : 'Show'}</Button>}
          {available && canAsk && <Button size="sm" busy={ask.isPending} disabled={busy} onClick={() => ask.mutate()} aria-label={entry ? `Check this ${what} with AI again` : `Check this ${what} with AI`}>{entry ? 'Check again' : 'Check with AI'}</Button>}
        </span>
      </div>
      {!entry && <p className="mt-1.5 text-muted">{kind === 'finding' ? 'Asks the connected AI model whether this finding looks real, what it means and how to confirm and fix it. The details of the finding and of this host are sent to the model.' : 'Asks the connected AI model to explain in plain words what Nmap found on this host and what deserves attention. The scan output of this host is sent to the model.'}</p>}
      {ask.error && <p role="alert" className="mt-1.5 text-critical">{ask.error instanceof ApiError ? ask.error.message : 'The check could not be started.'}</p>}
      {showing && (
        <div className="mt-2.5 border-t border-border pt-2.5" role="status">
          {!r || waiting(r.state) ? (
            <StatusBadge status="RUNNING" label="The AI model is reading it…" />
          ) : r.state === 'FAILED' ? (
            <div className="flex flex-col gap-1">
              <StatusBadge status="failure" label="No opinion" />
              <p className="text-critical">{r.error || 'The check could not be completed.'}</p>
            </div>
          ) : (
            <>
              <AIText text={r.content} className="leading-relaxed" />
              <p className="mt-2.5 text-[0.75rem] text-subtle">
                Opinion of {providers[r.provider] ?? r.provider} ({r.model}){r.finished_at ? `, ${utc(r.finished_at)} UTC` : ''}. It can be wrong{kind === 'finding' ? ', and it was formed without the page the scanner saw' : ''}. It changes nothing: the decision is yours.
              </p>
            </>
          )}
        </div>
      )}
    </div>
  )
}
