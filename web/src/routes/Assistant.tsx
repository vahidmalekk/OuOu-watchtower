import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { MessagesSquare, Plus, SendHorizontal, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { AIText } from '../components/AIText'
import { Alert, Button, Card, Dialog, EmptyState, ErrorState, PageHeader, SelectField, Skeleton, StatusBadge, cx, useToast } from '../components/ui'
import { api, type AIChatStatus, type AIConversation, type AIMessage, type Page, type Project } from '../lib/api'
import { relative } from '../lib/format'
import { useUser } from '../lib/session'

const waiting = (m: AIMessage) => m.state === 'PENDING' || m.state === 'RUNNING'

const starters = ['What should I fix first?', 'Which hosts have unusual open ports?', 'What changed recently?', 'Summarize this project for a manager.']
const startersAll = ['What should I fix first over all projects?', 'Which project has the most serious findings?', 'What changed recently, and where?', 'Summarize all projects for a manager.']

/** What the project choice sends for a conversation about every project. */
const ALL = 'all'

function Bubble({ m }: { m: AIMessage }) {
  // A long wait is normal for a large project; say that the answer is still coming.
  const [, tick] = useState(0)
  const pending = waiting(m)
  useEffect(() => {
    if (!pending) return
    const t = setInterval(() => tick((n) => n + 1), 5000)
    return () => clearInterval(t)
  }, [pending])
  if (m.role === 'user') {
    return (
      <li className="flex justify-end">
        <div className="max-w-[85%] rounded-lg rounded-br-sm border border-border-strong bg-raised px-3.5 py-2.5 text-sm whitespace-pre-wrap break-words text-text">
          <span className="sr-only">You: </span>{m.content}
        </div>
      </li>
    )
  }
  const slow = pending && Date.now() - Date.parse(m.created_at) > 45_000
  return (
    <li className="flex justify-start">
      <div className="max-w-[92%] rounded-lg rounded-bl-sm border border-border bg-surface px-3.5 py-2.5 text-sm leading-relaxed text-text">
        <span className="sr-only">Assistant: </span>
        {pending ? (
          <div className="flex flex-col gap-1">
            <StatusBadge status="RUNNING" label="Reading the project and writing an answer…" />
            {slow && <p className="text-[0.8125rem] text-muted">This is taking longer than usual. Answers are written by a worker: if nothing arrives, check on the Workers page that one is running.</p>}
          </div>
        ) : m.state === 'FAILED' ? (
          <div className="flex flex-col gap-1">
            <StatusBadge status="failure" label="No answer" />
            <p className="text-[0.8125rem] text-critical">{m.error || 'The question could not be answered.'}</p>
          </div>
        ) : (
          <AIText text={m.content} />
        )}
      </div>
    </li>
  )
}

/* ---------- one conversation ---------- */

function Conversation({ id, status }: { id: string; status: AIChatStatus }) {
  const qc = useQueryClient()
  const [draft, setDraft] = useState('')
  const end = useRef<HTMLDivElement>(null)
  const box = useRef<HTMLTextAreaElement>(null)
  const q = useQuery({
    queryKey: ['ai-conversation', id],
    queryFn: () => api<{ conversation: AIConversation; messages: AIMessage[] }>('GET', `/ai/conversations/${id}`),
    // While a worker writes the answer, ask again every second.
    refetchInterval: (query) => (query.state.data?.messages.some(waiting) ? 1000 : false),
  })
  const ask = useMutation({
    mutationFn: (content: string) => api<{ question: AIMessage; answer: AIMessage }>('POST', `/ai/conversations/${id}/messages`, { content }),
    onSuccess: (res) => {
      setDraft('')
      qc.setQueryData<{ conversation: AIConversation; messages: AIMessage[] }>(['ai-conversation', id], (old) => (old ? { ...old, messages: [...old.messages, res.question, res.answer] } : old))
      void qc.invalidateQueries({ queryKey: ['ai-conversations'] })
    },
  })
  const messages = q.data?.messages ?? []
  const busy = ask.isPending || messages.some(waiting)
  const count = messages.length
  const lastState = messages[count - 1]?.state
  useEffect(() => {
    end.current?.scrollIntoView({ block: 'end' })
  }, [count, lastState])
  useEffect(() => {
    ask.reset()
    setDraft('')
    box.current?.focus()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id])

  const send = (text: string) => {
    const content = text.trim()
    if (!content || busy || !status.available) return
    ask.mutate(content)
  }
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault()
      send(draft)
    }
  }
  if (q.isPending) return <div className="p-4"><Skeleton className="h-40 w-full" /></div>
  if (q.error) return <div className="p-4"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>
  const over = draft.length > status.max_question
  const allProjects = q.data.conversation.all_projects
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b border-border px-4 py-3">
        <h2 className="text-sm font-semibold text-text">{q.data.conversation.title || 'New conversation'}</h2>
        {q.data.conversation.project_id ? (
          <p className="mt-0.5 text-[0.8125rem] text-muted">About the project <Link to="/projects/$id" params={{ id: q.data.conversation.project_id }} className="font-medium text-link underline underline-offset-2">{q.data.conversation.project_name}</Link></p>
        ) : (
          <p className="mt-0.5 text-[0.8125rem] text-muted">About <span className="font-medium text-text">all projects</span> together. For more detail on one project, start a conversation about that project.</p>
        )}
      </div>
      <div className="min-h-64 flex-1 overflow-y-auto px-4 py-4" tabIndex={0} aria-label="Conversation">
        {count === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-4 py-8 text-center">
            <p className="max-w-md text-sm text-muted">
              {allProjects
                ? 'Ask anything across all projects: which one needs attention first, their hosts, open ports, services, findings and recent changes. The assistant reads the scan results; it cannot start scans or change anything.'
                : 'Ask anything about this project’s hosts, open ports, services, findings, recent changes and scans. The assistant reads the scan results; it cannot start scans or change anything.'}
            </p>
            <div className="flex max-w-xl flex-wrap justify-center gap-2">
              {(allProjects ? startersAll : starters).map((s) => (
                <Button key={s} size="sm" disabled={busy || !status.available} onClick={() => send(s)}>{s}</Button>
              ))}
            </div>
          </div>
        ) : (
          <ol role="log" aria-live="polite" aria-label="Messages" className="flex flex-col gap-3">
            {messages.map((m) => <Bubble key={m.id} m={m} />)}
          </ol>
        )}
        <div ref={end} />
      </div>
      <form onSubmit={(e) => { e.preventDefault(); send(draft) }} className="border-t border-border p-3">
        {ask.error && <p role="alert" className="mb-2 text-[0.8125rem] text-critical">{ask.error.message}</p>}
        <div className="flex items-end gap-2">
          <label htmlFor="assistant-question" className="sr-only">Your question</label>
          <textarea
            id="assistant-question"
            ref={box}
            rows={2}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={onKey}
            disabled={!status.available}
            placeholder={!status.available ? 'The assistant is not available' : allProjects ? 'Ask about all projects…' : 'Ask about this project…'}
            aria-invalid={over || undefined}
            aria-describedby="assistant-hint"
            className="max-h-48 min-h-11 w-full flex-1 resize-y rounded-md border border-border-strong bg-bg px-3 py-2 text-sm leading-relaxed text-text placeholder:text-subtle aria-[invalid=true]:border-critical disabled:opacity-60"
          />
          <Button variant="primary" type="submit" icon={SendHorizontal} busy={ask.isPending} disabled={busy || over || !draft.trim() || !status.available}>Send</Button>
        </div>
        <p id="assistant-hint" className={cx('mt-1.5 text-[0.75rem]', over ? 'text-critical' : 'text-subtle')}>
          {over ? `The question is ${draft.length - status.max_question} characters too long.` : 'Enter sends, Shift+Enter starts a new line. Answers can be wrong: check important facts on the Assets and Vulnerabilities pages.'}
        </p>
      </form>
    </div>
  )
}

/* ---------- the page ---------- */

export function AssistantPage() {
  const qc = useQueryClient()
  const toast = useToast()
  const navigate = useNavigate()
  const user = useUser()
  const { id } = useParams({ strict: false }) as { id?: string }
  const status = useQuery({ queryKey: ['ai-chat-status'], queryFn: () => api<AIChatStatus>('GET', '/ai/chat'), staleTime: 15_000 })
  const list = useQuery({ queryKey: ['ai-conversations'], queryFn: () => api<{ items: AIConversation[] }>('GET', '/ai/conversations') })
  const projects = useQuery({ queryKey: ['projects'], queryFn: () => api<Page<Project>>('GET', '/projects'), staleTime: 30_000 })
  const [projectId, setProjectId] = useState('')
  const [removing, setRemoving] = useState<AIConversation | null>(null)
  const chosen = projectId || projects.data?.items[0]?.id || ''

  const create = useMutation({
    mutationFn: () => api<AIConversation>('POST', '/ai/conversations', { project_id: chosen }),
    onSuccess: (c) => {
      void qc.invalidateQueries({ queryKey: ['ai-conversations'] })
      void navigate({ to: '/assistant/$id', params: { id: c.id } })
    },
    onError: (e) => toast('error', e.message),
  })
  const remove = useMutation({
    mutationFn: () => api('DELETE', `/ai/conversations/${removing!.id}`),
    onSuccess: () => {
      const gone = removing!.id
      setRemoving(null)
      qc.removeQueries({ queryKey: ['ai-conversation', gone] })
      void qc.invalidateQueries({ queryKey: ['ai-conversations'] })
      if (gone === id) void navigate({ to: '/assistant' })
    },
    onError: (e) => toast('error', e.message),
  })

  const header = <PageHeader title="Assistant" description="Ask questions about one project, or about all projects together, in plain language. An AI model answers from the scan results." />
  const failed = status.error ?? list.error ?? projects.error
  if (failed) return <>{header}<ErrorState error={failed} onRetry={() => { void status.refetch(); void list.refetch(); void projects.refetch() }} /></>
  if (!status.data || !list.data || !projects.data) return <>{header}<Card><Skeleton className="h-64 w-full" /></Card></>

  const st = status.data
  const items = list.data.items
  const allProjects = projects.data.items
  const noProjects = allProjects.length === 0
  return (
    <>
      {header}
      <div className="flex flex-col gap-4">
        {!st.available ? (
          <Alert tone="info" title="The assistant is an optional feature">
            It answers questions about a project with the help of an AI model, and works once an AI provider is connected. Watchtower works fully without it. {st.reason}{' '}
            {user.role === 'admin' && <Link to="/ai-providers" className="font-medium text-link underline underline-offset-2">Open AI Providers</Link>}
          </Alert>
        ) : st.provider!.local ? (
          <Alert tone="info" title={`Answers are written by ${st.provider!.label} (${st.provider!.model})`}>Your questions and a summary of the project&rsquo;s scan results are sent to the Ollama server your administrator configured. They do not go to an outside company.</Alert>
        ) : (
          <Alert tone="info" title={`Answers are written by ${st.provider!.label} (${st.provider!.model})`}>Your questions and a summary of the project&rsquo;s scan results (host names, addresses, open ports, services, findings) are sent to this provider to be answered. Do not use the assistant for projects whose data must not leave your servers.</Alert>
        )}
        <div className="grid gap-4 lg:grid-cols-[19rem_minmax(0,1fr)]">
          <Card flush className="self-start">
            <form onSubmit={(e) => { e.preventDefault(); create.mutate() }} className="flex flex-col gap-3 border-b border-border p-4">
              <SelectField label="Project" value={chosen} disabled={noProjects} onChange={(e) => setProjectId(e.target.value)}>
                {noProjects && <option value="">No projects yet</option>}
                {!noProjects && <option value={ALL}>All projects</option>}
                {allProjects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </SelectField>
              {chosen === ALL && (
                <Alert tone="warning" title="Before you ask about all projects">
                  <ul className="flex list-disc flex-col gap-1.5 pl-4">
                    <li>
                      <span className="font-medium">Less detail per project.</span> All projects share the amount of text one project normally gets, so scan history and finding
                      descriptions are left out and large projects show only part of their hosts. For detail, start a conversation about one project.
                    </li>
                    <li>
                      <span className="font-medium">Data of every project is sent.</span>{' '}
                      {!st.provider
                        ? 'Each question sends host names, addresses, open ports, services and findings of all projects to the AI provider that answers.'
                        : st.provider.local
                          ? 'Each question sends host names, addresses, open ports, services and findings of all projects to your own Ollama server. They do not go to an outside company.'
                          : `Each question sends host names, addresses, open ports, services and findings of all projects to ${st.provider.label}, an outside company. Do not use it if any project's data must not leave your servers.`}
                    </li>
                  </ul>
                </Alert>
              )}
              <Button variant="primary" type="submit" icon={Plus} busy={create.isPending} disabled={noProjects || !chosen}>New conversation</Button>
            </form>
            {items.length === 0 ? (
              <p className="p-4 text-[0.8125rem] text-muted">No conversations yet. Your conversations are private: other users cannot see them.</p>
            ) : (
              <nav aria-label="Your conversations">
                <ul className="flex max-h-[28rem] flex-col overflow-y-auto p-2">
                  {items.map((c) => (
                    <li key={c.id} className={cx('group flex items-center gap-1 rounded-md', c.id === id ? 'bg-raised' : 'hover:bg-raised')}>
                      <Link to="/assistant/$id" params={{ id: c.id }} aria-current={c.id === id ? 'page' : undefined} className="min-w-0 flex-1 rounded-md px-2.5 py-2">
                        <span className="block truncate text-[0.8125rem] font-medium text-text">{c.title || 'New conversation'}</span>
                        <span className="block truncate text-[0.75rem] text-muted">{c.all_projects ? 'All projects' : c.project_name} · {relative(c.updated_at)}</span>
                      </Link>
                      <button type="button" onClick={() => setRemoving(c)} aria-label={`Delete conversation: ${c.title || 'New conversation'}`} className="mr-1 grid size-8 shrink-0 place-items-center rounded-md text-muted hover:bg-bg hover:text-critical">
                        <Trash2 aria-hidden className="size-4" />
                      </button>
                    </li>
                  ))}
                </ul>
              </nav>
            )}
          </Card>
          <Card flush className="flex min-h-[32rem] flex-col lg:h-[calc(100dvh-19rem)]">
            {id ? (
              <Conversation key={id} id={id} status={st} />
            ) : (
              <div className="grid flex-1 place-items-center p-6">
                <EmptyState icon={MessagesSquare} title={noProjects ? 'Create a project first' : 'Start a conversation'}>
                  {noProjects ? 'The assistant answers questions about a project’s scan results.' : 'Choose a project, or “All projects”, and click “New conversation”, or open an earlier conversation.'}
                </EmptyState>
              </div>
            )}
          </Card>
        </div>
      </div>
      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title="Delete this conversation?" footer={<><Button onClick={() => setRemoving(null)}>Cancel</Button><Button variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete</Button></>}>
        <p>&ldquo;{removing?.title || 'New conversation'}&rdquo; and its messages are deleted. This cannot be undone.</p>
      </Dialog>
    </>
  )
}
