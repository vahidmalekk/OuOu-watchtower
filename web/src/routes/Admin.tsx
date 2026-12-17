import { Link } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, ChevronDown, Cpu, KeyRound, Plus, Send, Users, Wrench } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Alert, Button, Card, CheckField, DataList, Dialog, EmptyState, ErrorState, FormError, PageHeader, SelectField, Skeleton, StatusBadge, TableRegion, Tag, TextAreaField, TextField, td, th, useFocusFirstInvalid, useToast } from '../components/ui'
import { api, ApiError, type Channel, type CredentialProvider, type Delivery, type Page, type Project, type TelegramSubscriber, type Tool, type WorkerInfo, type WorkerSetting } from '../lib/api'
import { bytes, duration, eventLabels, relative, utc } from '../lib/format'
import { useUser } from '../lib/session'

const fieldErrors = (e: unknown) => (e instanceof ApiError ? e.fields : {})
const linkCls = 'font-medium text-link underline underline-offset-2'

/* ---------- tools ---------- */

function ToolCard({ tool, admin }: { tool: Tool; admin: boolean }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [confirm, setConfirm] = useState(false)
  const [showError, setShowError] = useState(false)
  const [open, setOpen] = useState(false)
  // The form starts from the stored settings, and again each time the details are opened (another
  // administrator may have changed them meanwhile).
  const initial = () =>
    Object.fromEntries(tool.options.map((o) => [o.key, o.type === 'bool' ? Boolean(tool.config[o.key]) : o.type === 'list' ? ((tool.config[o.key] as string[]) ?? []).join('\n') : String(tool.config[o.key] ?? '')]))
  const [cfg, setCfg] = useState<Record<string, string | boolean>>(initial)
  const done = () => void qc.invalidateQueries({ queryKey: ['tools'] })
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api('PATCH', `/tools/${tool.id}`, { enabled }),
    onSuccess: (_d, enabled) => {
      toast('success', `${tool.name} ${enabled ? 'enabled' : 'disabled'} for all projects.`)
      setConfirm(false)
      done()
    },
    onError: (e) => toast('error', e.message),
  })
  const save = useMutation({
    mutationFn: () =>
      api('PATCH', `/tools/${tool.id}`, {
        config: Object.fromEntries(tool.options.map((o) => [o.key, o.type === 'bool' ? cfg[o.key] : o.type === 'list' ? String(cfg[o.key]).split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) : Number(cfg[o.key])])),
      }),
    onSuccess: () => {
      toast('success', `${tool.name} settings saved. They apply from the next scan.`)
      done()
    },
  })
  const errs = fieldErrors(save.error)
  useFocusFirstInvalid(save.error, `#tool-${tool.id}`)
  const versions = [...new Set(tool.workers.filter((w) => w.installed).map((w) => w.version))]
  return (
    <Card
      title={tool.name}
      description={<>{tool.module_name} · {['passive', 'active (DNS queries)', 'active (connects to the hosts)', 'active (vulnerability and service checks)'][tool.intrusiveness] ?? 'active'} · {tool.license} licence</>}
      actions={
        <div className="flex items-center gap-3">
          <StatusBadge status={tool.enabled ? 'active' : 'disabled'} label={tool.enabled ? 'Enabled' : 'Disabled'} />
          <Button size="sm" aria-expanded={open} aria-controls={`tool-${tool.id}`} onClick={() => { if (!open) setCfg(initial()); setOpen(!open) }} aria-label={`${open ? 'Hide' : 'Show'} details of ${tool.name}`}>
            Details
            <ChevronDown aria-hidden="true" className={`ml-1 size-4 transition-transform motion-reduce:transition-none ${open ? 'rotate-180' : ''}`} />
          </Button>
          {admin && (
            <Button size="sm" variant={tool.enabled ? 'danger' : 'secondary'} busy={toggle.isPending && !confirm} onClick={() => (tool.enabled ? setConfirm(true) : toggle.mutate(true))} aria-label={`${tool.enabled ? 'Disable' : 'Enable'} ${tool.name}`}>
              {tool.enabled ? 'Disable' : 'Enable'}
            </Button>
          )}
        </div>
      }
    >
      <div id={`tool-${tool.id}`}>
      {!open ? (
        <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
          <p className="min-w-0 flex-1 basis-80 text-[0.8125rem] text-muted">{tool.description}</p>
          <StatusBadge status={tool.health} label={tool.health === 'ok' ? 'Installed' : undefined} />
        </div>
      ) : (
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="flex flex-col gap-4">
          <p className="text-[0.8125rem] text-muted">{tool.description}</p>
          {tool.id === 'nuclei' && (
            <p className="text-[0.8125rem]">
              <Link to="/tools/nuclei" className="font-medium text-link underline underline-offset-2">Nuclei templates: versions, updates, policy and catalogue</Link>
            </p>
          )}
          <DataList
            items={[
              { term: 'Health', value: <><StatusBadge status={tool.health} label={tool.health === 'ok' ? 'Installed' : undefined} /><span className="mt-0.5 block text-muted">{tool.health_text}</span></> },
              tool.any_version ? { term: 'Browser', value: versions.length ? `Chromium ${versions.join(', ')}, in the screenshot service` : 'The screenshot service does not answer', mono: true } : tool.builtin ? { term: 'Version', value: 'Built into Watchtower — nothing to install' } : { term: 'Version', value: versions.length ? versions.map((v) => `v${v}`).join(', ') + (versions.every((v) => v === tool.pinned_version) ? ' (as tested)' : ` — adapter tested with v${tool.pinned_version}`) : `not detected — adapter tested with v${tool.pinned_version}`, mono: true },
              { term: 'Output', value: tool.output_format },
              { term: 'Runs', value: tool.stats ? `${tool.stats.runs} total · ${tool.stats.succeeded} succeeded · ${tool.stats.failed} failed` : 'Never run', mono: true },
              ...(tool.stats ? [
                { term: 'Results', value: `${tool.stats.findings} accepted in total`, mono: true },
                { term: 'Average time', value: duration(tool.stats.avg_seconds), mono: true },
                { term: 'Last run', value: tool.stats.last_run_at ? `${utc(tool.stats.last_run_at)} UTC` : '—', mono: true },
                { term: 'Last success', value: tool.stats.last_success_at ? `${utc(tool.stats.last_success_at)} UTC` : 'never', mono: true },
              ] : []),
              { term: 'Project', value: <a href={tool.homepage} target="_blank" rel="noreferrer noopener" className={linkCls}>{tool.homepage.replace('https://', '')}<span className="sr-only"> (opens in a new tab)</span></a> },
            ]}
          />
          {tool.last_error && (
            <Alert tone="warning" title={`Last failure: ${tool.last_error.state.toLowerCase().replace('_', ' ')}${tool.last_error.at ? ` at ${utc(tool.last_error.at)} UTC` : ''}`}>
              <p>{tool.last_error.error || 'No error message.'}</p>
              {tool.last_error.stderr_tail && <div className="mt-2"><Button size="sm" onClick={() => setShowError(true)}>Show tool output</Button></div>}
            </Alert>
          )}
          {tool.supports_api_keys && (
            <p className="text-[0.8125rem] text-muted">
              Several data sources need API keys to return results. {admin ? <>Manage them under <a href="/credentials" className={linkCls}>API Credentials</a>.</> : 'An administrator manages them under API Credentials.'}
            </p>
          )}
        </div>
        <div>
          {tool.shares_config_with && (
            <p className="mb-4 text-[0.8125rem] text-muted">This tool runs the same program as <span className="font-mono">{tool.shares_config_with}</span> and uses its settings (resolvers, concurrency, rate limit).</p>
          )}
          {tool.options.length === 0 ? null : (
            <form noValidate onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate() }} className="flex flex-col gap-4">
              <h3 className="text-[0.8125rem] font-semibold">Settings</h3>
              {Object.keys(errs).length === 0 && <FormError error={save.error} />}
              {tool.options.map((o) =>
                o.type === 'bool' ? (
                  <CheckField key={o.key} label={o.label} description={o.help} disabled={!admin} checked={Boolean(cfg[o.key])} onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.checked })} />
                ) : o.type === 'list' ? (
                  <div key={o.key} className="flex flex-col gap-2">
                    <TextAreaField label={o.label} hint={o.item === 'label' ? `${o.help} ${String(cfg[o.key]).split(/[\n,]+/).filter((x) => x.trim()).length} of at most ${o.max} words.` : o.help} mono rows={o.item === 'label' ? 8 : 3} disabled={!admin} value={String(cfg[o.key])} onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.value })} error={errs[o.key]} />
                    {o.item === 'label' && admin && (
                      <label className="text-[0.8125rem] text-muted">
                        <span className="mr-2">Or load a text file (one word per line):</span>
                        <input
                          type="file"
                          accept=".txt,text/plain"
                          className="text-[0.8125rem]"
                          aria-label={`Load ${o.label.toLowerCase()} from a text file`}
                          onChange={(e) => {
                            const file = e.target.files?.[0]
                            e.target.value = ''
                            if (!file) return
                            if (file.size > 2_000_000) { toast('error', 'That file is larger than 2 MB. Use a shorter word list.'); return }
                            void file.text().then((text) => {
                              // Comments and blank lines are common in word lists; duplicates are dropped.
                              const words = [...new Set(text.split(/\r?\n/).map((w) => w.trim().toLowerCase()).filter((w) => w && !w.startsWith('#')))]
                              setCfg((c) => ({ ...c, [o.key]: words.join('\n') }))
                              toast('success', `${words.length} words loaded from ${file.name}. Press Save settings to keep them.`)
                            })
                          }}
                        />
                      </label>
                    )}
                  </div>
                ) : (
                  <TextField key={o.key} label={o.label} hint={`${o.help} Between ${o.min ?? 0} and ${o.max}.`} type="number" min={o.min ?? 0} max={o.max} disabled={!admin} value={String(cfg[o.key])} onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.value })} error={errs[o.key]} />
                ),
              )}
              {admin ? (
                <div><Button type="submit" variant="primary" busy={save.isPending}>Save settings</Button></div>
              ) : (
                <p className="text-[0.8125rem] text-muted">Only administrators can change tool settings.</p>
              )}
            </form>
          )}
        </div>
      </div>
      )}
      </div>
      <Dialog open={confirm} onClose={() => setConfirm(false)} title={`Disable ${tool.name}?`} footer={<><Button onClick={() => setConfirm(false)}>Cancel</Button><Button variant="danger" busy={toggle.isPending} onClick={() => toggle.mutate(false)}>Disable for all projects</Button></>}>
        <p>{tool.disable_effect}</p>
        <p className="mt-2 text-[0.8125rem] text-muted">Other tools keep running. Existing assets and history are not affected. You can enable it again at any time.</p>
      </Dialog>
      <Dialog open={showError} onClose={() => setShowError(false)} title={`${tool.name}: output of the last failed run`} footer={<Button onClick={() => setShowError(false)}>Close</Button>}>
        <pre tabIndex={0} className="max-h-80 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-[0.75rem] whitespace-pre-wrap">{tool.last_error?.stderr_tail}</pre>
      </Dialog>
    </Card>
  )
}

export function ToolsPage() {
  const user = useUser()
  const q = useQuery({ queryKey: ['tools'], queryFn: () => api<{ items: Tool[]; modules: { id: string; name: string; description: string }[] }>('GET', '/tools'), refetchInterval: 20_000 })
  return (
    <>
      <PageHeader title="Tools" description="The reconnaissance tools Watchtower runs, their health on the workers, and their settings. Tools run inside the worker container; nothing needs to be installed or configured by hand." />
      {q.isPending ? (
        <Card><Skeleton className="h-40 w-full" /></Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className="flex flex-col gap-8">
          {q.data.modules.map((m) => {
            const mine = q.data.items.filter((t) => t.module === m.id)
            const usable = mine.filter((t) => t.enabled && t.health !== 'missing')
            return (
              <section key={m.id} aria-labelledby={`module-${m.id}`}>
                <h2 id={`module-${m.id}`} className="text-base font-semibold">{m.name}</h2>
                <p className="mt-0.5 mb-3 text-[0.8125rem] text-muted">{m.description}</p>
                {usable.length === 0 && (
                  <div className="mb-3">
                    <Alert tone="error" title="This module cannot run">Every tool it uses is disabled or not installed. Enable at least one tool below.</Alert>
                  </div>
                )}
                <div className="flex flex-col gap-4">
                  {mine.map((t) => <ToolCard key={t.id} tool={t} admin={user.role === 'admin'} />)}
                </div>
              </section>
            )
          })}
        </div>
      )}
    </>
  )
}

/* ---------- API credentials ---------- */

export function CredentialsPage() {
  const qc = useQueryClient()
  const toast = useToast()
  const q = useQuery({ queryKey: ['credentials'], queryFn: () => api<{ items: CredentialProvider[]; sources_known: boolean; encryption_ready: boolean }>('GET', '/credentials') })
  const [editing, setEditing] = useState<CredentialProvider | null>(null)
  const [removing, setRemoving] = useState<CredentialProvider | null>(null)
  const [keys, setKeys] = useState<string[]>([''])
  const [filter, setFilter] = useState('')
  const done = () => void qc.invalidateQueries({ queryKey: ['credentials'] })
  const save = useMutation({
    mutationFn: () => api('PUT', `/credentials/${editing!.provider}`, { keys: keys.map((k) => k.trim()).filter(Boolean) }),
    onSuccess: () => {
      toast('success', `API key for ${editing!.provider} stored. It is used from the next scan.`)
      setEditing(null)
      done()
    },
  })
  const remove = useMutation({
    mutationFn: () => api('DELETE', `/credentials/${removing!.provider}`),
    onSuccess: () => {
      toast('success', `API key for ${removing!.provider} deleted.`)
      setRemoving(null)
      done()
    },
    onError: (e) => toast('error', e.message),
  })
  const open = (p: CredentialProvider) => {
    save.reset()
    setKeys([''])
    setEditing(p)
  }
  const errs = fieldErrors(save.error)
  const items = (q.data?.items ?? []).filter((p) => p.provider.includes(filter.trim().toLowerCase()))
  const configured = (q.data?.items ?? []).filter((p) => p.configured).length
  return (
    <>
      <PageHeader title="API Credentials" description="Keys for the data sources that Subfinder can query. Keys are encrypted before they are stored and are never shown again." />
      {q.isPending ? (
        <Card><Skeleton className="h-40 w-full" /></Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className="flex flex-col gap-4">
          {!q.data.encryption_ready && <Alert tone="error" title="Keys cannot be stored">The server has no master key. Check the deployment&rsquo;s secrets volume.</Alert>}
          {!q.data.sources_known && <Alert tone="warning" title="The list of providers is not known yet">No running worker has reported which sources its Subfinder supports. Start a worker; the list appears within a few seconds.</Alert>}
          <Card flush>
            <div className="flex flex-wrap items-end justify-between gap-4 p-4">
              <div className="w-full sm:w-72">
                <TextField label="Find a provider" type="search" value={filter} onChange={(e) => setFilter(e.target.value)} mono />
              </div>
              <p className="text-[0.8125rem] text-muted" role="status">{configured} of {q.data.items.length} providers have a key</p>
            </div>
            {items.length === 0 ? (
              <EmptyState icon={KeyRound} title="No providers to show" />
            ) : (
              <TableRegion label="API credential providers">
                <table className="w-full border-collapse">
                  <thead>
                    <tr>
                      <th scope="col" className={th}>Provider</th>
                      <th scope="col" className={th}>Used by</th>
                      <th scope="col" className={th}>Key</th>
                      <th scope="col" className={th}>Status</th>
                      <th scope="col" className={th}>Updated (UTC)</th>
                      <th scope="col" className={th}><span className="sr-only">Actions</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((p) => (
                      <tr key={p.provider}>
                        <th scope="row" className={td + ' text-left font-mono font-medium'}>{p.provider}</th>
                        <td className={td}>{p.tools.join(', ')}</td>
                        <td className={td + ' text-muted'}>{p.key_requirement === 'required' ? 'Required — the source returns nothing without it' : p.key_requirement === 'optional' ? 'Optional — improves results' : 'Not reported by the installed tool'}</td>
                        <td className={td}>
                          {p.configured ? <><StatusBadge status="success" label={`${p.key_count} key${p.key_count === 1 ? '' : 's'} stored`} /><span className="block font-mono text-[0.75rem] text-muted">{p.hint}</span></> : <StatusBadge status="pending" label="Not configured" />}
                        </td>
                        <td className={td + ' num font-mono text-muted'}>{p.updated_at ? utc(p.updated_at) : '—'}</td>
                        <td className={td + ' text-right whitespace-nowrap'}>
                          <Button size="sm" disabled={!q.data.encryption_ready} onClick={() => open(p)} aria-label={`${p.configured ? 'Replace' : 'Add'} API key for ${p.provider}`}>{p.configured ? 'Replace' : 'Add key'}</Button>
                          {p.configured && <Button size="sm" variant="danger" className="ml-2" onClick={() => setRemoving(p)} aria-label={`Delete API key for ${p.provider}`}>Delete</Button>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            )}
            <p className="border-t border-border px-4 py-3 text-[0.75rem] text-muted">This list comes from the Subfinder version installed on the workers, so it always matches what the tool can actually use. Keys are checked by the provider when a scan runs; a rejected key shows up as a tool warning on that scan.</p>
          </Card>
        </div>
      )}
      <Dialog
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing ? `API key for ${editing.provider}` : ''}
        footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" type="submit" form="credential-form" busy={save.isPending}>Store key</Button></>}
      >
        <form id="credential-form" noValidate onSubmit={(e) => { e.preventDefault(); save.mutate() }} className="flex flex-col gap-4">
          {Object.keys(errs).length === 0 && <FormError error={save.error} />}
          {editing?.configured && <Alert tone="info" title="This replaces the stored key">The current key ({editing.hint}) is discarded.</Alert>}
          {keys.map((k, i) => (
            <TextField
              key={i}
              label={keys.length > 1 ? `Key ${i + 1}` : 'API key'}
              type="password"
              autoComplete="off"
              mono
              value={k}
              onChange={(e) => setKeys(keys.map((x, j) => (j === i ? e.target.value : x)))}
              error={i === 0 ? errs.keys : undefined}
              hint={i === 0 ? 'For providers that need an ID and a secret, enter them as id:secret. The key is write-only: it cannot be displayed later.' : undefined}
            />
          ))}
          {keys.length < 10 && <div><Button size="sm" icon={Plus} onClick={() => setKeys([...keys, ''])}>Add another key</Button></div>}
        </form>
      </Dialog>
      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title="Delete API key?" footer={<><Button onClick={() => setRemoving(null)}>Cancel</Button><Button variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete key</Button></>}>
        <p>Subfinder will stop using <strong className="font-mono font-semibold">{removing?.provider}</strong> if that source requires a key. This cannot be undone.</p>
      </Dialog>
    </>
  )
}

/* ---------- notifications ---------- */

type ChannelForm = { kind: Channel['kind']; name: string; secret: string; chat_id: string; subscribers: boolean; approve: boolean; cards: boolean; project_id: string; min_severity: string; vuln_min_severity: string; event_types: string[]; enabled: boolean }
const blank: ChannelForm = { kind: 'mattermost', name: '', secret: '', chat_id: '', subscribers: false, approve: true, cards: true, project_id: '', min_severity: 'low', vuln_min_severity: 'medium', event_types: [], enabled: true }

function TestResult({ deliveryId, onDone }: { deliveryId: string; onDone: () => void }) {
  const q = useQuery({
    queryKey: ['delivery', deliveryId],
    queryFn: () => api<Delivery>('GET', `/notification-deliveries/${deliveryId}`),
    refetchInterval: (query) => (['PENDING', 'SENDING'].includes(query.state.data?.state ?? 'PENDING') ? 1000 : false),
  })
  const state = q.data?.state ?? 'PENDING'
  useEffect(() => {
    if (!['PENDING', 'SENDING'].includes(state)) onDone()
  }, [state, onDone])
  if (state === 'DELIVERED') {
    const got = q.data?.recipients ?? []
    const ok = got.filter((r) => r.state === 'DELIVERED')
    return (
      <Alert tone="success" title="Test message delivered" live>
        The destination accepted it (HTTP {q.data?.response_code}). Check the channel.
        {got.length > 0 && <span className="mt-1 block">Sent to {ok.length} of {got.length} Telegram recipient{got.length === 1 ? '' : 's'}: <span className="font-mono">{ok.map((r) => r.chat_id).join(', ') || 'none'}</span></span>}
      </Alert>
    )
  }
  if (state === 'PENDING' || state === 'SENDING') return <Alert tone="info" title="Sending the test message…" live>A worker is delivering it. This normally takes a few seconds; if it stays here, no worker is running.</Alert>
  return <Alert tone="error" title="The test message was not delivered" live>{q.data?.last_error}</Alert>
}

const subscriberStatus: Record<TelegramSubscriber['status'], { badge: string; label: string }> = {
  pending: { badge: 'QUEUED', label: 'Waiting for approval' },
  active: { badge: 'active', label: 'Receives messages' },
  stopped: { badge: 'inactive', label: 'Stopped the bot' },
  removed: { badge: 'CANCELLED', label: 'Removed' },
}
const chatTypes: Record<TelegramSubscriber['chat_type'], string> = { private: 'Person', group: 'Group', supergroup: 'Group', channel: 'Channel' }

/** Who receives a Telegram channel's messages: the configured chat and everyone who started the bot. */
function RecipientsDialog({ channel, onClose, onChanged }: { channel: Channel | null; onClose: () => void; onChanged: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const id = channel?.id
  const q = useQuery({ queryKey: ['subscribers', id], queryFn: () => api<{ items: TelegramSubscriber[] }>('GET', `/notification-channels/${id}/subscribers`), enabled: !!id, refetchInterval: 5000 })
  const set = useMutation({
    mutationFn: (v: { chat: string; status: 'active' | 'removed' }) => api('PATCH', `/notification-channels/${id}/subscribers/${v.chat}`, { status: v.status }),
    onSuccess: (_d, v) => {
      toast('success', v.status === 'active' ? `${v.chat} now receives this channel.` : `${v.chat} was removed from the recipients.`)
      void qc.invalidateQueries({ queryKey: ['subscribers', id] })
      onChanged()
    },
    onError: (e) => toast('error', e.message),
  })
  const tg = channel?.telegram
  const items = q.data?.items ?? []
  const who = (s: TelegramSubscriber) => s.display_name || (s.username ? `@${s.username}` : 'this chat')
  return (
    <Dialog open={channel !== null} onClose={onClose} title={`Recipients of ${channel?.name ?? ''}`} footer={<Button onClick={onClose}>Close</Button>}>
      <div className="flex flex-col gap-4">
        {tg?.poll_error && <Alert tone="error" title="Watchtower cannot see who starts the bot">{tg.poll_error}</Alert>}
        {channel?.config.subscribers ? (
          <p className="text-[0.8125rem] text-muted">
            People open {tg?.bot_username ? <span className="font-mono text-text">@{tg.bot_username}</span> : 'the bot'} in Telegram and press Start (a group adds the bot).{' '}
            {channel.config.auto_approve ? 'They receive this channel’s messages immediately.' : 'They receive this channel’s messages after you approve them here.'}{' '}
            A person&rsquo;s Telegram ID is the number in the first column.
          </p>
        ) : (
          <p className="text-[0.8125rem] text-muted">This channel sends to its configured chat only. Edit the channel and choose &ldquo;Also send to everyone who starts the bot&rdquo; to collect recipients.</p>
        )}
        {q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : q.isPending && id ? (
          <Skeleton className="h-5 w-full" />
        ) : !channel?.config.chat_id && items.length === 0 ? (
          <EmptyState icon={Users} title="Nobody has started the bot yet">Nothing can be delivered until someone presses Start in the bot.</EmptyState>
        ) : (
          <TableRegion label="Telegram recipients">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={th}>Telegram ID</th>
                  <th scope="col" className={th}>Name</th>
                  <th scope="col" className={th}>Status</th>
                  <th scope="col" className={th}>Last message</th>
                  <th scope="col" className={th}><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {channel?.config.chat_id && (
                  <tr>
                    <th scope="row" className={td + ' num text-left font-mono font-normal'}>{channel.config.chat_id}</th>
                    <td className={td}>Configured chat<span className="block text-[0.75rem] text-muted">set in the channel</span></td>
                    <td className={td}><StatusBadge status="active" label="Receives messages" /></td>
                    <td className={td + ' text-muted'}>—</td>
                    <td className={td} />
                  </tr>
                )}
                {items.map((s) => (
                  <tr key={s.chat_id}>
                    <th scope="row" className={td + ' num text-left font-mono font-normal'}>{s.chat_id}</th>
                    <td className={td}>
                      <span className="block">{s.display_name || '—'}</span>
                      <span className="block text-[0.75rem] text-muted">{chatTypes[s.chat_type]}{s.username ? <> · <span className="font-mono">@{s.username}</span></> : null} · since {utc(s.first_seen_at)}</span>
                    </td>
                    <td className={td}>
                      <StatusBadge status={subscriberStatus[s.status].badge} label={subscriberStatus[s.status].label} />
                      {s.last_error && <span className="mt-1 block max-w-xs text-[0.75rem] text-muted">{s.last_error}</span>}
                    </td>
                    <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{s.last_delivered_at ? utc(s.last_delivered_at) : '—'}</td>
                    <td className={td + ' text-right whitespace-nowrap'}>
                      {(s.status === 'pending' || s.status === 'removed') && <Button size="sm" variant="primary" busy={set.isPending && set.variables?.chat === s.chat_id && set.variables.status === 'active'} onClick={() => set.mutate({ chat: s.chat_id, status: 'active' })} aria-label={`${s.status === 'removed' ? 'Allow again' : 'Approve'} ${who(s)} (${s.chat_id})`}>{s.status === 'removed' ? 'Allow again' : 'Approve'}</Button>}
                      {s.status !== 'removed' && <Button size="sm" variant="danger" className="ml-2" busy={set.isPending && set.variables?.chat === s.chat_id && set.variables.status === 'removed'} onClick={() => set.mutate({ chat: s.chat_id, status: 'removed' })} aria-label={`Remove ${who(s)} (${s.chat_id})`}>Remove</Button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableRegion>
        )}
      </div>
    </Dialog>
  )
}

/** The message of one delivery and, for Telegram, exactly which chats it was sent to. */
function DeliveryRecipients({ delivery }: { delivery: Delivery }) {
  const q = useQuery({ queryKey: ['delivery-detail', delivery.id, delivery.state], queryFn: () => api<Delivery>('GET', `/notification-deliveries/${delivery.id}`), enabled: delivery.channel_kind === 'telegram' })
  const got = q.data?.recipients ?? []
  if (delivery.channel_kind !== 'telegram') return null
  return (
    <div className="mt-4">
      <h3 className="mb-2 text-[0.8125rem] font-medium">Sent to</h3>
      {q.isPending ? (
        <Skeleton className="h-5 w-full" />
      ) : got.length === 0 ? (
        <p className="text-[0.8125rem] text-muted">No recipient was recorded for this message{delivery.state === 'PENDING' || delivery.state === 'SENDING' ? ' yet' : ''}.</p>
      ) : (
        <ul className="divide-y divide-border rounded-md border border-border">
          {got.map((r) => (
            <li key={r.chat_id} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-3 py-2 text-[0.8125rem]">
              <span><span className="num font-mono">{r.chat_id}</span>{r.label ? <span className="text-muted"> · {r.label}</span> : null}{r.error && <span className="block text-[0.75rem] text-muted">{r.error}</span>}</span>
              <StatusBadge status={r.state} label={r.state === 'FAILED' ? 'Not delivered' : undefined} />
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function NotificationsPage() {
  const user = useUser()
  const qc = useQueryClient()
  const toast = useToast()
  const canEdit = user.role !== 'viewer'
  const channels = useQuery({ queryKey: ['channels'], queryFn: () => api<{ items: Channel[]; event_types: string[]; default_event_types: string[]; severities: string[]; vuln_severities: string[]; encryption_ready: boolean }>('GET', '/notification-channels'), refetchInterval: 5000 })
  const deliveries = useQuery({ queryKey: ['deliveries'], queryFn: () => api<Page<Delivery>>('GET', '/notification-deliveries?limit=30'), refetchInterval: 5000 })
  const projects = useQuery({ queryKey: ['projects'], queryFn: () => api<Page<Project>>('GET', '/projects') })
  const [editing, setEditing] = useState<Channel | 'new' | null>(null)
  const [form, setForm] = useState<ChannelForm>(blank)
  const [removing, setRemoving] = useState<Channel | null>(null)
  const [test, setTest] = useState<{ channel: string; id: string } | null>(null)
  const [body, setBody] = useState<Delivery | null>(null)
  const [recipientsOf, setRecipientsOf] = useState<string | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['channels'] })
    void qc.invalidateQueries({ queryKey: ['deliveries'] })
  }
  const open = (c: Channel | 'new') => {
    save.reset()
    setForm(c === 'new' ? blank : { kind: c.kind, name: c.name, secret: '', chat_id: c.config.chat_id ?? '', subscribers: !!c.config.subscribers, approve: !c.config.auto_approve, cards: c.config.asset_cards !== false, project_id: c.project_id ?? '', min_severity: c.min_severity, vuln_min_severity: c.vuln_min_severity, event_types: c.event_types, enabled: c.enabled })
    setEditing(c)
  }
  const save = useMutation({
    mutationFn: () => {
      const payload = { kind: form.kind, name: form.name.trim(), secret: form.secret, config: form.kind === 'telegram' ? { chat_id: form.chat_id.trim(), subscribers: form.subscribers, auto_approve: form.subscribers && !form.approve, asset_cards: form.cards } : {}, project_id: form.project_id || null, min_severity: form.min_severity, vuln_min_severity: form.vuln_min_severity, event_types: form.event_types, enabled: form.enabled }
      return editing === 'new' ? api('POST', '/notification-channels', payload) : api('PUT', `/notification-channels/${(editing as Channel).id}`, payload)
    },
    onSuccess: () => {
      toast('success', editing === 'new' ? 'Channel created. Send a test message to check it.' : 'Channel saved.')
      setEditing(null)
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: () => api('DELETE', `/notification-channels/${removing!.id}`),
    onSuccess: () => {
      toast('success', 'Channel deleted.')
      setRemoving(null)
      refresh()
    },
    onError: (e) => toast('error', e.message),
  })
  const sendTest = useMutation({
    mutationFn: (c: Channel) => api<{ delivery_id: string }>('POST', `/notification-channels/${c.id}/test`),
    onSuccess: (d, c) => setTest({ channel: c.name, id: d.delivery_id }),
    onError: (e) => toast('error', e.message),
  })
  const errs = fieldErrors(save.error)
  useFocusFirstInvalid(save.error, '#channel-form')
  const types = channels.data?.event_types ?? []
  const defaults = channels.data?.default_event_types ?? []
  const secretLabel = form.kind === 'telegram' ? 'Bot token' : 'Webhook URL'
  return (
    <>
      <PageHeader
        title="Notifications"
        description="Where Watchtower reports changes. One message is sent per scan and channel, listing every matching change."
        actions={canEdit && <Button variant="primary" icon={Plus} onClick={() => open('new')}>Add channel</Button>}
      />
      <div className="flex flex-col gap-6">
        {channels.data && !channels.data.encryption_ready && <Alert tone="error" title="Channels cannot be stored">The server has no master key. Check the deployment&rsquo;s secrets volume.</Alert>}
        {test && (
          <div>
            <p className="mb-1.5 text-[0.8125rem] font-medium">Test of “{test.channel}”</p>
            <TestResult deliveryId={test.id} onDone={refresh} />
          </div>
        )}
        <Card title="Channels" flush>
          {channels.isPending ? (
            <div className="p-4"><Skeleton className="h-5 w-full" /></div>
          ) : channels.error ? (
            <ErrorState error={channels.error} onRetry={() => void channels.refetch()} />
          ) : channels.data.items.length === 0 ? (
            <EmptyState icon={Bell} title="No notification channels">Add a Mattermost incoming webhook, a Telegram bot or a generic webhook to be told when a scan finds a new subdomain, a DNS change or an asset that disappeared.</EmptyState>
          ) : (
            <TableRegion label="Notification channels">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Channel</th>
                    <th scope="col" className={th}>Destination</th>
                    <th scope="col" className={th}>Applies to</th>
                    <th scope="col" className={th}>Reports</th>
                    <th scope="col" className={th}>Status</th>
                    <th scope="col" className={th}><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {channels.data.items.map((c) => (
                    <tr key={c.id}>
                      <th scope="row" className={td + ' text-left font-normal'}>
                        <span className="font-medium">{c.name}</span>
                        <span className="mt-1 block"><Tag>{c.kind}</Tag></span>
                      </th>
                      <td className={td + ' font-mono text-muted'}>
                        {c.secret_hint}
                        {c.telegram?.bot_username ? <span className="block">@{c.telegram.bot_username}</span> : null}
                        {c.config.chat_id ? <span className="block">chat {c.config.chat_id}</span> : null}
                        {c.config.subscribers && c.telegram ? (
                          <span className="block font-sans">
                            {c.telegram.active_subscribers} subscriber{c.telegram.active_subscribers === 1 ? '' : 's'}
                            {c.telegram.pending_subscribers > 0 ? <strong className="font-medium text-text"> · {c.telegram.pending_subscribers} waiting for approval</strong> : null}
                          </span>
                        ) : null}
                        {c.config.subscribers && c.telegram?.poll_error ? <span className="block font-sans text-critical">Cannot see who starts the bot — open Recipients</span> : null}
                      </td>
                      <td className={td}>{c.project_id ? c.project_name : 'All projects'}</td>
                      <td className={td + ' text-muted'}>
                        {c.event_types.length === 0 ? 'Default set of changes' : c.event_types.map((t) => eventLabels[t] ?? t).join(', ')}
                        <span className="block text-[0.75rem]">{c.min_severity} severity and above</span>
                        <span className="block text-[0.75rem]">Vulnerabilities: {c.vuln_min_severity === 'off' ? 'not reported' : `${c.vuln_min_severity} and above`}</span>
                      </td>
                      <td className={td}><StatusBadge status={c.enabled ? 'active' : 'disabled'} label={c.enabled ? 'Enabled' : 'Disabled'} /></td>
                      <td className={td + ' text-right whitespace-nowrap'}>
                        {canEdit && (
                          <>
                            <Button size="sm" icon={Send} busy={sendTest.isPending && sendTest.variables?.id === c.id} onClick={() => sendTest.mutate(c)} aria-label={`Send a test message to ${c.name}`}>Test</Button>
                            {c.kind === 'telegram' && <Button size="sm" className="ml-2" icon={Users} onClick={() => setRecipientsOf(c.id)} aria-label={`Recipients of ${c.name}`}>Recipients</Button>}
                            <Button size="sm" className="ml-2" onClick={() => open(c)} aria-label={`Edit ${c.name}`}>Edit</Button>
                            <Button size="sm" variant="danger" className="ml-2" onClick={() => setRemoving(c)} aria-label={`Delete ${c.name}`}>Delete</Button>
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          )}
        </Card>

        <Card title="Delivery history" description="Failed deliveries are retried with increasing delays (30 s, 1 min, 2 min, …) up to five times. A delivery problem never affects a scan." flush>
          {deliveries.isPending ? (
            <div className="p-4"><Skeleton className="h-5 w-full" /></div>
          ) : deliveries.error ? (
            <ErrorState error={deliveries.error} />
          ) : deliveries.data.items.length === 0 ? (
            <EmptyState icon={Send} title="Nothing has been sent yet" />
          ) : (
            <TableRegion label="Delivery history">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th scope="col" className={th}>Created (UTC)</th>
                    <th scope="col" className={th}>Channel</th>
                    <th scope="col" className={th}>About</th>
                    <th scope="col" className={th}>State</th>
                    <th scope="col" className={th}>Attempts</th>
                    <th scope="col" className={th}><span className="sr-only">Message</span></th>
                  </tr>
                </thead>
                <tbody>
                  {deliveries.data.items.map((d) => (
                    <tr key={d.id}>
                      <td className={td + ' num font-mono whitespace-nowrap text-muted'}>{utc(d.created_at)}</td>
                      <td className={td}>{d.channel_name} <Tag>{d.channel_kind}</Tag></td>
                      <td className={td}>{d.kind === 'test' ? 'Test message' : d.kind === 'asset' ? `New subdomain in ${d.project_name}` : `${d.event_count} change${d.event_count === 1 ? '' : 's'} in ${d.project_name}`}</td>
                      <td className={td}>
                        <StatusBadge status={d.state} label={d.state === 'FAILED' ? 'Failed — will retry' : undefined} />
                        {d.recipients_delivered + d.recipients_failed > 0 && <span className="num mt-1 block text-[0.75rem] text-muted">{d.recipients_delivered} of {d.recipients_delivered + d.recipients_failed} recipients</span>}
                        {d.last_error && <span className="mt-1 block max-w-sm text-[0.75rem] text-muted">{d.last_error}</span>}
                        {d.state === 'FAILED' && <span className="num block font-mono text-[0.75rem] text-muted">next attempt {utc(d.next_attempt_at)}</span>}
                      </td>
                      <td className={td + ' num font-mono text-muted'}>{d.attempt} of {d.max_attempts}</td>
                      <td className={td + ' text-right'}><Button size="sm" variant="ghost" onClick={() => setBody(d)} aria-label={`Show the message sent to ${d.channel_name} at ${utc(d.created_at)}`}>Message</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          )}
        </Card>
      </div>

      <Dialog
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing === 'new' ? 'Add notification channel' : 'Edit notification channel'}
        footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" type="submit" form="channel-form" busy={save.isPending}>{editing === 'new' ? 'Create channel' : 'Save channel'}</Button></>}
      >
        <form id="channel-form" noValidate onSubmit={(e) => { e.preventDefault(); save.mutate() }} className="flex flex-col gap-4">
          {Object.keys(errs).length === 0 && <FormError error={save.error} />}
          <SelectField label="Type" value={form.kind} disabled={editing !== 'new'} onChange={(e) => setForm({ ...form, kind: e.target.value as Channel['kind'] })} error={errs.kind}>
            <option value="mattermost">Mattermost (incoming webhook)</option>
            <option value="telegram">Telegram (bot)</option>
            <option value="webhook">Generic webhook (JSON POST)</option>
          </SelectField>
          <TextField label="Name" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} error={errs.name} hint="How this channel appears in Watchtower." />
          <TextField
            label={secretLabel}
            type="password"
            autoComplete="off"
            mono
            value={form.secret}
            onChange={(e) => setForm({ ...form, secret: e.target.value })}
            error={errs.secret}
            hint={editing === 'new' ? (form.kind === 'telegram' ? 'The token @BotFather gave you. Stored encrypted; never shown again.' : 'Must start with https://. Stored encrypted; never shown again.') : 'Leave empty to keep the stored value.'}
          />
          {form.kind === 'telegram' && <TextField label="Chat ID" mono value={form.chat_id} onChange={(e) => setForm({ ...form, chat_id: e.target.value })} error={errs.chat_id} hint={form.subscribers ? 'Optional: a chat or group that always receives, besides the people who start the bot. Numeric (may start with -) or @channelname.' : 'Numeric ID of the chat or group (may start with -), or @channelname. The bot must be a member.'} />}
          {form.kind === 'telegram' && (
            <CheckField checked={form.cards} onChange={(e) => setForm({ ...form, cards: e.target.checked })} label="Send every new subdomain as its own message" description="Each new subdomain arrives separately with its IP addresses, CDN, technologies and number of vulnerabilities, and a 🔍 Details button that shows the Nuclei findings in the same message. Other changes still come as one summary per scan. The button needs a bot that only Watchtower uses." />
          )}
          {form.kind === 'telegram' && (
            <fieldset>
              <legend className="mb-2 text-[0.8125rem] font-medium">People who start the bot</legend>
              <CheckField checked={form.subscribers} onChange={(e) => setForm({ ...form, subscribers: e.target.checked })} label="Also send to everyone who starts the bot" description="People open the bot in Telegram and press Start; a group adds the bot. Their Telegram IDs are listed under Recipients. Use a bot that only Watchtower uses." />
              {form.subscribers && <CheckField className="mt-3" checked={form.approve} onChange={(e) => setForm({ ...form, approve: e.target.checked })} label="New people must be approved here before they receive anything" description="Recommended: anyone on Telegram who finds the bot can press Start." />}
              {form.subscribers && !form.approve && <div className="mt-3"><Alert tone="warning" title="Anyone who finds the bot will receive your findings">Without approval, every Telegram user who presses Start gets this channel&rsquo;s messages, including new subdomains and vulnerabilities.</Alert></div>}
            </fieldset>
          )}
          <SelectField label="Applies to" value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })} error={errs.project_id}>
            <option value="">All projects</option>
            {projects.data?.items.map((p) => <option key={p.id} value={p.id}>{p.name} only</option>)}
          </SelectField>
          <SelectField label="Minimum severity" value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value })} error={errs.min_severity} hint="New in-scope subdomains, IP changes and inactive assets are medium; DNS record changes are low; scan failures are high.">
            {(channels.data?.severities ?? []).map((s) => <option key={s} value={s}>{s} and above</option>)}
          </SelectField>
          <SelectField label="Report vulnerabilities from" value={form.vuln_min_severity} onChange={(e) => setForm({ ...form, vuln_min_severity: e.target.value })} error={errs.vuln_min_severity} hint="Applies to findings of the vulnerability check (Nuclei), independently of the settings above and below. A newly found subdomain is always announced together with everything the check found on it.">
            {(channels.data?.vuln_severities ?? []).map((s) => <option key={s} value={s}>{s === 'off' ? 'Off — never report vulnerabilities' : s === 'info' ? 'info and above (everything)' : s === 'critical' ? 'critical only' : `${s} and above`}</option>)}
          </SelectField>
          <fieldset>
            <legend className="mb-2 text-[0.8125rem] font-medium">Events to report</legend>
            <CheckField checked={form.event_types.length === 0} onChange={(e) => setForm({ ...form, event_types: e.target.checked ? [] : defaults })} label="Default set" description="New, returning and inactive assets, DNS and IP changes, scan and tool failures." />
            {form.event_types.length > 0 && (
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                {types.map((t) => (
                  <CheckField key={t} checked={form.event_types.includes(t)} onChange={(e) => setForm({ ...form, event_types: e.target.checked ? [...form.event_types, t] : form.event_types.filter((x) => x !== t) })} label={eventLabels[t] ?? t} />
                ))}
              </div>
            )}
            {errs.event_types && <p className="mt-1 text-[0.8125rem] text-critical">{errs.event_types}</p>}
          </fieldset>
          <CheckField checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} label="Enabled" />
        </form>
      </Dialog>
      <RecipientsDialog channel={channels.data?.items.find((c) => c.id === recipientsOf) ?? null} onClose={() => setRecipientsOf(null)} onChanged={refresh} />
      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title="Delete notification channel?" footer={<><Button onClick={() => setRemoving(null)}>Cancel</Button><Button variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete channel</Button></>}>
        <p><strong className="font-semibold">{removing?.name}</strong> will stop receiving notifications and its delivery history is removed.</p>
      </Dialog>
      <Dialog open={body !== null} onClose={() => setBody(null)} title="Message" footer={<Button onClick={() => setBody(null)}>Close</Button>}>
        <pre tabIndex={0} className="max-h-96 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-[0.75rem] whitespace-pre-wrap">{body?.body}</pre>
        {body && <DeliveryRecipients delivery={body} />}
      </Dialog>
    </>
  )
}

/* ---------- workers ---------- */

/** How much work the workers take on. Administrators can change it; a change needs no restart. */
function WorkerSettingsCard() {
  const admin = useUser().role === 'admin'
  const qc = useQueryClient()
  const toast = useToast()
  const q = useQuery({ queryKey: ['worker-settings'], queryFn: () => api<{ items: WorkerSetting[]; updated_at: string | null }>('GET', '/workers/settings') })
  const [form, setForm] = useState<Record<string, string>>({})
  const [errs, setErrs] = useState<Record<string, string>>({})
  const items = q.data?.items
  useEffect(() => {
    if (items) setForm(Object.fromEntries(items.map((i) => [i.key, i.value === null ? '' : String(i.value)])))
  }, [items])
  const save = useMutation({
    mutationFn: (payload: Record<string, number | null>) => api<{ items: WorkerSetting[] }>('PUT', '/workers/settings', payload),
    onSuccess: () => {
      setErrs({})
      toast('success', 'Saved. The workers pick the change up within a few seconds.')
      void qc.invalidateQueries({ queryKey: ['worker-settings'] })
      void qc.invalidateQueries({ queryKey: ['workers'] })
    },
    onError: (e) => {
      const f = fieldErrors(e)
      if (Object.keys(f).length) setErrs(f)
      else toast('error', e instanceof Error ? e.message : 'The settings could not be saved.')
    },
  })
  if (q.isPending) return <Card title="Usage limits"><Skeleton className="h-24 w-full" /></Card>
  if (q.error || !items) return <Card title="Usage limits"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Card>
  const shown = (i: WorkerSetting, n: number) => (i.key === 'max_concurrent_scans' && n === 0 ? 'automatic (from each worker’s CPU and memory)' : `${n} ${i.unit}`)
  const dirty = items.some((i) => (form[i.key] ?? '') !== (i.value === null ? '' : String(i.value)))
  const submit = () => {
    const payload: Record<string, number | null> = {}
    const bad: Record<string, string> = {}
    for (const i of items) {
      const raw = (form[i.key] ?? '').trim()
      if (raw === '') {
        payload[i.key] = null
        continue
      }
      const n = Number(raw)
      if (!/^\d+$/.test(raw) || n < i.min || n > i.max) bad[i.key] = `Enter a whole number between ${i.min} and ${i.max}, or leave it empty for the default.`
      else payload[i.key] = n
    }
    if (Object.keys(bad).length) {
      setErrs(bad)
      return
    }
    save.mutate(payload)
  }
  return (
    <Card title="Usage limits">
      <p className="mb-4 max-w-3xl text-[0.8125rem] text-muted">
        How much work the workers take on. Leave a field empty to use the value this installation was started with.
        {admin ? ' Changes need no restart.' : ' Only an administrator can change these.'} The CPU and memory a worker container may use are set where the containers are started (the <span className="font-mono">.env</span> file), not here.
      </p>
      <form
        className="grid gap-x-6 gap-y-4 md:grid-cols-2"
        onSubmit={(e) => {
          e.preventDefault()
          submit()
        }}
      >
        {items.map((i) => (
          <TextField
            key={i.key}
            label={i.label}
            inputMode="numeric"
            mono
            disabled={!admin}
            value={form[i.key] ?? ''}
            onChange={(e) => { setForm((f) => ({ ...f, [i.key]: e.target.value })); setErrs((x) => ({ ...x, [i.key]: '' })) }}
            placeholder={`default: ${i.key === 'max_concurrent_scans' && i.default === 0 ? '0 (automatic)' : i.default}`}
            error={errs[i.key]}
            hint={<>{i.help} Allowed: {i.min}–{i.max}. In use now: <span className="font-medium">{shown(i, i.effective)}</span>. A change applies {i.applies}.</>}
          />
        ))}
        {admin && (
          <div className="flex flex-wrap items-center gap-3 md:col-span-2">
            <Button type="submit" variant="primary" busy={save.isPending} disabled={!dirty}>Save limits</Button>
            <Button disabled={!items.some((i) => (form[i.key] ?? '') !== '')} onClick={() => { setForm(Object.fromEntries(items.map((i) => [i.key, '']))); setErrs({}) }}>Clear all (use defaults)</Button>
            {q.data.updated_at && <span className="text-[0.75rem] text-muted">Last changed {utc(q.data.updated_at)} UTC</span>}
          </div>
        )}
      </form>
    </Card>
  )
}

export function WorkersPage() {
  const q = useQuery({ queryKey: ['workers'], queryFn: () => api<{ items: WorkerInfo[]; queue: { queued: number; running: number }; cluster_max_running_scans: number; server_time: string }>('GET', '/workers'), refetchInterval: 5000 })
  return (
    <>
      <PageHeader title="Workers" description="The processes that run scans and deliver notifications. Add capacity by starting more worker containers." />
      {q.isPending ? (
        <Card><Skeleton className="h-24 w-full" /></Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className="flex flex-col gap-6">
          {q.data.items.filter((w) => w.alive).length === 0 && <Alert tone="error" title="No worker is running">Scans stay queued and notifications are not sent until a worker starts.</Alert>}
          <Card>
            <DataList items={[
              { term: 'Scans running', value: `${q.data.queue.running} of at most ${q.data.cluster_max_running_scans} at once`, mono: true },
              { term: 'Scans queued', value: String(q.data.queue.queued), mono: true },
            ]} />
          </Card>
          <WorkerSettingsCard />
          <Card title="Worker processes" flush>
            {q.data.items.length === 0 ? (
              <EmptyState icon={Cpu} title="No worker has registered yet" />
            ) : (
              <TableRegion label="Workers">
                <table className="w-full border-collapse">
                  <thead>
                    <tr>
                      <th scope="col" className={th}>Worker</th>
                      <th scope="col" className={th}>Status</th>
                      <th scope="col" className={th}>Scan slots</th>
                      <th scope="col" className={th}>Resources</th>
                      <th scope="col" className={th}>Tools</th>
                      <th scope="col" className={th}>Started (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {q.data.items.map((w) => (
                      <tr key={w.id}>
                        <th scope="row" className={td + ' text-left font-mono font-medium'}>{w.id}<span className="block text-[0.75rem] font-normal text-muted">version {w.version}</span></th>
                        <td className={td}>
                          <StatusBadge status={w.alive ? 'ok' : 'down'} label={w.alive ? 'Running' : 'Not responding'} />
                          <span className="block text-[0.75rem] text-muted">heartbeat {relative(w.last_heartbeat_at, new Date(q.data.server_time).getTime())}</span>
                        </td>
                        <td className={td + ' min-w-36'}>
                          <progress className="wt-progress" max={w.slots_total} value={w.alive ? w.slots_used : 0} aria-label={`Scan slots in use on ${w.id}`} aria-valuetext={`${w.slots_used} of ${w.slots_total}`} />
                          <span className="num mt-1 block font-mono text-[0.75rem] text-muted">{w.alive ? w.slots_used : 0} of {w.slots_total} in use</span>
                        </td>
                        <td className={td + ' num font-mono text-muted'}>{w.cpus.toFixed(1)} CPU · {bytes(w.memory_bytes)}</td>
                        <td className={td}>
                          <ul className="flex flex-col gap-0.5 text-[0.75rem]">
                            {w.tools.map((t) => (
                              <li key={t.worker_id} className="flex items-center gap-2">
                                <span className="font-mono">{t.worker_id}</span>
                                {t.installed ? <span className="num font-mono text-muted">{t.version === 'built-in' ? 'built in' : `v${t.version}`}</span> : <StatusBadge status="missing" />}
                              </li>
                            ))}
                          </ul>
                        </td>
                        <td className={td + ' num font-mono text-muted'}>{utc(w.started_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            )}
            <p className="border-t border-border px-4 py-3 text-[0.75rem] text-muted">
              <Wrench aria-hidden className="mr-1 inline size-3.5" />
              Scan slots are derived from each worker container&rsquo;s CPU and memory limits (one per CPU, at least 384 MiB each) unless set explicitly.
            </p>
          </Card>
        </div>
      )}
    </>
  )
}
