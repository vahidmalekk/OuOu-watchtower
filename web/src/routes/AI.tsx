import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ExternalLink, PlugZap, Settings2, Trash2 } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { Alert, Button, Card, CheckField, DataList, Dialog, ErrorState, FormError, PageHeader, Skeleton, StatusBadge, Tag, TextField, useFocusFirstInvalid, useToast } from '../components/ui'
import { api, ApiError, type AIProvider } from '../lib/api'
import { utc } from '../lib/format'

const fieldErrors = (e: unknown) => (e instanceof ApiError ? e.fields : {})
const checking = (p: AIProvider) => p.check.state === 'PENDING' || p.check.state === 'RUNNING'
/** Whether anything is stored for the provider. */
const configured = (p: AIProvider) => p.key_set || p.enabled || p.model !== '' || (p.base_url_editable && p.base_url !== '')
/** Whether a connection check can run: a key where one is needed, an address where one is entered. */
const testable = (p: AIProvider) => (!p.needs_key || p.key_set) && (!p.base_url_editable || p.base_url !== '')

type Form = { enabled: boolean; is_default: boolean; base_url: string; model: string; api_key: string }

function CheckStatus({ p }: { p: AIProvider }) {
  // A queued check that no worker picks up means no worker is running.
  const [, tick] = useState(0)
  const waiting = checking(p)
  useEffect(() => {
    if (!waiting) return
    const t = setInterval(() => tick((n) => n + 1), 5000)
    return () => clearInterval(t)
  }, [waiting])
  const c = p.check
  if (c.state === 'NONE') return <p className="text-[0.8125rem] text-muted">{testable(p) ? 'The connection has not been tested yet.' : 'Not tested.'}</p>
  if (waiting) {
    const stuck = c.requested_at !== null && Date.now() - Date.parse(c.requested_at) > 30_000
    return (
      <div role="status" className="flex flex-col gap-1">
        <StatusBadge status="RUNNING" label="Testing the connection…" />
        {stuck && <p className="text-[0.8125rem] text-warning">No worker has answered for 30 seconds. Connection tests are run by a worker: check on the Workers page that one is running.</p>}
      </div>
    )
  }
  return (
    <div role="status" className="flex flex-col gap-1">
      {c.state === 'OK' ? <StatusBadge status="success" label="Connection works" /> : <StatusBadge status="failure" label="Connection failed" />}
      <p className={c.state === 'OK' ? 'text-[0.8125rem] text-muted' : 'text-[0.8125rem] text-critical'}>{c.detail}</p>
      {c.checked_at && <p className="font-mono text-[0.75rem] text-subtle">Tested {utc(c.checked_at)} UTC</p>}
    </div>
  )
}

function ProviderCard({ p, canStore, onConfigure, onTest, onRemove, testing }: { p: AIProvider; canStore: boolean; onConfigure: () => void; onTest: () => void; onRemove: () => void; testing: boolean }) {
  const isSet = configured(p)
  return (
    <Card
      title={p.label}
      description={p.description}
      actions={
        <span className="flex flex-wrap items-center gap-2">
          {p.is_default && <Tag>Default</Tag>}
          {p.enabled ? <StatusBadge status="active" label="Enabled" /> : isSet ? <StatusBadge status="disabled" label="Not enabled" /> : <StatusBadge status="pending" label="Not configured" />}
        </span>
      }
    >
      <div className="flex flex-col gap-4">
        <DataList
          items={[
            ...(p.base_url_editable ? [{ term: 'Address', value: p.base_url || 'Not set', mono: p.base_url !== '' }] : []),
            { term: 'API key', value: p.key_set ? `Stored (${p.key_hint})` : p.needs_key ? 'Not stored' : 'None (not needed)', mono: p.key_set },
            { term: 'Model', value: p.model || 'Not chosen', mono: p.model !== '' },
          ]}
        />
        <CheckStatus p={p} />
        {p.check.state === 'OK' && p.model === '' && p.check.models.length > 0 && (
          <p className="text-[0.8125rem] text-muted">Next: open Configure, choose one of the {p.check.models.length} models and enable the provider.</p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" icon={Settings2} onClick={onConfigure} disabled={!canStore && p.needs_key && !p.key_set} aria-label={`Configure ${p.label}`}>Configure</Button>
          <Button size="sm" icon={PlugZap} onClick={onTest} disabled={!testable(p) || checking(p)} busy={testing} aria-label={`Test connection to ${p.label}`}>Test connection</Button>
          {isSet && <Button size="sm" variant="danger" icon={Trash2} onClick={onRemove} aria-label={`Remove ${p.label} configuration`}>Remove</Button>}
          <a href={p.docs_url} target="_blank" rel="noreferrer noopener" className="ml-auto inline-flex items-center gap-1 text-[0.8125rem] font-medium text-link underline underline-offset-2">
            Documentation<ExternalLink aria-hidden className="size-3.5" /><span className="sr-only"> (opens in a new tab)</span>
          </a>
        </div>
      </div>
    </Card>
  )
}

export function AIProvidersPage() {
  const qc = useQueryClient()
  const toast = useToast()
  const listId = useId()
  const q = useQuery({
    queryKey: ['ai-providers'],
    queryFn: () => api<{ items: AIProvider[]; encryption_ready: boolean }>('GET', '/ai/providers'),
    // While a worker runs a connection test, ask again every second for its result.
    refetchInterval: (query) => (query.state.data?.items.some(checking) ? 1000 : false),
  })
  const [editing, setEditing] = useState<AIProvider | null>(null)
  const [removing, setRemoving] = useState<AIProvider | null>(null)
  const [form, setForm] = useState<Form>({ enabled: false, is_default: false, base_url: '', model: '', api_key: '' })
  const done = () => qc.invalidateQueries({ queryKey: ['ai-providers'] })

  const test = useMutation({
    mutationFn: (id: string) => api<AIProvider>('POST', `/ai/providers/${id}/test`),
    onSuccess: () => void done(),
    onError: (e) => toast('error', e.message),
  })
  const save = useMutation({
    mutationFn: () => api<AIProvider>('PUT', `/ai/providers/${editing!.id}`, { enabled: form.enabled, is_default: form.enabled && form.is_default, base_url: form.base_url.trim(), model: form.model.trim(), api_key: form.api_key.trim() }),
    onSuccess: (saved) => {
      setEditing(null)
      void done()
      // A new key or address has never been tested: test it straight away.
      if (saved.check.state === 'NONE' && testable(saved)) {
        toast('success', `${saved.label} saved. Testing the connection…`)
        test.mutate(saved.id)
      } else {
        toast('success', `${saved.label} saved.`)
      }
    },
  })
  const remove = useMutation({
    mutationFn: () => api('DELETE', `/ai/providers/${removing!.id}`),
    onSuccess: () => {
      toast('success', `${removing!.label} configuration removed.`)
      setRemoving(null)
      void done()
    },
    onError: (e) => toast('error', e.message),
  })
  const open = (p: AIProvider) => {
    save.reset()
    setForm({ enabled: p.enabled, is_default: p.is_default || (!p.enabled && !items.some((x) => x.is_default)), base_url: p.base_url_editable ? p.base_url : '', model: p.model, api_key: '' })
    setEditing(p)
  }
  const errs = fieldErrors(save.error)
  useFocusFirstInvalid(save.error)
  const items = q.data?.items ?? []
  const enabled = items.filter((p) => p.enabled)
  const fallback = enabled.find((p) => p.is_default)

  return (
    <>
      <PageHeader title="AI Providers" description="Connect the AI services Watchtower may use. API keys are encrypted before they are stored and are never shown again." />
      {q.isPending ? (
        <Card><Skeleton className="h-40 w-full" /></Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className="flex flex-col gap-4">
          <Alert tone="info" title="Optional, and used in two places">Watchtower works fully without AI. With an enabled provider (the default one when several are enabled), the Assistant page answers questions about a project from a summary of its scan results, and findings and Nmap service scans get a &ldquo;Check with AI&rdquo; button that sends the details of that one finding or host. Scans also ask the model for likely further subdomains and send it known host names, unless the tool &ldquo;AI subdomain guesses&rdquo; is switched off (Tools page, or per project). A connection test only lists the provider&rsquo;s models: it sends no prompt, no scan data, and costs nothing.</Alert>
          {!q.data.encryption_ready && <Alert tone="error" title="Keys cannot be stored">The server has no master key. Check the deployment&rsquo;s secrets volume.</Alert>}
          {enabled.length > 1 && !fallback && <Alert tone="warning" title="No default provider">More than one provider is enabled. Open Configure on the one Watchtower should use and tick &ldquo;Use as the default provider&rdquo;.</Alert>}
          <div className="grid gap-4 lg:grid-cols-2">
            {items.map((p) => (
              <ProviderCard key={p.id} p={p} canStore={q.data.encryption_ready} onConfigure={() => open(p)} onTest={() => test.mutate(p.id)} onRemove={() => setRemoving(p)} testing={test.isPending && test.variables === p.id} />
            ))}
          </div>
        </div>
      )}
      <Dialog
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing ? `Configure ${editing.label}` : ''}
        footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" type="submit" form="ai-provider-form" busy={save.isPending}>Save</Button></>}
      >
        {editing && (
          <form id="ai-provider-form" noValidate onSubmit={(e) => { e.preventDefault(); save.mutate() }} className="flex flex-col gap-4">
            {Object.keys(errs).length === 0 && <FormError error={save.error} />}
            {editing.base_url_editable && (
              <TextField
                label="Address"
                type="url"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                mono
                placeholder="http://192.168.1.20:11434"
                value={form.base_url}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                error={errs.base_url}
                hint="Where Ollama listens, as seen from the Watchtower worker. It can be on your private network. Ollama must listen on that address, not only on 127.0.0.1 (set OLLAMA_HOST=0.0.0.0 on that server)."
              />
            )}
            <TextField
              label={editing.needs_key ? 'API key' : 'Bearer token (optional)'}
              type="password"
              autoComplete="off"
              mono
              value={form.api_key}
              onChange={(e) => setForm({ ...form, api_key: e.target.value })}
              error={errs.api_key}
              hint={`${editing.key_set ? `A key is stored (${editing.key_hint}). Leave this empty to keep it, or enter a new one to replace it. ` : ''}${editing.key_help} The key is write-only: it cannot be displayed later.`}
            />
            <TextField
              label="Model"
              autoComplete="off"
              spellCheck={false}
              mono
              list={listId}
              value={form.model}
              onChange={(e) => setForm({ ...form, model: e.target.value })}
              error={errs.model}
              hint={editing.check.models.length > 0 ? `Type to search the ${editing.check.models.length} models the last connection test found. ${editing.model_hint}` : `${editing.model_hint} Save first: the connection test then lists the models you can choose from.`}
            />
            <datalist id={listId}>
              {editing.check.models.map((m) => <option key={m} value={m} />)}
            </datalist>
            <CheckField label="Enable this provider" description="Makes it available to Watchtower. Needs a model, and an API key where the provider requires one." checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked, is_default: e.target.checked && form.is_default })} />
            <CheckField label="Use as the default provider" description="The one Watchtower uses when more than one is enabled. Only one provider can be the default." checked={form.enabled && form.is_default} disabled={!form.enabled} onChange={(e) => setForm({ ...form, is_default: e.target.checked })} />
            {errs.is_default && <p className="text-[0.8125rem] text-critical">{errs.is_default}</p>}
          </form>
        )}
      </Dialog>
      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title="Remove this configuration?" footer={<><Button onClick={() => setRemoving(null)}>Cancel</Button><Button variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Remove</Button></>}>
        <p>The stored API key, model{removing?.base_url_editable ? ', address' : ''} and test result for <strong className="font-semibold">{removing?.label}</strong> are deleted, and the provider is switched off. This cannot be undone.</p>
      </Dialog>
    </>
  )
}
