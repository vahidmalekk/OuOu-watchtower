import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Outlet, useRouterState } from '@tanstack/react-router'
import { Copy, KeyRound, Plus, Users } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Alert, Button, Card, DataList, Dialog, EmptyState, ErrorState, FormError, PageHeader, SelectField, Skeleton, StatusBadge, TableRegion, Tag, TextField, cx, td, th, useFocusFirstInvalid, useToast } from '../components/ui'
import { api, ApiError, type ApiToken, type User } from '../lib/api'
import { utc } from '../lib/format'
import { useUser } from '../lib/session'

const fieldErrors = (e: unknown) => (e instanceof ApiError ? e.fields : {})

export function SettingsLayout() {
  const user = useUser()
  const path = useRouterState({ select: (s) => s.location.pathname })
  const tabs: { to: '/settings/account' | '/settings/tokens' | '/settings/users'; label: string }[] = [
    { to: '/settings/account', label: 'Account' },
    { to: '/settings/tokens', label: 'API tokens' },
    ...(user.role === 'admin' ? [{ to: '/settings/users' as const, label: 'Users' }] : []),
  ]
  return (
    <>
      <PageHeader title="Settings" description="Your account, API access and the people who can use this instance." />
      <nav aria-label="Settings sections" className="mb-6 border-b border-border">
        <ul className="-mb-px flex flex-wrap gap-1">
          {tabs.map((t) => {
            const active = path === t.to
            return (
              <li key={t.to}>
                <Link to={t.to} aria-current={active ? 'page' : undefined} className={cx('flex min-h-10 items-center border-b-2 px-3 text-[0.8125rem] font-medium', active ? 'border-accent text-text' : 'border-transparent text-muted hover:text-text')}>
                  {t.label}
                </Link>
              </li>
            )
          })}
        </ul>
      </nav>
      <Outlet />
    </>
  )
}

export function AccountSettings() {
  const user = useUser()
  const toast = useToast()
  const [form, setForm] = useState({ current: '', next: '', confirm: '' })
  const [mismatch, setMismatch] = useState('')
  const change = useMutation({
    mutationFn: () => api('POST', '/auth/password', { current_password: form.current, new_password: form.next }),
    onSuccess: () => {
      setForm({ current: '', next: '', confirm: '' })
      toast('success', 'Password changed. Your other sessions were signed out.')
    },
  })
  const errs = fieldErrors(change.error)
  useFocusFirstInvalid(change.error)
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (form.next !== form.confirm) {
      setMismatch('The two passwords do not match.')
      document.getElementById('pw-confirm')?.focus()
      return
    }
    setMismatch('')
    change.mutate()
  }
  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <Card title="Profile">
        <DataList
          items={[
            { term: 'Name', value: user.display_name },
            { term: 'E-mail', value: user.email, mono: true },
            { term: 'Role', value: <Tag>{user.role}</Tag> },
            { term: 'Last sign-in', value: `${utc(user.last_login_at)} UTC`, mono: true },
            { term: 'Member since', value: `${utc(user.created_at)} UTC`, mono: true },
          ]}
        />
      </Card>
      <Card title="Change password" description="Changing it signs out every other session of this account.">
        <form onSubmit={onSubmit} noValidate className="flex max-w-md flex-col gap-4">
          {Object.keys(errs).length === 0 && <FormError error={change.error} />}
          <TextField label="Current password" type="password" autoComplete="current-password" required value={form.current} onChange={(e) => setForm({ ...form, current: e.target.value })} error={errs.current_password} />
          <TextField label="New password" type="password" autoComplete="new-password" required value={form.next} onChange={(e) => setForm({ ...form, next: e.target.value })} error={errs.new_password} hint="At least 12 characters." />
          <TextField id="pw-confirm" label="Confirm new password" type="password" autoComplete="new-password" required value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} error={mismatch || undefined} />
          <div>
            <Button type="submit" variant="primary" busy={change.isPending}>
              Change password
            </Button>
          </div>
        </form>
      </Card>
    </div>
  )
}

export function TokenSettings() {
  const qc = useQueryClient()
  const toast = useToast()
  const tokens = useQuery({ queryKey: ['tokens'], queryFn: () => api<{ items: ApiToken[] }>('GET', '/auth/tokens') })
  const [name, setName] = useState('')
  const [days, setDays] = useState('90')
  const [created, setCreated] = useState<ApiToken | null>(null)
  const [revoking, setRevoking] = useState<ApiToken | null>(null)
  const create = useMutation({
    mutationFn: () => api<ApiToken>('POST', '/auth/tokens', { name: name.trim(), ...(days ? { expires_in_days: Number(days) } : {}) }),
    onSuccess: (t) => {
      setCreated(t)
      setName('')
      void qc.invalidateQueries({ queryKey: ['tokens'] })
    },
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api('DELETE', `/auth/tokens/${id}`),
    onSuccess: () => {
      toast('success', 'Token revoked. It can no longer be used.')
      setRevoking(null)
      void qc.invalidateQueries({ queryKey: ['tokens'] })
    },
    onError: (e) => toast('error', e.message),
  })
  const errs = fieldErrors(create.error)
  useFocusFirstInvalid(create.error)
  const copy = async () => {
    if (!created?.token) return
    try {
      await navigator.clipboard.writeText(created.token)
      toast('success', 'Token copied to the clipboard.')
    } catch {
      toast('error', 'Copying failed. Select the token text and copy it manually.')
    }
  }
  return (
    <div className="flex flex-col gap-6">
      {created?.token && (
        <Alert tone="success" title={`Token “${created.name}” created — copy it now`} live>
          <p>This is the only time the token is shown. Store it in a secret manager.</p>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <code className="max-w-full overflow-x-auto rounded border border-border bg-bg px-2 py-1.5 font-mono text-[0.75rem] whitespace-nowrap text-text">{created.token}</code>
            <Button size="sm" icon={Copy} onClick={() => void copy()}>
              Copy token
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
              I have stored it
            </Button>
          </div>
        </Alert>
      )}
      <Card title="Create an API token" description="For the CLI and automation. A token has the same role as your account.">
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
          className="flex flex-wrap items-start gap-4"
        >
          <div className="w-full sm:w-72">
            <TextField label="Token name" required value={name} onChange={(e) => setName(e.target.value)} error={errs.name} hint="For example: ci-pipeline" maxLength={60} />
          </div>
          <div className="w-full sm:w-48">
            <SelectField label="Expires" value={days} onChange={(e) => setDays(e.target.value)} error={errs.expires_in_days}>
              <option value="30">In 30 days</option>
              <option value="90">In 90 days</option>
              <option value="365">In 1 year</option>
              <option value="">Never</option>
            </SelectField>
          </div>
          <div className="pt-[1.6875rem]">
            <Button type="submit" variant="primary" icon={Plus} busy={create.isPending}>
              Create token
            </Button>
          </div>
          {Object.keys(errs).length === 0 && create.error && (
            <div className="w-full">
              <FormError error={create.error} />
            </div>
          )}
        </form>
      </Card>
      <Card title="Active tokens" flush>
        {tokens.isPending ? (
          <div className="flex flex-col gap-2.5 p-4">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-full" />
          </div>
        ) : tokens.error ? (
          <ErrorState error={tokens.error} onRetry={() => void tokens.refetch()} />
        ) : tokens.data.items.length === 0 ? (
          <EmptyState icon={KeyRound} title="No API tokens">Create a token above to use the REST API or CLI without a browser session.</EmptyState>
        ) : (
          <TableRegion label="Active API tokens">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={th}>Name</th>
                  <th scope="col" className={th}>Token</th>
                  <th scope="col" className={th}>Created (UTC)</th>
                  <th scope="col" className={th}>Expires (UTC)</th>
                  <th scope="col" className={th}>Last used (UTC)</th>
                  <th scope="col" className={th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {tokens.data.items.map((t) => (
                  <tr key={t.id}>
                    <th scope="row" className={td + ' text-left font-medium'}>{t.name}</th>
                    <td className={td + ' font-mono text-muted'}>{t.prefix}…</td>
                    <td className={td + ' num font-mono text-muted'}>{utc(t.created_at)}</td>
                    <td className={td + ' num font-mono text-muted'}>{t.expires_at ? utc(t.expires_at) : 'never'}</td>
                    <td className={td + ' num font-mono text-muted'}>{t.last_used_at ? utc(t.last_used_at) : 'never'}</td>
                    <td className={td + ' text-right'}>
                      <Button size="sm" variant="danger" onClick={() => setRevoking(t)} aria-label={`Revoke token ${t.name}`}>
                        Revoke
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableRegion>
        )}
      </Card>
      <Dialog
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        title="Revoke API token?"
        footer={
          <>
            <Button onClick={() => setRevoking(null)}>Cancel</Button>
            <Button variant="danger" busy={revoke.isPending} onClick={() => revoking && revoke.mutate(revoking.id)}>
              Revoke token
            </Button>
          </>
        }
      >
        <p>
          Anything using <strong className="font-semibold">{revoking?.name}</strong> will stop working immediately. This cannot be undone.
        </p>
      </Dialog>
    </div>
  )
}

export function UserSettings() {
  const me = useUser()
  const qc = useQueryClient()
  const toast = useToast()
  const users = useQuery({ queryKey: ['users'], queryFn: () => api<{ items: User[] }>('GET', '/users') })
  const [adding, setAdding] = useState(false)
  const [form, setForm] = useState({ display_name: '', email: '', role: 'viewer', password: '' })
  const create = useMutation({
    mutationFn: () => api<User>('POST', '/users', { ...form, display_name: form.display_name.trim(), email: form.email.trim() }),
    onSuccess: (u) => {
      toast('success', `Account for ${u.email} created.`)
      setAdding(false)
      setForm({ display_name: '', email: '', role: 'viewer', password: '' })
      void qc.invalidateQueries({ queryKey: ['users'] })
    },
  })
  const update = useMutation({
    mutationFn: (v: { id: string; patch: Partial<Pick<User, 'role' | 'status'>> }) => api<User>('PATCH', `/users/${v.id}`, v.patch),
    onSuccess: (u) => {
      toast('success', `${u.email} updated: role ${u.role}, ${u.status}.`)
      void qc.invalidateQueries({ queryKey: ['users'] })
    },
    onError: (e) => toast('error', e.message),
  })
  const errs = fieldErrors(create.error)
  useFocusFirstInvalid(create.error, '#add-user-form')
  const closeAdd = () => {
    setAdding(false)
    create.reset()
  }
  return (
    <>
      <Card
        title="Users"
        description="Viewers can read. Operators will manage projects and scans. Administrators manage users and settings."
        flush
        actions={
          <Button size="sm" variant="primary" icon={Plus} onClick={() => setAdding(true)}>
            Add user
          </Button>
        }
      >
        {users.isPending ? (
          <div className="flex flex-col gap-2.5 p-4">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-full" />
          </div>
        ) : users.error ? (
          <ErrorState error={users.error} onRetry={() => void users.refetch()} />
        ) : users.data.items.length === 0 ? (
          <EmptyState icon={Users} title="No users" />
        ) : (
          <TableRegion label="Users">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={th}>User</th>
                  <th scope="col" className={th}>Role</th>
                  <th scope="col" className={th}>Status</th>
                  <th scope="col" className={th}>Last sign-in (UTC)</th>
                  <th scope="col" className={th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {users.data.items.map((u) => {
                  const self = u.id === me.id
                  return (
                    <tr key={u.id}>
                      <th scope="row" className={td + ' text-left font-normal'}>
                        <span className="font-medium">{u.display_name}</span>
                        {self && <span className="ml-2 text-[0.75rem] text-muted">(you)</span>}
                        <span className="block font-mono text-[0.75rem] text-muted">{u.email}</span>
                      </th>
                      <td className={td}>
                        <label className="sr-only" htmlFor={`role-${u.id}`}>
                          Role of {u.email}
                        </label>
                        <select
                          id={`role-${u.id}`}
                          value={u.role}
                          disabled={self || update.isPending}
                          onChange={(e) => update.mutate({ id: u.id, patch: { role: e.target.value as User['role'] } })}
                          className="min-h-8 rounded-md border border-border-strong bg-bg px-2 text-[0.8125rem] disabled:opacity-60"
                        >
                          <option value="viewer">viewer</option>
                          <option value="operator">operator</option>
                          <option value="admin">admin</option>
                        </select>
                      </td>
                      <td className={td}>
                        <StatusBadge status={u.status} />
                      </td>
                      <td className={td + ' num font-mono text-muted'}>{u.last_login_at ? utc(u.last_login_at) : 'never'}</td>
                      <td className={td + ' text-right'}>
                        {!self && (
                          <Button
                            size="sm"
                            variant={u.status === 'active' ? 'danger' : 'secondary'}
                            disabled={update.isPending}
                            onClick={() => update.mutate({ id: u.id, patch: { status: u.status === 'active' ? 'disabled' : 'active' } })}
                            aria-label={`${u.status === 'active' ? 'Disable' : 'Enable'} ${u.email}`}
                          >
                            {u.status === 'active' ? 'Disable' : 'Enable'}
                          </Button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </TableRegion>
        )}
      </Card>
      <Dialog
        open={adding}
        onClose={closeAdd}
        title="Add user"
        footer={
          <>
            <Button onClick={closeAdd}>Cancel</Button>
            <Button variant="primary" type="submit" form="add-user-form" busy={create.isPending}>
              Create user
            </Button>
          </>
        }
      >
        <form
          id="add-user-form"
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
          className="flex flex-col gap-4"
        >
          {Object.keys(errs).length === 0 && <FormError error={create.error} />}
          <TextField label="Name" autoComplete="off" required value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} error={errs.display_name} />
          <TextField label="E-mail address" type="email" autoComplete="off" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} error={errs.email} />
          <SelectField label="Role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} error={errs.role}>
            <option value="viewer">Viewer — read only</option>
            <option value="operator">Operator — manage projects and scans</option>
            <option value="admin">Administrator — full access</option>
          </SelectField>
          <TextField label="Initial password" type="password" autoComplete="new-password" required value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} error={errs.password} hint="At least 12 characters. Share it over a secure channel; the user should change it after signing in." />
        </form>
      </Dialog>
    </>
  )
}
