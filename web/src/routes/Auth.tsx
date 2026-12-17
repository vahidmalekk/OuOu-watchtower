import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowLeft } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Brand } from '../components/Brand'
import { KineticGrid } from '../components/KineticGrid'
import { Alert, Button, FormError, Spinner, TextField, cx, useFocusFirstInvalid } from '../components/ui'
import { api, ApiError, setCsrfToken, type Session } from '../lib/api'
import { sessionQuery, setupStatusQuery } from '../lib/session'

// backdrop: the sign-in page has the moving grid behind it and a way back to the landing page.
function AuthLayout({ title, intro, children, backdrop }: { title: string; intro: ReactNode; children: ReactNode; backdrop?: boolean }) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} · Watchtower`
    ref.current?.focus()
  }, [title])
  return (
    <div className={cx('relative grid min-h-dvh place-items-center px-4 pb-10', backdrop ? 'pt-20' : 'pt-10')}>
      {backdrop && <KineticGrid />}
      {backdrop && (
        <nav aria-label="Back to the landing page" className="absolute top-4 left-4 z-10 sm:top-6 sm:left-6">
          <Link to="/welcome" aria-label="Back to the landing page" className="inline-flex min-h-10 items-center gap-2 rounded-md bg-accent px-4 text-sm font-medium text-on-accent transition-[filter] hover:brightness-110">
            <ArrowLeft aria-hidden className="size-4" />
            Back
          </Link>
        </nav>
      )}
      <main className="relative z-10 w-full max-w-[26rem]">
        <div className="mb-8 flex justify-center">
          <Brand />
        </div>
        <div className="rounded-lg border border-border bg-surface p-6 sm:p-7">
          <h1 ref={ref} tabIndex={-1} className="text-lg font-semibold tracking-tight">
            {title}
          </h1>
          <div className="mt-1.5 mb-6 text-[0.8125rem] text-muted">{intro}</div>
          {children}
        </div>
        {!backdrop && <p className="mt-6 text-center text-[0.75rem] text-subtle">Use Watchtower only against assets you are authorized to assess.</p>}
      </main>
    </div>
  )
}

export function LoginPage() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const setup = useQuery(setupStatusQuery)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const justSetUp = new URLSearchParams(window.location.search).get('setup') === 'done'

  useEffect(() => {
    if (setup.data?.setup_required) void navigate({ to: '/setup', replace: true })
  }, [setup.data, navigate])

  const login = useMutation({
    mutationFn: () => api<Session>('POST', '/auth/login', { email, password }),
    onSuccess: (s) => {
      setCsrfToken(s.csrf_token ?? '')
      qc.setQueryData(sessionQuery.queryKey, s)
      void navigate({ to: '/', replace: true })
    },
  })
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    login.mutate()
  }
  return (
    <AuthLayout title="Sign in" intro="Enter the credentials of your Watchtower account." backdrop>
      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
        {justSetUp && !login.error && <Alert tone="success" title="Administrator account created" live>Sign in with the e-mail address and password you just chose.</Alert>}
        {setup.error && <Alert tone="warning" title="Server status could not be checked">{(setup.error as Error).message}</Alert>}
        <FormError error={login.error} />
        <TextField label="E-mail address" type="email" name="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
        <TextField label="Password" type="password" name="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        <Button type="submit" variant="primary" busy={login.isPending} className="mt-1 w-full">
          Sign in
        </Button>
      </form>
    </AuthLayout>
  )
}

export function SetupPage() {
  const setup = useQuery(setupStatusQuery)
  const [form, setForm] = useState({ setup_token: '', display_name: '', email: '', password: '', confirm: '' })
  const [mismatch, setMismatch] = useState('')
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }))

  const create = useMutation({
    mutationFn: () => api('POST', '/setup', { setup_token: form.setup_token.trim(), display_name: form.display_name.trim(), email: form.email.trim(), password: form.password }),
    onSuccess: () => {
      window.location.assign('/login?setup=done')
    },
  })
  const fields = create.error instanceof ApiError ? create.error.fields : {}
  useFocusFirstInvalid(create.error)
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (form.password !== form.confirm) {
      setMismatch('The two passwords do not match.')
      document.getElementById('setup-confirm')?.focus()
      return
    }
    setMismatch('')
    create.mutate()
  }

  if (setup.isPending) {
    return (
      <AuthLayout title="First-run setup" intro="Checking the server…">
        <Spinner label="Checking setup status" />
      </AuthLayout>
    )
  }
  if (setup.data && !setup.data.setup_required) {
    return (
      <AuthLayout title="Setup is complete" intro="An administrator account already exists. Setup can only be run once.">
        <Link to="/login" className="font-medium text-link underline underline-offset-2">
          Go to sign in
        </Link>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout
      title="First-run setup"
      intro={
        <>
          Create the first administrator. You need the one-time setup code that the server generated; print it with:
          <code className="mt-2 block overflow-x-auto rounded border border-border bg-bg px-2 py-1.5 font-mono text-[0.75rem] whitespace-nowrap text-text">docker compose logs api | grep one_time_setup_code</code>
        </>
      }
    >
      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
        {setup.error && <Alert tone="warning" title="Server status could not be checked">{(setup.error as Error).message}</Alert>}
        <FormError error={create.error} />
        <TextField label="One-time setup code" name="setup_token" mono autoComplete="off" spellCheck={false} required value={form.setup_token} onChange={set('setup_token')} error={fields.setup_token} />
        <TextField label="Your name" name="display_name" autoComplete="name" required value={form.display_name} onChange={set('display_name')} error={fields.display_name} />
        <TextField label="E-mail address" type="email" name="email" autoComplete="username" required value={form.email} onChange={set('email')} error={fields.email} hint="Used to sign in. Watchtower does not send e-mail." />
        <TextField label="Password" type="password" name="password" autoComplete="new-password" required value={form.password} onChange={set('password')} error={fields.password} hint="At least 12 characters. A long passphrase is best; no special characters are required." />
        <TextField id="setup-confirm" label="Confirm password" type="password" name="confirm" autoComplete="new-password" required value={form.confirm} onChange={set('confirm')} error={mismatch || undefined} />
        <Button type="submit" variant="primary" busy={create.isPending} className="mt-1 w-full">
          Create administrator
        </Button>
      </form>
    </AuthLayout>
  )
}
