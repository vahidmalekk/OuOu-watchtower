// Design-system primitives. Every interactive element is a native control with a visible focus
// ring; status is always icon + text, never colour alone.
import {
  Ban,
  Check,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleDot,
  CircleHelp,
  CircleSlash,
  CircleX,
  Clock,
  Diamond,
  Hourglass,
  Info,
  LoaderCircle,
  Minus,
  Octagon,
  Send,
  Triangle,
  TriangleAlert,
  X,
  type LucideIcon,
} from 'lucide-react'
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react'

export function cx(...parts: (string | false | null | undefined)[]) {
  return parts.filter(Boolean).join(' ')
}

/* ---------- Button ---------- */

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  size?: 'sm' | 'md'
  busy?: boolean
  icon?: LucideIcon
}

export function Button({ variant = 'secondary', size = 'md', busy, icon: Icon, children, className, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={cx(
        'inline-flex items-center justify-center gap-2 rounded-md border font-medium whitespace-nowrap transition-colors',
        'disabled:cursor-not-allowed disabled:opacity-60',
        size === 'sm' ? 'min-h-8 px-2.5 text-[0.8125rem]' : 'min-h-10 px-4 text-sm',
        variant === 'primary' && 'wt-shiny',
        variant === 'secondary' && 'border-border-strong bg-surface text-text hover:bg-raised',
        variant === 'ghost' && 'border-transparent text-muted hover:bg-raised hover:text-text',
        variant === 'danger' && 'border-critical bg-transparent text-critical hover:bg-raised',
        className,
      )}
    >
      {variant === 'primary' ? (
        // The primary button's moving light needs its content in an element of its own (see .wt-shiny).
        <span className="wt-shiny-label inline-flex items-center justify-center gap-2">
          {busy ? <LoaderCircle aria-hidden className="wt-spin size-4" /> : Icon ? <Icon aria-hidden className="size-4" /> : null}
          {children}
        </span>
      ) : (
        <>
          {busy ? <LoaderCircle aria-hidden className="wt-spin size-4" /> : Icon ? <Icon aria-hidden className="size-4" /> : null}
          {children}
        </>
      )}
    </button>
  )
}

/* ---------- Form fields ---------- */

type FieldBase = { label: string; hint?: ReactNode; error?: string }

function FieldShell({ id, label, hint, error, children }: FieldBase & { id: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-[0.8125rem] font-medium text-text">
        {label}
      </label>
      {children}
      {hint && !error && (
        <p id={`${id}-hint`} className="text-[0.8125rem] text-muted">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${id}-error`} className="flex items-start gap-1.5 text-[0.8125rem] text-critical">
          <CircleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" />
          <span>{error}</span>
        </p>
      )}
    </div>
  )
}

const controlClass =
  'min-h-10 w-full rounded-md border border-border-strong bg-bg px-3 text-sm text-text placeholder:text-subtle ' +
  'aria-[invalid=true]:border-critical disabled:opacity-60'

export function TextField({ label, hint, error, mono, className, id: idProp, ...rest }: FieldBase & InputHTMLAttributes<HTMLInputElement> & { mono?: boolean }) {
  const auto = useId()
  const id = idProp ?? auto
  return (
    <FieldShell id={id} label={label} hint={hint} error={error}>
      <input
        id={id}
        {...rest}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        className={cx(controlClass, mono && 'font-mono', className)}
      />
    </FieldShell>
  )
}

export function SelectField({ label, hint, error, children, className, id: idProp, ...rest }: FieldBase & SelectHTMLAttributes<HTMLSelectElement>) {
  const auto = useId()
  const id = idProp ?? auto
  return (
    <FieldShell id={id} label={label} hint={hint} error={error}>
      <select
        id={id}
        {...rest}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        className={cx(controlClass, className)}
      >
        {children}
      </select>
    </FieldShell>
  )
}

export function TextAreaField({ label, hint, error, mono, className, id: idProp, ...rest }: FieldBase & TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  const auto = useId()
  const id = idProp ?? auto
  return (
    <FieldShell id={id} label={label} hint={hint} error={error}>
      <textarea
        id={id}
        spellCheck={false}
        {...rest}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        className={cx(controlClass, 'min-h-24 py-2 leading-relaxed', mono && 'font-mono text-[0.8125rem]', className)}
      />
    </FieldShell>
  )
}

/** A native checkbox with its label and optional description; the whole row is the click target. */
export function CheckField({ label, description, className, id: idProp, ...rest }: { label: ReactNode; description?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const auto = useId()
  const id = idProp ?? auto
  return (
    <div className={cx('flex items-start gap-3', className)}>
      <input id={id} type={rest.type ?? 'checkbox'} {...rest} aria-describedby={description ? `${id}-desc` : undefined} className="mt-0.5 size-4 shrink-0 accent-accent disabled:opacity-60" />
      <div className="min-w-0">
        <label htmlFor={id} className="text-[0.8125rem] font-medium text-text">
          {label}
        </label>
        {description && (
          <p id={`${id}-desc`} className="text-[0.8125rem] text-muted">
            {description}
          </p>
        )}
      </div>
    </div>
  )
}

/* ---------- Feedback ---------- */

const alertTone = {
  error: { icon: CircleX, cls: 'border-critical text-critical' },
  warning: { icon: TriangleAlert, cls: 'border-warning text-warning' },
  success: { icon: CircleCheck, cls: 'border-success text-success' },
  info: { icon: Info, cls: 'border-border-strong text-link' },
} as const

export function Alert({ tone = 'info', title, children, live, id }: { tone?: keyof typeof alertTone; title: string; children?: ReactNode; live?: boolean; id?: string }) {
  const { icon: Icon, cls } = alertTone[tone]
  return (
    <div id={id} role={live ? (tone === 'error' ? 'alert' : 'status') : undefined} tabIndex={live ? -1 : undefined} className={cx('flex gap-3 rounded-md border bg-surface p-3', cls)}>
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 text-text">
        <p className="font-medium">{title}</p>
        {children && <div className="mt-1 text-[0.8125rem] text-muted">{children}</div>}
      </div>
    </div>
  )
}

export function Spinner({ label = 'Loading' }: { label?: string }) {
  return (
    <span role="status" className="inline-flex items-center gap-2 text-muted">
      <LoaderCircle aria-hidden className="wt-spin size-4" />
      <span>{label}…</span>
    </span>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return <span aria-hidden className={cx('wt-skeleton block', className)} />
}

export function EmptyState({ icon: Icon, title, children }: { icon: LucideIcon; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-10 text-center">
      <Icon aria-hidden className="size-6 text-subtle" />
      <p className="font-medium text-text">{title}</p>
      {children && <div className="max-w-md text-[0.8125rem] text-muted">{children}</div>}
    </div>
  )
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : 'Something went wrong.'
  const ref = (error as { correlationId?: string } | null)?.correlationId
  return (
    <div className="p-4">
      <Alert tone="error" title="This could not be loaded" live>
        <p>{message}</p>
        {ref && (
          <p className="mt-1">
            Reference: <code className="font-mono text-text">{ref}</code>
          </p>
        )}
        {onRetry && (
          <div className="mt-3">
            <Button size="sm" onClick={onRetry}>
              Try again
            </Button>
          </div>
        )}
      </Alert>
    </div>
  )
}

/* ---------- Status ---------- */

const statusStyle: Record<string, { icon: LucideIcon; cls: string; label: string }> = {
  ok: { icon: CircleCheck, cls: 'text-success', label: 'Operational' },
  success: { icon: Check, cls: 'text-success', label: 'Success' },
  degraded: { icon: TriangleAlert, cls: 'text-warning', label: 'Degraded' },
  failure: { icon: X, cls: 'text-critical', label: 'Failure' },
  denied: { icon: CircleAlert, cls: 'text-warning', label: 'Denied' },
  down: { icon: CircleX, cls: 'text-critical', label: 'Down' },
  not_implemented: { icon: Minus, cls: 'text-muted', label: 'Not available yet' },
  pending: { icon: Clock, cls: 'text-muted', label: 'Pending' },
  active: { icon: CircleCheck, cls: 'text-success', label: 'Active' },
  disabled: { icon: Minus, cls: 'text-muted', label: 'Disabled' },
  inactive: { icon: CircleSlash, cls: 'text-muted', label: 'Inactive' },
  paused: { icon: Minus, cls: 'text-muted', label: 'Paused' },
  archived: { icon: Minus, cls: 'text-muted', label: 'Archived' },
  verified: { icon: CircleCheck, cls: 'text-success', label: 'Verified' },
  unverified: { icon: CircleHelp, cls: 'text-muted', label: 'Unverified' },
  in_scope: { icon: CircleDot, cls: 'text-link', label: 'In scope' },
  out_of_scope: { icon: CircleDashed, cls: 'text-muted', label: 'Out of scope' },
  excluded: { icon: Ban, cls: 'text-warning', label: 'Excluded' },
  // Scan and tool-execution states
  QUEUED: { icon: Hourglass, cls: 'text-muted', label: 'Queued' },
  PENDING: { icon: CircleDashed, cls: 'text-muted', label: 'Pending' },
  RUNNING: { icon: LoaderCircle, cls: 'text-link', label: 'Running' },
  SENDING: { icon: Send, cls: 'text-link', label: 'Sending' },
  COMPLETED: { icon: CircleCheck, cls: 'text-success', label: 'Completed' },
  DELIVERED: { icon: CircleCheck, cls: 'text-success', label: 'Delivered' },
  PARTIALLY_COMPLETED: { icon: TriangleAlert, cls: 'text-warning', label: 'Partially completed' },
  FAILED: { icon: CircleX, cls: 'text-critical', label: 'Failed' },
  DEAD: { icon: CircleX, cls: 'text-critical', label: 'Gave up' },
  CANCELLED: { icon: CircleSlash, cls: 'text-muted', label: 'Cancelled' },
  TIMED_OUT: { icon: Clock, cls: 'text-critical', label: 'Timed out' },
  SKIPPED: { icon: Minus, cls: 'text-muted', label: 'Skipped' },
  missing: { icon: CircleX, cls: 'text-critical', label: 'Not installed' },
  version_mismatch: { icon: TriangleAlert, cls: 'text-warning', label: 'Version differs' },
  unknown: { icon: CircleHelp, cls: 'text-muted', label: 'Unknown' },
}

// Severity: a distinct icon shape per level, plus the word — never colour alone.
const severityStyle: Record<string, { icon: LucideIcon; cls: string; label: string }> = {
  critical: { icon: Octagon, cls: 'text-critical', label: 'Critical' },
  high: { icon: Triangle, cls: 'text-warning', label: 'High' },
  medium: { icon: Diamond, cls: 'text-accent', label: 'Medium' },
  low: { icon: CircleDot, cls: 'text-link', label: 'Low' },
  info: { icon: Info, cls: 'text-muted', label: 'Info' },
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severityStyle[severity] ?? severityStyle.info!
  const Icon = s.icon
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-[0.8125rem] font-medium whitespace-nowrap', s.cls)}>
      <Icon aria-hidden className="size-3.5 shrink-0" />
      <span>{s.label}</span>
    </span>
  )
}

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const s = statusStyle[status] ?? { icon: Info, cls: 'text-muted', label: status }
  const Icon = s.icon
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-[0.8125rem] font-medium whitespace-nowrap', s.cls)}>
      <Icon aria-hidden className={cx('size-3.5 shrink-0', status === 'RUNNING' && 'wt-spin')} />
      <span>{label ?? s.label}</span>
    </span>
  )
}

/** A headline number that links to the list it was counted from. */
export function Stat({ label, value, hint, children }: { label: string; value: ReactNode; hint?: ReactNode; children?: ReactNode }) {
  return (
    <div className="rounded-lg border border-border bg-surface p-4">
      <p className="text-[0.8125rem] text-muted">{label}</p>
      <p className="num mt-1 font-mono text-2xl font-semibold tracking-tight text-text">{value}</p>
      {hint && <p className="mt-1 text-[0.75rem] text-muted">{hint}</p>}
      {children}
    </div>
  )
}

export function Tag({ children }: { children: ReactNode }) {
  return <span className="inline-flex items-center rounded border border-border-strong px-1.5 py-px font-mono text-[0.6875rem] tracking-wide text-muted uppercase">{children}</span>
}

/* ---------- Layout ---------- */

export function Card({ title, description, actions, children, className, flush }: { title?: string; description?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; flush?: boolean }) {
  const id = useId()
  return (
    <section aria-labelledby={title ? id : undefined} className={cx('rounded-lg border border-border bg-surface', className)}>
      {title && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-3">
          <div className="min-w-0">
            <h2 id={id} className="text-sm font-semibold text-text">
              {title}
            </h2>
            {description && <p className="mt-0.5 text-[0.8125rem] text-muted">{description}</p>}
          </div>
          {actions}
        </header>
      )}
      <div className={flush ? '' : 'p-4'}>{children}</div>
    </section>
  )
}

/** Page heading. Sets the document title and moves focus to the heading on navigation (WCAG 2.4.3). */
export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} · Watchtower`
    ref.current?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }, [title])
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 ref={ref} tabIndex={-1} className="-mx-1 w-fit rounded px-1 text-xl font-semibold tracking-tight text-text">
          {title}
        </h1>
        {description && <p className="mt-1 text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function DataList({ items }: { items: { term: string; value: ReactNode; mono?: boolean }[] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-6 gap-y-2.5 text-[0.8125rem]">
      {items.map((it) => (
        <div key={it.term} className="contents">
          <dt className="text-muted">{it.term}</dt>
          <dd className={cx('min-w-0 break-words text-text', it.mono && 'num font-mono')}>{it.value}</dd>
        </div>
      ))}
    </dl>
  )
}

export const th = 'border-b border-border px-4 py-2 text-left text-[0.75rem] font-medium tracking-wide text-muted uppercase whitespace-nowrap'
export const td = 'border-b border-border px-4 py-2.5 align-top text-[0.8125rem]'

/** Horizontally scrollable, keyboard-focusable table region (WCAG 1.4.10 / 2.1.1).
 *  `relative` makes it the containing block, so visually hidden (absolutely positioned) header text
 *  inside the table is clipped with it instead of widening the page.
 *  Its name gets a " table" suffix so it never duplicates the enclosing card's landmark name. */
export function TableRegion({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div role="region" aria-label={`${label} table`} tabIndex={0} className="relative overflow-x-auto">
      {children}
    </div>
  )
}

/* ---------- Dialog (native <dialog>: focus trap, Escape and focus restore come from the browser) ---------- */

export function Dialog({ open, onClose, title, children, footer }: { open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) d.showModal()
    if (!open && d.open) d.close()
  }, [open])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === ref.current) onClose()
      }}
      className="m-auto w-[min(34rem,calc(100vw-2rem))] rounded-lg border border-border-strong bg-surface p-0 text-text shadow-2xl"
    >
      {open && (
        <div className="flex max-h-[85dvh] flex-col">
          <header className="flex items-center justify-between gap-4 border-b border-border px-5 py-3.5">
            <h2 id={id} className="text-base font-semibold">
              {title}
            </h2>
            <Button variant="ghost" size="sm" aria-label="Close dialog" onClick={onClose} icon={X} />
          </header>
          <div className="overflow-y-auto px-5 py-4">{children}</div>
          {footer && <footer className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3.5">{footer}</footer>}
        </div>
      )}
    </dialog>
  )
}

/* ---------- Toasts: a polite live region for confirmations ---------- */

type Toast = { id: number; tone: 'success' | 'error'; text: string }
const ToastContext = createContext<(tone: Toast['tone'], text: string) => void>(() => {})

export function useToast() {
  return useContext(ToastContext)
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const next = useRef(1)
  const push = useCallback((tone: Toast['tone'], text: string) => {
    const id = next.current++
    setToasts((t) => [...t.slice(-2), { id, tone, text }])
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 8000)
  }, [])
  const value = useMemo(() => push, [push])
  return (
    <ToastContext.Provider value={value}>
      {children}
      <div aria-live="polite" aria-atomic="false" className="pointer-events-none fixed inset-x-0 bottom-4 z-50 flex flex-col items-center gap-2 px-4">
        {toasts.map((t) => (
          <div key={t.id} className="pointer-events-auto flex max-w-md items-start gap-3 rounded-md border border-border-strong bg-raised px-3.5 py-2.5 shadow-lg">
            {t.tone === 'success' ? <CircleCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-success" /> : <CircleX aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" />}
            <p className="text-[0.8125rem] text-text">
              <span className="sr-only">{t.tone === 'success' ? 'Success: ' : 'Error: '}</span>
              {t.text}
            </p>
            <button type="button" aria-label="Dismiss notification" onClick={() => setToasts((x) => x.filter((y) => y.id !== t.id))} className="-m-1 grid size-6 place-items-center rounded text-muted hover:text-text">
              <X aria-hidden className="size-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}

/** After a failed submit, move focus to the first field the server rejected (WCAG 3.3.1). */
export function useFocusFirstInvalid(trigger: unknown, scope = '') {
  useEffect(() => {
    if (trigger) document.querySelector<HTMLElement>(`${scope} [aria-invalid="true"]`.trim())?.focus()
  }, [trigger, scope])
}

/** Summary shown above a form after a failed submit; receives focus so the failure is announced. */
export function FormError({ error }: { error: unknown }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (error) ref.current?.focus()
  }, [error])
  if (!error) return null
  const message = error instanceof Error ? error.message : 'The request failed.'
  return (
    <div ref={ref} tabIndex={-1} role="alert" className="rounded-md">
      <Alert tone="error" title={message} />
    </div>
  )
}
