import { ChevronDown, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import { useId, type InputHTMLAttributes, type ReactNode } from 'react'
import { cx } from './ui'

/**
 * The strip of filters above a list: an optional search box, then one compact control per filter.
 * A filter that narrows the list is tinted, so what is active can be seen at a glance.
 */
export function FilterBar({ label, search, active, onReset, children }: { label: string; search?: ReactNode; active?: number; onReset?: () => void; children?: ReactNode }) {
  return (
    <form role="search" aria-label={label} onSubmit={(e) => e.preventDefault()} className="flex flex-col gap-3 border-b border-border p-4">
      {search}
      {(children || onReset) && (
        <div className="flex flex-wrap items-center gap-2">
          {children}
          {onReset && Boolean(active) && (
            <button type="button" onClick={onReset} className="inline-flex min-h-9 items-center gap-1.5 rounded-full px-3 text-[0.8125rem] font-medium text-link hover:bg-raised focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
              <X aria-hidden className="size-3.5" />
              Clear {active === 1 ? 'filter' : `${active} filters`}
            </button>
          )}
        </div>
      )}
    </form>
  )
}

/** The wide search box of a filter bar. */
export function FilterSearch({ label, value, onChange, placeholder, mono }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; mono?: boolean }) {
  const id = useId()
  return (
    <div className="relative">
      <label htmlFor={id} className="sr-only">{label}</label>
      <Search aria-hidden className="pointer-events-none absolute top-1/2 left-3.5 size-4 -translate-y-1/2 text-muted" />
      <input
        id={id}
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={cx(
          'wt-search h-11 w-full rounded-xl border border-border bg-bg pr-10 pl-10 text-sm text-text placeholder:text-subtle',
          'transition-colors hover:border-border-strong focus-visible:border-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
          mono && 'font-mono',
        )}
      />
      {value && (
        <button type="button" onClick={() => onChange('')} aria-label="Clear text" className="absolute top-1/2 right-2 inline-flex size-7 -translate-y-1/2 items-center justify-center rounded-full text-muted hover:bg-raised hover:text-text focus-visible:outline-2 focus-visible:outline-focus">
          <X aria-hidden className="size-4" />
        </button>
      )}
    </div>
  )
}

const pill = 'relative inline-flex h-9 max-w-full items-center gap-1.5 rounded-full border text-[0.8125rem] transition-colors focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus'
const pillIdle = 'border-border bg-surface hover:border-border-strong hover:bg-raised'
const pillActive = 'border-accent bg-accent/10'

export type FilterOption = { value: string; label: string; short?: string }

/**
 * One choice filter, shown as "Label  Value ⌄". The control is the browser's own menu laid over the
 * pill, so keyboard, screen reader and touch behaviour are the platform's.
 */
export function FilterSelect({ label, value, onChange, options, neutral = '', title }: { label: string; value: string; onChange: (v: string) => void; options: FilterOption[]; neutral?: string; title?: string }) {
  const id = useId()
  const current = options.find((o) => o.value === value)
  const active = value !== neutral
  return (
    <div className={cx(pill, 'pr-8 pl-3.5', active ? pillActive : pillIdle)} title={title}>
      <label htmlFor={id} className="text-muted">{label}</label>
      <span aria-hidden className={cx('truncate font-medium', active ? 'text-text' : 'text-text')}>{current ? current.short ?? current.label : value}</span>
      <ChevronDown aria-hidden className="pointer-events-none absolute right-2.5 size-4 text-muted" />
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className="absolute inset-0 h-full w-full cursor-pointer appearance-none rounded-full opacity-0">
        {!current && <option value={value}>{value}</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    </div>
  )
}

/** One typed filter (a port, a status code), shown as a pill with the field inside. */
export function FilterInput({ label, value, onChange, hint, mono, width = 'w-24', ...rest }: { label: string; value: string; onChange: (v: string) => void; hint?: string; mono?: boolean; width?: string } & Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'>) {
  const id = useId()
  return (
    <div className={cx(pill, 'pl-3.5', value ? pillActive + ' pr-1' : pillIdle + ' pr-3')} title={hint}>
      <label htmlFor={id} className="whitespace-nowrap text-muted">{label}</label>
      <input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={hint ? id + '-hint' : undefined}
        className={cx('h-full min-w-0 bg-transparent font-medium text-text outline-none placeholder:font-normal placeholder:text-subtle', width, mono && 'font-mono')}
        {...rest}
      />
      {hint && <span id={id + '-hint'} className="sr-only">{hint}</span>}
      {value && (
        <button type="button" onClick={() => onChange('')} aria-label="Remove this filter" className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-muted hover:bg-raised hover:text-text focus-visible:outline-2 focus-visible:outline-focus">
          <X aria-hidden className="size-3.5" />
        </button>
      )}
    </div>
  )
}

/** The page numbers to offer: first, last, and the pages around the current one. 0 stands for a gap. */
export function pageNumbers(page: number, pages: number): number[] {
  if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1)
  const out = [1]
  const from = Math.max(2, Math.min(page - 1, pages - 4))
  const to = Math.min(pages - 1, Math.max(page + 1, 5))
  if (from > 2) out.push(0)
  for (let p = from; p <= to; p++) out.push(p)
  if (to < pages - 1) out.push(0)
  out.push(pages)
  return out
}

/** "1–50 of 1,234 assets" and the page numbers under a list. */
export function Pagination({ page, pageSize, total, shown, noun, onPage, busy }: { page: number; pageSize: number; total: number; shown: number; noun: string; onPage: (p: number) => void; busy?: boolean }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1
  const n = (x: number) => x.toLocaleString('en')
  const btn = 'num inline-flex h-9 min-w-9 items-center justify-center rounded-lg px-2.5 text-[0.8125rem] font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus'
  const idle = 'text-text hover:bg-raised'
  const off = 'cursor-not-allowed text-subtle opacity-50'
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-[0.8125rem] text-muted">
      <p role="status" aria-live="polite" className={cx('num', busy && 'opacity-60')}>
        {n(first)}–{n(first + Math.max(shown, 1) - 1)} of {n(total)} {noun}
      </p>
      {pages > 1 && (
        <nav aria-label={`Pages of ${noun}`}>
          <ul className="flex flex-wrap items-center gap-1">
            <li>
              <button type="button" disabled={page <= 1} onClick={() => onPage(page - 1)} className={cx(btn, 'gap-1 pr-3', page <= 1 ? off : idle)}>
                <ChevronLeft aria-hidden className="size-4" />
                Previous
              </button>
            </li>
            {pageNumbers(page, pages).map((p, i) =>
              p === 0 ? (
                <li key={`gap-${i}`} aria-hidden className="px-1 text-subtle">…</li>
              ) : (
                <li key={p}>
                  <button
                    type="button"
                    onClick={() => onPage(p)}
                    aria-label={`Page ${p}`}
                    aria-current={p === page ? 'page' : undefined}
                    className={cx(btn, p === page ? 'bg-accent text-on-accent' : idle)}
                  >
                    {n(p)}
                  </button>
                </li>
              ),
            )}
            <li>
              <button type="button" disabled={page >= pages} onClick={() => onPage(page + 1)} className={cx(btn, 'gap-1 pl-3', page >= pages ? off : idle)}>
                Next
                <ChevronRight aria-hidden className="size-4" />
              </button>
            </li>
          </ul>
        </nav>
      )}
    </div>
  )
}
