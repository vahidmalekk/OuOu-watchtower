import { Link } from '@tanstack/react-router'
import type { Scan } from '../lib/api'
import { elapsed } from '../lib/format'
import { StatusBadge } from './ui'

/**
 * Progress of one scan. The percentage is the share of planned tool runs that have ended, as
 * reported by the server — it is never animated from a timer. Screen readers get the same
 * information through the native progress element and its value text.
 */
export function ScanProgress({ scan, now, linkTo = true }: { scan: Scan; now: number; linkTo?: boolean }) {
  const active = scan.state === 'QUEUED' || scan.state === 'RUNNING'
  const text =
    scan.state === 'QUEUED'
      ? 'Waiting for a free worker'
      : scan.state === 'RUNNING'
        ? `${scan.progress}% — ${scan.tools_done} of ${scan.tools_total} tool runs finished`
        : `${scan.tools_done || scan.tools_total || 'All'} tool runs finished`
  const id = `scan-progress-${scan.id}`
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[0.8125rem]">
        <label htmlFor={id} className="flex min-w-0 items-center gap-2 text-text">
          <StatusBadge status={scan.state} />
          <span className="truncate">
            {scan.is_baseline ? 'First scan' : 'Scan'} of{' '}
            {linkTo ? (
              <Link to="/scans/$id" params={{ id: scan.id }} className="font-medium text-link underline underline-offset-2">
                {scan.project_name}
              </Link>
            ) : (
              <span className="font-medium">{scan.project_name}</span>
            )}
          </span>
        </label>
        <span className="num font-mono text-muted">{active ? `${scan.progress}%` : ''} · {elapsed(scan.started_at, scan.finished_at, now)}</span>
      </div>
      <progress id={id} className="wt-progress" max={100} value={scan.progress} aria-valuetext={text} />
      <p className="mt-1.5 text-[0.8125rem] text-muted">
        {active && scan.current_step ? `${scan.current_step} · ` : ''}
        {text}
        {scan.cancel_requested && active ? ' · cancelling…' : ''}
      </p>
    </div>
  )
}
