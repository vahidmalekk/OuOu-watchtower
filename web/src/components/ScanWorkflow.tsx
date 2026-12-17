// A scan drawn as a workflow: one node per step, joined left to right in the order the worker runs
// them, with the subdomain sources side by side because they run in parallel. It is the same data as
// the "Tool runs" table, shown so that the shape of a scan and where it currently is can be read at
// a glance. Every node is a button that opens the step's row in the table.
import { BellRing, Camera, CheckCircle2, CircleDashed, CircleSlash, Flag, Globe, Layers, LoaderCircle, Network, Play, Plug, Radar, RefreshCw, Server, ShieldAlert, Shuffle, Sparkles, TriangleAlert, XCircle, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { Scan, ToolExecution } from '../lib/api'
import { elapsed } from '../lib/format'
import { cx } from './ui'

type NodeState = 'pending' | 'running' | 'done' | 'failed' | 'skipped' | 'cancelled'

type FlowNode = {
  key: string
  title: string
  tool: string
  icon: LucideIcon
  state: NodeState
  /** What the node says under its title. */
  note: string
  /** The tool run to show when the node is pressed (none for the start and end nodes). */
  exec?: ToolExecution
  label: string
}

/** Tools that look for subdomains run side by side; they share one column. */
const ENUMERATION = new Set(['subfinder', 'crtsh', 'subdomaincenter', 'wayback', 'amass', 'dnsx-bruteforce'])

const TITLES: Record<string, { title: string; icon: LucideIcon }> = {
  subfinder: { title: 'Subfinder', icon: Globe },
  crtsh: { title: 'crt.sh', icon: Globe },
  subdomaincenter: { title: 'Subdomain Center', icon: Globe },
  wayback: { title: 'Wayback Machine', icon: Globe },
  amass: { title: 'Amass', icon: Globe },
  'dnsx-bruteforce': { title: 'DNS brute force', icon: Globe },
  alterx: { title: 'Name variations (alterx)', icon: Shuffle },
  'tld-bruteforce': { title: 'Other endings (TLD brute force)', icon: Globe },
  'ai-subdomains': { title: 'AI name guesses', icon: Sparkles },
  "dnsx|find the domains' own name servers": { title: 'Name servers', icon: Server },
  'dnsx|wildcard check': { title: 'Wildcard check', icon: Network },
  'dnsx|resolve hostnames': { title: 'Resolve hostnames', icon: Network },
  'dnsx|confirm missing names': { title: 'Confirm missing names', icon: Network },
  'dnsx-ptr': { title: 'Reverse DNS (PTR)', icon: Server },
  naabu: { title: 'Port scan', icon: Plug },
  httpx: { title: 'HTTP probe', icon: Radar },
  vhost: { title: 'Virtual hosts', icon: Layers },
  screenshot: { title: 'Screenshots', icon: Camera },
  nmap: { title: 'Service scan (Nmap)', icon: Server },
  'nuclei|update templates': { title: 'Update templates', icon: RefreshCw },
  'nuclei|check for vulnerabilities': { title: 'Vulnerability checks', icon: ShieldAlert },
}

function stateOf(states: string[]): NodeState {
  if (states.some((s) => s === 'RUNNING')) return 'running'
  if (states.some((s) => s === 'FAILED' || s === 'TIMED_OUT')) return 'failed'
  if (states.some((s) => s === 'PENDING')) return 'pending'
  if (states.every((s) => s === 'SKIPPED')) return 'skipped'
  if (states.every((s) => s === 'CANCELLED' || s === 'SKIPPED')) return 'cancelled'
  return 'done'
}

const STATE_TEXT: Record<NodeState, string> = { pending: 'waiting', running: 'running', done: 'completed', failed: 'failed', skipped: 'skipped', cancelled: 'cancelled' }

const STATE_ICON: Record<NodeState, LucideIcon> = { pending: CircleDashed, running: LoaderCircle, done: CheckCircle2, failed: XCircle, skipped: CircleSlash, cancelled: CircleSlash }

/** Groups the tool runs into the columns of the diagram. */
export function buildWorkflow(scan: Scan, execs: ToolExecution[], now: number): FlowNode[][] {
  const groups = new Map<string, ToolExecution[]>()
  const order: string[] = []
  for (const e of [...execs].sort((a, b) => a.seq - b.seq)) {
    // One node per source however many domains it was asked about; every other step is its own node.
    const key = ENUMERATION.has(e.tool_id) ? e.tool_id : `${e.tool_id}|${e.input}`
    if (!groups.has(key)) {
      groups.set(key, [])
      order.push(key)
    }
    groups.get(key)?.push(e)
  }
  const nodes = order.map((key): FlowNode => {
    const runs = groups.get(key) ?? []
    const first = runs[0]
    const toolID = first?.tool_id ?? key
    const meta = TITLES[key] ?? TITLES[toolID] ?? { title: toolID, icon: Radar }
    const state = stateOf(runs.map((r) => r.state))
    const found = runs.reduce((n, r) => n + r.findings, 0)
    const started = runs.map((r) => r.started_at).filter((t): t is string => Boolean(t)).sort()[0] ?? null
    const finished = runs.every((r) => r.finished_at) ? (runs.map((r) => r.finished_at).filter((t): t is string => Boolean(t)).sort().at(-1) ?? null) : null
    // The icon on the node already shows a completed step; the words say what is not obvious.
    const parts: string[] = state === 'done' ? [] : [STATE_TEXT[state]]
    if (state === 'done' || state === 'running' || state === 'failed') {
      if (found > 0 || state === 'done') parts.push(`${found} result${found === 1 ? '' : 's'}`)
      if (started) parts.push(elapsed(started, finished, now))
    }
    // The run worth opening: one that failed, else one that is running, else the first.
    const exec = runs.find((r) => r.state === 'FAILED' || r.state === 'TIMED_OUT') ?? runs.find((r) => r.state === 'RUNNING') ?? first
    const said = [STATE_TEXT[state], ...parts.filter((x) => x !== STATE_TEXT[state])]
    if (runs.length > 1) said.push(`${runs.length} domains`)
    return { key, title: meta.title, tool: toolID, icon: meta.icon, state, note: parts.join(' · '), exec, label: `${meta.title}: ${said.join(', ')}` }
  })

  const columns: FlowNode[][] = []
  const startState: NodeState = scan.state === 'QUEUED' ? 'pending' : 'done'
  columns.push([{ key: 'start', title: scan.trigger === 'schedule' ? 'Scheduled start' : 'Manual start', tool: 'trigger', icon: Play, state: startState, note: scan.state === 'QUEUED' ? 'waiting for a worker' : 'started', label: 'Scan start' }])
  for (const n of nodes) {
    const last = columns[columns.length - 1]
    if (ENUMERATION.has(n.tool) && last?.[0] && ENUMERATION.has(last[0].tool)) last.push(n)
    else columns.push([n])
  }
  const endState: NodeState =
    scan.state === 'COMPLETED' || scan.state === 'PARTIALLY_COMPLETED' ? 'done' : scan.state === 'FAILED' || scan.state === 'TIMED_OUT' ? 'failed' : scan.state === 'CANCELLED' ? 'cancelled' : 'pending'
  const events = Object.values(scan.stats.events ?? {}).reduce((n, v) => n + (typeof v === 'number' ? v : 0), 0)
  const endNote = endState === 'pending' ? 'waiting' : endState === 'done' ? `${events} change${events === 1 ? '' : 's'} recorded` : STATE_TEXT[endState]
  columns.push([{ key: 'end', title: 'Results and alerts', tool: 'finish', icon: endState === 'done' ? BellRing : Flag, state: endState, note: endNote, label: `Results: ${endNote}` }])
  return columns
}

// Sizes of the diagram, in px.
const W = 208
const H = 58
const GAP_X = 48
const GAP_Y = 14
const BAND_GAP = 44 // between one row of columns and the next
const PAD = 44 // also the room a link needs to turn round at the end of a row

type Placed = { node: FlowNode; x: number; y: number }

/**
 * The diagram. Columns run left to right and wrap onto further rows when the card is too narrow for
 * all of them, so nothing has to be scrolled sideways on an ordinary screen. `onOpen` is called with
 * the tool run behind a node when it is pressed.
 */
export function ScanWorkflow({ scan, execs, now, onOpen }: { scan: Scan; execs: ToolExecution[]; now: number; onOpen: (e: ToolExecution) => void }) {
  const boxRef = useRef<HTMLDivElement>(null)
  const [available, setAvailable] = useState(1100)
  useEffect(() => {
    const el = boxRef.current
    if (!el) return
    const measure = () => setAvailable(el.clientWidth)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  const columns = buildWorkflow(scan, execs, now)
  const perBand = Math.max(2, Math.floor((available - PAD * 2 + GAP_X) / (W + GAP_X)))
  const bands: FlowNode[][][] = []
  for (let i = 0; i < columns.length; i += perBand) bands.push(columns.slice(i, i + perBand))

  // Place every node. Within a band each column is centred vertically, the way a workflow editor
  // lays out a fan-out.
  const placed: Placed[][] = [] // per column, in order
  const bandOf: number[] = []
  const bandMid: number[] = [] // y of the gap under each band
  let top = PAD
  bands.forEach((band, bi) => {
    const rows = Math.max(...band.map((c) => c.length))
    const bandHeight = rows * H + (rows - 1) * GAP_Y
    band.forEach((col, ci) => {
      const colHeight = col.length * H + (col.length - 1) * GAP_Y
      placed.push(col.map((node, ri) => ({ node, x: PAD + ci * (W + GAP_X), y: top + (bandHeight - colHeight) / 2 + ri * (H + GAP_Y) })))
      bandOf.push(bi)
    })
    top += bandHeight
    bandMid.push(top + BAND_GAP / 2)
    top += BAND_GAP
  })
  const width = PAD * 2 + Math.min(perBand, columns.length) * W + (Math.min(perBand, columns.length) - 1) * GAP_X
  const height = top - BAND_GAP + PAD

  const links: { d: string; x: number; y: number; state: NodeState; key: string }[] = []
  placed.forEach((col, ci) => {
    const next = placed[ci + 1]
    if (!next) return
    const wraps = bandOf[ci] !== bandOf[ci + 1]
    const turnY = bandMid[bandOf[ci] ?? 0] ?? 0
    col.forEach((from) => {
      next.forEach((to) => {
        const x1 = from.x + W
        const y1 = from.y + H / 2
        const x2 = to.x
        const y2 = to.y + H / 2
        // A link is as far along as the step it leads to; into a waiting step it is quiet.
        const state: NodeState = to.node.state === 'pending' ? 'pending' : from.node.state === 'failed' ? 'failed' : to.node.state
        const d = wraps
          ? // Out to the right, back along the gap between the rows, and into the next row from the left.
            `M${x1},${y1} C${x1 + 34},${y1} ${x1 + 34},${turnY} ${x1},${turnY} L${x2},${turnY} C${x2 - 34},${turnY} ${x2 - 34},${y2} ${x2},${y2}`
          : `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`
        links.push({ d, x: x2, y: y2, state, key: `${from.node.key}>${to.node.key}` })
      })
    })
  })
  const all = placed.flat()
  const done = all.filter((p) => p.node.state === 'done').length
  return (
    <div ref={boxRef} role="group" aria-label={`Workflow of this scan: ${done} of ${all.length} steps completed`} className="wt-flow overflow-x-auto">
      <div className="relative mx-auto" style={{ width, height }}>
        <svg aria-hidden width={width} height={height} className="absolute inset-0">
          {links.map((l) => (
            <path key={l.key} d={l.d} className={cx('wt-flow-link', `wt-flow-link-${l.state}`)} />
          ))}
          {links.map((l) => (
            <g key={`${l.key}-end`} className={cx('wt-flow-port', `wt-flow-port-${l.state}`)}>
              <circle cx={l.x} cy={l.y} r="3" />
            </g>
          ))}
        </svg>
        <ol className="m-0 list-none p-0">
          {all.map(({ node: n, x, y }) => {
            const StateIcon = n.state === 'failed' && n.exec?.state === 'TIMED_OUT' ? TriangleAlert : STATE_ICON[n.state]
            const body = (
              <>
                <span className="wt-flow-icon"><n.icon aria-hidden className="size-4" /></span>
                <span className="min-w-0 flex-1 text-left">
                  <span className="block truncate text-[0.8125rem] leading-5 font-medium text-text">{n.title}</span>
                  <span className="block truncate text-[0.6875rem] leading-4 text-muted">{n.note}</span>
                </span>
                <StateIcon aria-hidden className={cx('wt-flow-state size-4 shrink-0', n.state === 'running' && 'wt-spin')} />
              </>
            )
            const cls = cx('wt-flow-node', `wt-flow-node-${n.state}`)
            const exec = n.exec
            return (
              <li key={n.key} className="absolute" style={{ left: x, top: y, width: W, height: H }}>
                {exec ? (
                  <button type="button" className={cls} title={n.label} onClick={() => onOpen(exec)}>
                    {body}
                    <span className="sr-only">. {n.label}. Show its output.</span>
                  </button>
                ) : (
                  <div className={cls} title={n.label}>
                    {body}
                    <span className="sr-only">{n.label}</span>
                  </div>
                )}
              </li>
            )
          })}
        </ol>
      </div>
    </div>
  )
}
