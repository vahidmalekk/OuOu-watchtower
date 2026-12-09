// The public landing page: what a visitor who is not signed in sees at the root address.
//
// The hero is an isometric object that comes apart into the five stages of a Watchtower scan when
// it is hovered (or tapped, or opened from the keyboard). All colours come from the design tokens
// through the --n3-* variables in styles/landing.css, so the page follows the light and dark themes.
import '../styles/landing.css'

import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ArrowRight, BellRing, Container, Globe, Moon, MousePointer2, Network, Radar, Scale, ShieldAlert, Sun, Wrench, type LucideIcon } from 'lucide-react'
import { LazyMotion, animate, domAnimation, m, useInView, useMotionValue, useReducedMotion, useSpring, useTransform, type MotionValue } from 'motion/react'
import { useEffect, useRef, useState, useSyncExternalStore, type MouseEvent, type PointerEvent as ReactPointerEvent, type ReactNode, type SVGProps } from 'react'
import { Brand } from '../components/Brand'
import { cx } from '../components/ui'
import { sessionQuery } from '../lib/session'
import { useTheme } from '../lib/theme'

/* ---------- colours: every one is a token-derived variable ---------- */

const C = {
  s0: 'var(--n3-s0)',
  s1: 'var(--n3-s1)',
  s2: 'var(--n3-s2)',
  s3: 'var(--n3-s3)',
  edge: 'var(--n3-edge)',
  edgeStrong: 'var(--n3-edge-strong)',
  slot: 'var(--n3-slot)',
  shadow: 'var(--n3-shadow)',
  glint: 'var(--n3-glint)',
  accent: 'var(--accent)',
  accentHi: 'var(--n3-accent-hi)',
  accentLo: 'var(--n3-accent-lo)',
}

/** A gradient stop. The colour is set as a style so that a CSS variable is always honoured. */
const Stop = ({ at, color, alpha }: { at: number | string; color: string; alpha?: number }) => (
  <stop offset={at} style={{ stopColor: color, stopOpacity: alpha }} />
)

/* ---------- content ---------- */

const REPOSITORY = 'https://github.com/vahidmalekk/OuOu-watchtower'

const COPY = {
  eyebrow: 'Open-source attack surface monitoring',
  headline: ['Find every subdomain,', 'open port and', 'vulnerability'],
  accentWord: 'first.',
  body: 'Watchtower discovers the hostnames of your organisation, watches their DNS, ports and web servers, checks them for known vulnerabilities, and alerts you on Telegram or Mattermost when something changes.',
}

const FACTS: { value: string; label: string; icon: LucideIcon }[] = [
  { value: '11 tools', label: 'built in', icon: Wrench },
  { value: 'Self-hosted', label: 'Docker Compose', icon: Container },
  { value: 'Apache-2.0', label: 'open source', icon: Scale },
]

/**
 * The exploded view, bottom to top: names are found at the bottom plate and what matters leaves as
 * alerts at the top. `main` marks the plate that glows.
 */
const STAGES: { title: string; items: string[]; icon: LucideIcon; side: 'left' | 'right'; main?: boolean }[] = [
  { title: 'Subdomain discovery', items: ['Subfinder', 'crt.sh', 'Wayback Machine', 'Amass', 'brute force'], icon: Globe, side: 'right' },
  { title: 'DNS monitoring', items: ['dnsx', 'own name servers', 'wildcard detection'], icon: Network, side: 'left' },
  { title: 'Ports and web servers', items: ['naabu', 'httpx', 'virtual hosts', 'screenshots'], icon: Radar, side: 'right', main: true },
  { title: 'Vulnerability checks', items: ['Nuclei', 'template policy', 'triage'], icon: ShieldAlert, side: 'left' },
  { title: 'Alerts', items: ['Telegram', 'Mattermost', 'webhook'], icon: BellRing, side: 'right' },
]

/* ---------- the dials ---------- */

const MOTION = {
  // Maximum tilt of the core toward the cursor, in degrees.
  tiltDegrees: 3.5,
  // How far the rings and dots slide against the core, in px.
  ringParallax: 12,
  backdropParallax: 5,
  // Seconds for one lap of the inner (clockwise) and outer (counter-clockwise) orbit.
  orbitSeconds: [70, 95],
  // How visible the orbits stay while the stack is open.
  orbitOpenOpacity: 0.15,
}

const ARTBOARD = 1000

const EXPLODE = {
  spring: { stiffness: 105, damping: 25, mass: 1 },
  // Distance between neighbouring plates once apart, in artboard units.
  gap: 94,
  // How far the main plate rides above the rest of the stack.
  lift: 12,
  topPlateY: 230,
  // Later plates start a beat behind the main plate.
  stagger: 0.05,
  // Size of each plate when apart, bottom to top, so that every connector has the same length.
  scales: [0.63, 0.62, 0.7, 1.07, 1.06],
}

/** The stage cards, in percentages of the visual's width per side. */
const STAGE_CARDS = {
  left: { edge: -2, width: 31 },
  right: { edge: 0, width: 29 },
  restInset: 10,
  outward: 2,
  beadSeconds: 1.6,
}

/** Reads a list at an index that is known to exist (fixed-size tables below). */
const at = <T,>(list: readonly T[], i: number): T => list[i] as T

/* ---------- isometric geometry ---------- */

const ISO_X = 0.866
const ISO_Y = 0.5
const CX = 500
const CY = 500
const RING_FLATTEN = 0.57
const RING_RX = [400, 530] as const

type Slab = { half: number; radius: number; top: number; depth: number }

// The stack, bottom to top. The gap between base and mid is where the light lives.
const BASE: Slab = { half: 168, radius: 40, top: 475, depth: 34 }
const SEAM_GAP = 9
const MID: Slab = { half: 151, radius: 36, top: BASE.top - SEAM_GAP - 28, depth: 28 }
const CAP: Slab = { half: 101, radius: 28, top: MID.top - 14, depth: 14 }

type Point = [number, number]

const round = (n: number) => Math.round(n * 100) / 100

const project = (x: number, y: number, cx = CX, cy = CY): Point => [cx + (x - y) * ISO_X, cy + (x + y) * ISO_Y]

// A rounded square in plane coordinates, walked once around.
const footprint = (half: number, radius: number, steps = 14): Point[] => {
  const r = Math.min(radius, half)
  const c = half - r
  const corners: [number, number, number][] = [
    [c, c, 0],
    [-c, c, 90],
    [-c, -c, 180],
    [c, -c, 270],
  ]
  const pts: Point[] = []
  for (const [ox, oy, start] of corners) {
    for (let i = 0; i <= steps; i++) {
      const a = ((start + (90 * i) / steps) * Math.PI) / 180
      pts.push([ox + r * Math.cos(a), oy + r * Math.sin(a)])
    }
  }
  return pts
}

const toPath = (pts: Point[]) => `M${pts.map(([x, y]) => `${x.toFixed(2)} ${y.toFixed(2)}`).join('L')}Z`

const topPath = (slab: Slab, inset = 0, cx = CX, dy = 0) => {
  const half = slab.half - inset
  const radius = Math.max(slab.radius - inset, 1)
  return toPath(footprint(half, radius).map(([x, y]) => project(x, y, cx, slab.top + dy)))
}

// A vertically extruded convex shape is the convex hull of its top and bottom outlines.
const hull = (points: Point[]): Point[] => {
  const pts = [...points].sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const cross = (o: Point, a: Point, b: Point) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
  const build = (list: Point[]) => {
    const out: Point[] = []
    for (const p of list) {
      while (out.length >= 2 && cross(at(out, out.length - 2), at(out, out.length - 1), p) <= 0) out.pop()
      out.push(p)
    }
    out.pop()
    return out
  }
  return [...build(pts), ...build([...pts].reverse())]
}

const bodyPath = (slab: Slab) => {
  const outline = footprint(slab.half, Math.max(slab.radius, 1))
  const upper = outline.map(([x, y]) => project(x, y, CX, slab.top))
  const lower = outline.map(([x, y]) => project(x, y, CX, slab.top + slab.depth))
  return toPath(hull([...upper, ...lower]))
}

// A point on one of the two visible side faces. u runs along the face, v down its thickness.
const facePoint = (slab: Slab, side: 'left' | 'right', u: number, v: number): Point => {
  const { half, top, depth } = slab
  if (side === 'left') {
    const [x, y] = project(-half + 2 * half * u, half, CX, top)
    return [x, y + depth * v]
  }
  const [x, y] = project(half, half - 2 * half * u, CX, top)
  return [x, y + depth * v]
}

// Transforms that lay a local rectangle onto a side face, or onto a top plane.
const FACE_MATRIX = {
  left: `${ISO_X} ${ISO_Y} 0 1`,
  right: `${ISO_X} ${-ISO_Y} 0 1`,
  top: `${ISO_X} ${ISO_Y} ${-ISO_X} ${ISO_Y}`,
}

const ringPoint = (rx: number, angleDeg: number): Point => {
  const a = (angleDeg * Math.PI) / 180
  return [round(CX + rx * Math.cos(a)), round(CY + rx * RING_FLATTEN * Math.sin(a))]
}

const ringPath = (rx: number) => {
  const ry = rx * RING_FLATTEN
  return `M${CX + rx} ${CY}A${rx} ${ry} 0 1 1 ${CX - rx} ${CY}A${rx} ${ry} 0 1 1 ${CX + rx} ${CY}Z`
}

/* ---------- the exploded layout ---------- */

// Five plates, one per stage, cut from the three slabs so that together they are the resting object.
const PLATE_SLABS: Slab[] = [
  { ...BASE, top: BASE.top + 17, depth: 17 },
  { ...BASE, top: BASE.top, depth: 17 },
  MID,
  { ...CAP, top: CAP.top + 7, depth: 7 },
  { ...CAP, top: CAP.top, depth: 7 },
]

const MAIN_PLATE = 2

const TARGET_TOPS = PLATE_SLABS.map((_, i) => EXPLODE.topPlateY + (PLATE_SLABS.length - 1 - i) * EXPLODE.gap - (i === MAIN_PLATE ? EXPLODE.lift : 0))
const TRAVEL = PLATE_SLABS.map((slab, i) => at(TARGET_TOPS, i) - slab.top)

const clamp = (v: number) => Math.min(1, Math.max(0, v))

// Progress of one plate, 0 stacked to 1 apart. The main plate leads; the rest follow at a stagger.
const plateProgress = (i: number, p: number) => {
  const delay = Math.abs(i - MAIN_PLATE) * EXPLODE.stagger
  return clamp((p - delay) / (1 - delay))
}
const plateY = (i: number, p: number) => at(TRAVEL, i) * plateProgress(i, p)
const plateScale = (i: number, p: number) => 1 + (at(EXPLODE.scales, i) - 1) * plateProgress(i, p)

// Screen x of a plate's left or right corner tip once apart.
const tipX = (i: number, side: 'left' | 'right') => {
  const { half, radius } = at(PLATE_SLABS, i)
  return CX + (side === 'right' ? 1 : -1) * 0.866 * (2 * half - 0.586 * radius) * at(EXPLODE.scales, i)
}
// Screen y of the side corners once apart.
const cornerY = (i: number) => at(TARGET_TOPS, i) + at(PLATE_SLABS, i).depth / 2

/* ---------- parts of the object ---------- */

/** The emblem on the top plate: a ring and a centre, like a radar sweep seen from above. */
const EMBLEM_RING = 'M0 -24A24 24 0 1 1 0 24A24 24 0 1 1 0 -24ZM0 -14A14 14 0 1 0 0 14A14 14 0 1 0 0 -14Z'

const Emblem = ({ fill, stroke }: { fill: string; stroke?: string }) => (
  <g fill={fill} stroke={stroke} strokeWidth={stroke ? 0.6 : undefined}>
    <path d={EMBLEM_RING} fillRule="evenodd" />
    <circle r="6" />
  </g>
)

const FaceMark = ({ slab, side, u, v, w, h, fill, glow }: { slab: Slab; side: 'left' | 'right'; u: number; v: number; w: number; h: number; fill: string; glow?: boolean }) => {
  const [x, y] = facePoint(slab, side, u, v)
  return (
    <g transform={`translate(${x.toFixed(2)} ${y.toFixed(2)}) matrix(${FACE_MATRIX[side]} 0 0)`}>
      {glow && <rect x={-w / 2 - 2} y={-h / 2 - 3} width={w + 4} height={h + 6} rx={h} fill={fill} filter="url(#n3-blur-sm)" opacity="0.75" />}
      <rect x={-w / 2} y={-h / 2} width={w} height={h} rx={h / 2} fill={fill} />
    </g>
  )
}

// A thin panel line running along a side face.
const PanelLine = ({ slab, side, v }: { slab: Slab; side: 'left' | 'right'; v: number }) => {
  const [x1, y1] = facePoint(slab, side, 0.14, v)
  const [x2, y2] = facePoint(slab, side, 0.86, v)
  return <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={C.edgeStrong} strokeWidth="0.9" opacity="0.55" />
}

// A round fastener sunk into a top face.
const Fastener = ({ slab, x, y }: { slab: Slab; x: number; y: number }) => {
  const [px, py] = project(x, y, CX, slab.top)
  return (
    <g transform={`translate(${px.toFixed(2)} ${py.toFixed(2)}) matrix(${FACE_MATRIX.top} 0 0)`}>
      <circle r="6.5" fill="url(#n3-hole)" stroke={C.edge} strokeWidth="1" />
    </g>
  )
}

const SlabBody = ({ slab }: { slab: Slab }) => (
  <g>
    <path d={bodyPath(slab)} fill="url(#n3-side)" />
    <path d={bodyPath(slab)} fill="url(#n3-side-shade)" />
    <path d={bodyPath(slab)} fill="none" stroke={C.edge} strokeWidth="1" opacity="0.85" />
  </g>
)

const SlabTop = ({ slab, groove }: { slab: Slab; groove?: number }) => (
  <g>
    <path d={topPath(slab)} fill="url(#n3-bevel)" stroke={C.edge} strokeWidth="1" />
    <path d={topPath(slab, 4.5)} fill="url(#n3-top)" stroke={C.s0} strokeWidth="1" />
    {groove !== undefined && <path d={topPath(slab, groove)} fill="none" stroke={C.edge} strokeWidth="1.2" />}
  </g>
)

const EMBLEM_LAYERS = 6
const EMBLEM_SCALE = 1.42

/** The emblem as a small solid standing on the top face: a stepped extrusion with a lit top. */
const CoreEmblem = ({ x, y }: { x: number; y: number }) => {
  const plane = (lift: number) => `translate(${x} ${y - lift}) matrix(${FACE_MATRIX.top} 0 0) scale(${EMBLEM_SCALE})`
  return (
    <g>
      <g transform={`${plane(0)} translate(2.4 2.4)`} opacity="0.22" filter="url(#n3-blur-sm)">
        <Emblem fill={C.shadow} />
      </g>
      {Array.from({ length: EMBLEM_LAYERS }, (_, k) => (
        <g key={k} transform={plane(k)}>
          <Emblem fill={C.accentLo} />
        </g>
      ))}
      <g transform={plane(EMBLEM_LAYERS)}>
        <rect x="-27" y="-27" width="54" height="54" fill="url(#n3-emblem-top)" clipPath="url(#n3-emblem-clip)" />
        <Emblem fill="none" stroke={C.accentHi} />
      </g>
    </g>
  )
}

const CoreDefs = () => (
  <defs>
    <linearGradient id="n3-side" x1="0" y1="0" x2="1" y2="0">
      <Stop at={0} color={C.s1} />
      <Stop at={0.46} color={C.s2} />
      <Stop at={0.5} color={C.s3} />
      <Stop at={1} color={C.s2} />
    </linearGradient>
    <linearGradient id="n3-side-shade" x1="0" y1="0" x2="0" y2="1">
      <Stop at={0.45} color={C.shadow} alpha={0} />
      <Stop at={1} color={C.shadow} alpha={0.16} />
    </linearGradient>
    <linearGradient id="n3-bevel" x1="0" y1="0" x2="1" y2="1">
      <Stop at={0} color={C.s0} />
      <Stop at={1} color={C.s2} />
    </linearGradient>
    <linearGradient id="n3-top" x1="0.1" y1="0" x2="0.9" y2="1">
      <Stop at={0} color={C.s0} />
      <Stop at={1} color={C.s1} />
    </linearGradient>
    <linearGradient id="n3-inlay" x1="0" y1="0" x2="1" y2="1">
      <Stop at={0} color={C.s2} />
      <Stop at={1} color={C.s0} />
    </linearGradient>
    <linearGradient id="n3-seam" x1="0" y1="0" x2="1" y2="0">
      <Stop at={0} color={C.accentHi} />
      <Stop at={0.5} color={C.accent} />
      <Stop at={1} color={C.accentHi} />
    </linearGradient>
    <linearGradient id="n3-emblem-top" x1="0" y1="0" x2="1" y2="1">
      <Stop at={0} color={C.accentHi} />
      <Stop at={1} color={C.accent} />
    </linearGradient>
    <clipPath id="n3-emblem-clip">
      <Emblem fill="#000" />
    </clipPath>
    <radialGradient id="n3-hole" cx="0.5" cy="0.4" r="0.7">
      <Stop at={0} color={C.s3} />
      <Stop at={1} color={C.s1} />
    </radialGradient>
    <filter id="n3-blur-sm" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="3.5" />
    </filter>
    <filter id="n3-blur-glow" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="9" />
    </filter>
    <filter id="n3-blur-spill" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="18" />
    </filter>
  </defs>
)

const SEAM: Slab = { half: MID.half - 2, radius: MID.radius - 2, top: MID.top + MID.depth - 1, depth: SEAM_GAP + 1 }

// The marks on the side faces of the base and the mid slab, shared by the resting and exploded views.
const BaseMarks = () => (
  <>
    {[0.5, 0.58, 0.66].map((u) => <FaceMark key={`r${u}`} slab={BASE} side="right" u={u} v={0.62} w={4.5} h={4.5} fill={C.slot} />)}
    {[0.32, 0.4].map((u) => <FaceMark key={`l${u}`} slab={BASE} side="left" u={u} v={0.62} w={4.5} h={4.5} fill={C.slot} />)}
  </>
)

const MidDetails = () => (
  <>
    <PanelLine slab={MID} side="left" v={0.78} />
    <PanelLine slab={MID} side="right" v={0.78} />
    <FaceMark slab={MID} side="left" u={0.62} v={0.42} w={34} h={7.5} fill={C.slot} />
    <FaceMark slab={MID} side="left" u={0.34} v={0.42} w={5} h={5} fill={C.slot} />
    <FaceMark slab={MID} side="left" u={0.42} v={0.42} w={5} h={5} fill={C.slot} />
    <FaceMark slab={MID} side="right" u={0.44} v={0.42} w={5} h={5} fill={C.slot} />
    <FaceMark slab={MID} side="right" u={0.52} v={0.42} w={5} h={5} fill={C.slot} />
    <FaceMark slab={MID} side="right" u={0.68} v={0.42} w={22} h={4.5} fill={C.slot} />
    <g className="n3-seam-pulse">
      <FaceMark slab={MID} side="left" u={0.2} v={0.42} w={7} h={2.6} fill={C.accent} glow />
    </g>
    <Fastener slab={MID} x={0} y={-MID.half + 28} />
    <Fastener slab={MID} x={-MID.half + 28} y={0} />
    <Fastener slab={MID} x={MID.half - 28} y={0} />
    <Fastener slab={MID} x={0} y={MID.half - 28} />
  </>
)

const SeamGlow = () => (
  <g className="n3-seam-pulse">
    <path d={topPath(MID, 4, CX, BASE.top - MID.top)} fill={C.accent} opacity="0.24" filter="url(#n3-blur-spill)" />
    <path d={bodyPath(SEAM)} fill={C.accent} opacity="0.6" filter="url(#n3-blur-glow)" />
  </g>
)

const Inlay = ({ slab }: { slab: Slab }) => (
  <>
    <path d={topPath(slab, 19)} fill="url(#n3-inlay)" stroke={C.edge} strokeWidth="1.2" />
    <path d={topPath(slab, 20.5)} fill="none" stroke={C.s0} strokeWidth="1" opacity="0.9" />
  </>
)

/** The object at rest: three slabs with a line of light between the base and the middle one. */
const CoreObject = (props: SVGProps<SVGSVGElement>) => (
  <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
    <CoreDefs />
    <SlabBody slab={BASE} />
    <SlabTop slab={BASE} groove={10} />
    <PanelLine slab={BASE} side="left" v={0.3} />
    <PanelLine slab={BASE} side="right" v={0.3} />
    <BaseMarks />
    <SeamGlow />
    <path d={bodyPath(SEAM)} fill="url(#n3-seam)" />
    <SlabBody slab={MID} />
    <SlabTop slab={MID} groove={11} />
    <MidDetails />
    <SlabBody slab={CAP} />
    <SlabTop slab={CAP} />
    <Inlay slab={CAP} />
    <CoreEmblem x={CX} y={CAP.top} />
  </svg>
)

// The soft contact shadow under the object.
const CoreShadow = (props: SVGProps<SVGSVGElement>) => {
  const floor = { ...BASE, top: BASE.top + BASE.depth + 30 }
  return (
    <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
      <defs>
        <filter id="n3-blur-lg" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="26" />
        </filter>
        <filter id="n3-blur-md" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="9" />
        </filter>
      </defs>
      <path d={topPath(floor, -14)} fill={C.shadow} opacity="0.2" filter="url(#n3-blur-lg)" />
      <path d={topPath(floor, 6)} fill={C.shadow} opacity="0.22" filter="url(#n3-blur-md)" />
    </svg>
  )
}

/* ---------- backdrops ---------- */

const NODES: Point[] = [
  [118, 132],
  [318, 82],
  [690, 96],
  [884, 188],
  [936, 470],
  [70, 512],
  [150, 858],
  [850, 846],
]

// Quiet depth behind the stack: two standing panes and a few loose nodes.
const DepthBackdrop = (props: SVGProps<SVGSVGElement>) => (
  <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
    <defs>
      <linearGradient id="n3-glass" x1="0" y1="0" x2="1" y2="1">
        <Stop at={0} color={C.s0} alpha={0.7} />
        <Stop at={1} color={C.s0} alpha={0.12} />
      </linearGradient>
    </defs>
    <g fill="url(#n3-glass)" stroke={C.edge} strokeWidth="1" opacity="0.35">
      <rect width="290" height="250" rx="22" transform="matrix(0.866 -0.5 0 1 232 300)" />
      <rect width="290" height="250" rx="22" transform="matrix(0.866 0.5 0 1 520 150)" />
    </g>
    <g fill={C.s0} stroke={C.edge} strokeWidth="1">
      {NODES.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r={i % 3 === 0 ? 4 : 3} opacity="0.85" />
      ))}
    </g>
  </svg>
)

// A deterministic scatter, so the dots are the same on every render.
const DOTS = Array.from({ length: 26 }, (_, i) => {
  const a = (i * 137.5 * Math.PI) / 180
  const r = 160 + ((i * 53) % 340)
  return [round(CX + r * Math.cos(a) * 1.02), round(CY + r * Math.sin(a) * RING_FLATTEN * 1.6), 0.8 + (i % 3) * 0.5] as const
})

const CROSSES: Point[] = [
  [212, 292],
  [790, 690],
  [860, 430],
  [150, 560],
]

// Construction geometry behind the object, quiet enough to be found only on a second look.
const TechnicalBackdrop = (props: SVGProps<SVGSVGElement>) => (
  <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
    <defs>
      <linearGradient id="n3-axis-v" x1="0" y1="0" x2="0" y2="1">
        <Stop at={0} color={C.edgeStrong} alpha={0} />
        <Stop at={0.5} color={C.edgeStrong} alpha={0.45} />
        <Stop at={1} color={C.edgeStrong} alpha={0} />
      </linearGradient>
      <linearGradient id="n3-axis-h" x1="0" y1="0" x2="1" y2="0">
        <Stop at={0} color={C.edgeStrong} alpha={0} />
        <Stop at={0.5} color={C.edgeStrong} alpha={0.7} />
        <Stop at={1} color={C.edgeStrong} alpha={0} />
      </linearGradient>
    </defs>
    <rect x={CX - 0.5} y="110" width="1" height="780" fill="url(#n3-axis-v)" />
    <rect x="70" y={CY - 0.5} width="860" height="1" fill="url(#n3-axis-h)" />
    <g fill={C.edgeStrong}>
      {DOTS.map(([x, y, r], i) => (
        <circle key={i} cx={x} cy={y} r={r} opacity={0.35 + (i % 4) * 0.12} />
      ))}
    </g>
    <g stroke={C.edgeStrong} strokeWidth="1" opacity="0.5">
      {CROSSES.map(([x, y]) => (
        <path key={`${x}-${y}`} d={`M${x - 5} ${y}h10M${x} ${y - 5}v10`} />
      ))}
    </g>
  </svg>
)

/* ---------- orbits ---------- */

const OrbitalSystem = (props: SVGProps<SVGSVGElement>) => (
  <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
    <g fill="none" stroke={C.edge} strokeWidth="1">
      <ellipse cx={CX} cy={CY} rx={RING_RX[0]} ry={RING_RX[0] * RING_FLATTEN} opacity="0.8" />
      <ellipse cx={CX} cy={CY} rx={RING_RX[1]} ry={RING_RX[1] * RING_FLATTEN} opacity="0.65" />
    </g>
  </svg>
)

// Beads spaced evenly around each orbit: four on the inner, five on the outer.
const BEADS: { ring: 0 | 1; angle: number; size: number }[] = [
  { ring: 0, angle: 20, size: 7 },
  { ring: 0, angle: 110, size: 5.5 },
  { ring: 0, angle: 200, size: 8 },
  { ring: 0, angle: 290, size: 6 },
  { ring: 1, angle: 60, size: 6 },
  { ring: 1, angle: 132, size: 8 },
  { ring: 1, angle: 204, size: 5.5 },
  { ring: 1, angle: 276, size: 7 },
  { ring: 1, angle: 348, size: 6.5 },
]

// A small sphere of accent-coloured glass.
const Bead = ({ size, ids }: { size: number; ids: string }) => (
  <g>
    <circle r={size * 1.55} fill={`url(#${ids}-halo)`} />
    <circle r={size} fill={`url(#${ids}-body)`} />
    <circle r={size - 0.5} fill="none" stroke={`url(#${ids}-rim)`} strokeWidth="1" />
    <ellipse cx={-size * 0.32} cy={-size * 0.4} rx={size * 0.36} ry={size * 0.2} transform={`rotate(-30 ${-size * 0.32} ${-size * 0.4})`} fill={C.glint} opacity="0.9" />
  </g>
)

/**
 * The beads are drawn twice, once behind the object and once in front, each clipped to its half of
 * the artboard, so a bead at the back of an orbit passes behind the object. `paused` freezes them.
 */
const Particles = ({ half, animated, paused = false, ...props }: SVGProps<SVGSVGElement> & { half: 'back' | 'front'; animated: boolean; paused?: boolean }) => {
  const ref = useRef<SVGSVGElement>(null)
  const ids = `n3-bead-${half}`

  // The beads run on this SVG's own animation clock, so pausing the clock stops them all at once.
  useEffect(() => {
    const svg = ref.current
    if (!svg) return
    if (paused) svg.pauseAnimations()
    else svg.unpauseAnimations()
  }, [paused])

  return (
    <svg ref={ref} viewBox="0 0 1000 1000" aria-hidden {...props}>
      <defs>
        <clipPath id={`${ids}-clip`}>
          {half === 'back' ? <rect x="-200" y="-200" width="1400" height={CY + 200} /> : <rect x="-200" y={CY} width="1400" height="700" />}
        </clipPath>
        <linearGradient id={`${ids}-body`} x1="0.15" y1="0.1" x2="0.85" y2="0.95">
          <Stop at={0} color={C.accentHi} alpha={0.9} />
          <Stop at={0.5} color={C.accent} alpha={0.9} />
          <Stop at={1} color={C.accentLo} alpha={0.95} />
        </linearGradient>
        <linearGradient id={`${ids}-rim`} x1="0" y1="0" x2="0" y2="1">
          <Stop at={0} color={C.glint} alpha={0.9} />
          <Stop at={1} color={C.accentLo} alpha={0.55} />
        </linearGradient>
        <radialGradient id={`${ids}-halo`} cx="0.5" cy="0.5" r="0.5">
          <Stop at={0.5} color={C.accent} alpha={0.14} />
          <Stop at={1} color={C.accent} alpha={0} />
        </radialGradient>
      </defs>
      <g clipPath={`url(#${ids}-clip)`}>
        {BEADS.map((bead, i) => {
          const rx = RING_RX[bead.ring]
          const [x, y] = ringPoint(rx, bead.angle)
          const dur = at(MOTION.orbitSeconds, bead.ring)
          const reverse = bead.ring === 1
          // The ring path starts at angle 0 and runs clockwise; a reversed lap starts from the far end.
          const start = bead.angle / 360
          const begin = -dur * (reverse ? 1 - start : start)
          return (
            <g key={i} transform={animated ? undefined : `translate(${x.toFixed(1)} ${y.toFixed(1)})`}>
              <Bead size={bead.size} ids={ids} />
              {animated && (
                <animateMotion dur={`${dur}s`} begin={`${begin}s`} repeatCount="indefinite" path={ringPath(rx)} {...(reverse && { keyPoints: '1;0', keyTimes: '0;1', calcMode: 'linear' })} />
              )}
            </g>
          )
        })}
      </g>
    </svg>
  )
}

/* ---------- the object taken apart ---------- */

// Extra side thickness each plate grows once it is apart. Zero at rest, so the stack matches the object.
const SKIRT = [0, 4, 0, 10, 10]

const Plate = ({ index, progress, children }: { index: number; progress: MotionValue<number>; children: ReactNode }) => {
  const y = useTransform(progress, (v) => plateY(index, v))
  const scale = useTransform(progress, (v) => plateScale(index, v))
  const apart = useTransform(progress, (v) => plateProgress(index, v))
  const shadow = useTransform(apart, (v) => v * 0.16)
  const slab = at(PLATE_SLABS, index)
  const skirt = at(SKIRT, index)
  return (
    <m.g style={{ y, scale }}>
      {/* The shadow a plate casts on the one below it as they part. */}
      {index > 0 && <m.path d={topPath(slab, -6, CX, slab.depth + 34)} fill={C.shadow} filter="url(#n3-blur-spill)" style={{ opacity: shadow }} />}
      {skirt > 0 && (
        <m.g style={{ opacity: apart }}>
          <SlabBody slab={{ ...slab, top: slab.top + slab.depth - 1, depth: skirt + 1 }} />
        </m.g>
      )}
      {children}
    </m.g>
  )
}

/** The stage number engraved into a plate's top face near its front corner. */
const PlateNumber = ({ slab, n, main = false }: { slab: Slab; n: number; main?: boolean }) => {
  const k = slab.half * 0.56
  const [x, y] = project(k, k, CX, slab.top)
  const plane = `matrix(${FACE_MATRIX.top} 0 0) rotate(-45)`
  const label = String(n).padStart(2, '0')
  const text = { textAnchor: 'middle' as const, dominantBaseline: 'central' as const, fontSize: 25, fontWeight: 500, letterSpacing: 2.5 }
  return (
    <g transform={`translate(${x.toFixed(2)} ${y.toFixed(2)})`}>
      <text {...text} transform={`translate(0 0.9) ${plane}`} fill={C.s0} opacity="0.95">{label}</text>
      <text {...text} transform={plane} fill={main ? C.accent : C.edgeStrong}>{label}</text>
    </g>
  )
}

// Light coming up on the main plate: a ring and a centre in its plane.
const MainEmphasis = ({ progress }: { progress: MotionValue<number> }) => {
  const on = useTransform(progress, (v) => clamp((v - 0.5) / 0.4))
  const rim = useTransform(on, (v) => v * 0.9)
  const halo = useTransform(on, (v) => v * 0.55)
  const spill = useTransform(halo, (v) => v * 0.35)
  return (
    <g transform={`translate(${CX} ${MID.top}) matrix(${FACE_MATRIX.top} 0 0)`}>
      <m.circle r="86" fill={C.accent} filter="url(#n3-blur-spill)" style={{ opacity: spill }} />
      <m.circle r="56" fill="none" stroke={C.accent} strokeWidth="1.4" style={{ opacity: rim }} />
      <m.circle r="38" fill="none" stroke={C.accent} strokeWidth="1" strokeDasharray="3 6" style={{ opacity: halo }} />
      <m.circle r="9" fill={C.accent} style={{ opacity: rim }} />
    </g>
  )
}

/** The object as its five stage plates, driven by `progress` (0 stacked, 1 apart). */
const ExplodedCore = ({ progress, ...props }: SVGProps<SVGSVGElement> & { progress: MotionValue<number> }) => {
  const strongGlow = useTransform(progress, (v) => clamp((v - 0.4) / 0.5) * 0.6)
  return (
    <svg viewBox="0 0 1000 1000" aria-hidden {...props}>
      <CoreDefs />
      <Plate index={0} progress={progress}>
        <SlabBody slab={at(PLATE_SLABS, 0)} />
        <SlabTop slab={at(PLATE_SLABS, 0)} groove={10} />
        <PlateNumber slab={at(PLATE_SLABS, 0)} n={1} />
        <BaseMarks />
      </Plate>
      <Plate index={1} progress={progress}>
        <SlabBody slab={at(PLATE_SLABS, 1)} />
        <SlabTop slab={at(PLATE_SLABS, 1)} groove={10} />
        <PlateNumber slab={at(PLATE_SLABS, 1)} n={2} />
        <PanelLine slab={BASE} side="left" v={0.3} />
        <PanelLine slab={BASE} side="right" v={0.3} />
      </Plate>
      <Plate index={MAIN_PLATE} progress={progress}>
        <SeamGlow />
        <m.path d={bodyPath(SEAM)} fill={C.accent} filter="url(#n3-blur-glow)" style={{ opacity: strongGlow }} />
        <path d={bodyPath(SEAM)} fill="url(#n3-seam)" />
        <SlabBody slab={MID} />
        <SlabTop slab={MID} groove={11} />
        <PlateNumber slab={MID} n={3} main />
        <MidDetails />
        <MainEmphasis progress={progress} />
      </Plate>
      <Plate index={3} progress={progress}>
        <SlabBody slab={at(PLATE_SLABS, 3)} />
        <SlabTop slab={at(PLATE_SLABS, 3)} />
        <Inlay slab={at(PLATE_SLABS, 3)} />
        <PlateNumber slab={at(PLATE_SLABS, 3)} n={4} />
      </Plate>
      <Plate index={4} progress={progress}>
        <SlabBody slab={at(PLATE_SLABS, 4)} />
        <SlabTop slab={at(PLATE_SLABS, 4)} />
        <Inlay slab={CAP} />
        <CoreEmblem x={CX} y={CAP.top} />
      </Plate>
    </svg>
  )
}

/* ---------- stage cards ---------- */

/** One stage: its number and icon, its title, and the tools behind it. Sized in em. */
const StageCardBody = ({ index }: { index: number }) => {
  const stage = at(STAGES, index)
  const Icon = stage.icon
  return (
    <div className="grid grid-cols-[1.35em_minmax(0,1fr)] items-start gap-x-[0.5em]">
      <span className="num col-start-1 row-start-1 flex h-[1.64em] items-center text-[0.8em] font-medium text-muted">{String(index + 1).padStart(2, '0')}</span>
      <div className="col-start-2 row-start-1 flex flex-wrap items-baseline justify-between gap-x-[0.6em]">
        <p className="text-[1.05em] leading-[1.25] font-semibold tracking-[-0.015em] text-text">{stage.title}</p>
        {stage.main && <span className="shrink-0 text-[0.72em] font-semibold tracking-[0.12em] text-accent uppercase">Active</span>}
      </div>
      <span className="col-start-1 row-start-2 mt-[0.4em] flex h-[1.276em] items-center">
        <Icon className="size-[1.25em] text-accent" strokeWidth={1.7} aria-hidden />
      </span>
      <p className="col-start-2 row-start-2 mt-[0.4em] text-[0.88em] leading-[1.45] text-muted">{stage.items.join(' · ')}</p>
    </div>
  )
}

const pct = (n: number) => `${(n / ARTBOARD) * 100}%`

// Cards ease away from the object: left cards to the left, right cards to the right.
const cardDirection = (index: number) => (at(STAGES, index).side === 'left' ? -1 : 1)

// One card beside its plate. Hidden at rest; it fades in and eases outward as the stack opens.
const StageCard = ({ index, progress, open, lit, onHover }: { index: number; progress: MotionValue<number>; open: boolean; lit: boolean; onHover: (index: number | null) => void }) => {
  const opacity = useTransform(progress, [0.35, 0.9], [0, 1])
  const x = useTransform(progress, [0, 1], [-cardDirection(index) * STAGE_CARDS.restInset, cardDirection(index) * STAGE_CARDS.outward])
  const stage = at(STAGES, index)
  const { edge, width } = STAGE_CARDS[stage.side]
  const left = stage.side === 'left' ? edge : 100 - edge - width
  return (
    <li style={{ top: pct(cornerY(index)), left: `${left}%`, width: `${width}%` }} className="absolute -translate-y-1/2">
      <m.div
        style={{ opacity, x }}
        onPointerEnter={(e) => { if (e.pointerType === 'mouse') onHover(index) }}
        onPointerLeave={() => onHover(null)}
        className={cx('n3-stage-card px-[0.9em] py-[0.85em]', open && 'pointer-events-auto', lit && 'n3-stage-card-lit')}
      >
        <StageCardBody index={index} />
      </m.div>
    </li>
  )
}

/**
 * The five stages as floating cards beside their plates, from tablet up. The same content is always
 * available as a list below the visual on small screens and to assistive technology (StageList).
 */
const StageCards = ({ progress, open, hovered, onHover }: { progress: MotionValue<number>; open: boolean; hovered: number | null; onHover: (index: number | null) => void }) => (
  <ul aria-hidden className="pointer-events-none absolute inset-0 m-0 hidden list-none p-0 text-[clamp(10px,1.7cqw,15px)] md:block">
    {STAGES.map((stage, i) => (
      <StageCard key={stage.title} index={i} progress={progress} open={open} lit={hovered === i} onHover={onHover} />
    ))}
  </ul>
)

// Where a connector meets the plate's corner and the card's node, in artboard units.
const lineEnds = (plate: number, card: number, side: 'left' | 'right') => {
  const dir = side === 'right' ? 1 : -1
  return { plateX: plate + dir * 7, nodeX: card - dir * 10 }
}

// Card → node → hairline → the corner of its plate. A bead runs the line while the stack is open.
const StageConnector = ({ index, lit, active, progress }: { index: number; lit: boolean; active: boolean; progress: MotionValue<number> }) => {
  const stage = at(STAGES, index)
  const { edge, width } = STAGE_CARDS[stage.side]
  const card = stage.side === 'left' ? (edge + width) * 10 : (100 - edge - width) * 10
  const { plateX, nodeX } = lineEnds(tipX(index, stage.side), card, stage.side)
  const y = cornerY(index)
  const show = useTransform(progress, [0.55, 0.9], [0, 1])
  const t = useMotionValue(0)
  const beadX = useTransform(t, (k) => nodeX + (plateX - nodeX) * k)
  const beadOpacity = useTransform([t, show], (v: number[]) => at(v, 1) * Math.sin(Math.PI * at(v, 0)))

  useEffect(() => {
    if (!active) return
    const controls = animate(t, [0, 1], { duration: STAGE_CARDS.beadSeconds, ease: 'easeInOut', repeat: Infinity, repeatDelay: 1.4, delay: 0.5 + index * 0.25 })
    return () => {
      controls.stop()
      t.set(0)
    }
  }, [active, index, t])

  return (
    <m.svg aria-hidden viewBox={`0 0 ${ARTBOARD} ${ARTBOARD}`} style={{ opacity: show }} className="pointer-events-none absolute inset-0 size-full overflow-visible">
      <line x1={plateX} x2={nodeX} y1={y} y2={y} stroke={C.edgeStrong} strokeWidth="1" />
      <m.line x1={plateX} x2={nodeX} y1={y} y2={y} stroke={C.accent} strokeWidth="1.2" initial={false} animate={{ opacity: lit ? 0.9 : 0 }} transition={{ duration: 0.25 }} />
      <circle cx={plateX} cy={y} r="2.6" fill={C.edgeStrong} />
      <m.circle cx={nodeX} cy={y} r={stage.main ? 10 : 8} fill={C.accent} initial={false} animate={{ opacity: lit || stage.main ? 0.22 : 0.12 }} transition={{ duration: 0.25 }} />
      <circle cx={nodeX} cy={y} r="3.6" fill={C.accent} />
      <m.circle cx={beadX} cy={y} r="2.6" fill={C.accent} style={{ opacity: beadOpacity }} />
    </m.svg>
  )
}

/** The stages as a plain list: under the visual on a phone, and for screen readers at every size. */
const StageList = () => (
  <section aria-labelledby="n3-stages" className="md:sr-only">
    <h2 id="n3-stages" className="sr-only">What a scan does, step by step</h2>
    <ol className="m-0 grid list-none grid-cols-1 gap-2.5 p-0 text-[13px] sm:grid-cols-2">
      {STAGES.map((stage, i) => (
        <li key={stage.title} className="n3-stage-card px-[1.05em] py-[0.95em]">
          <StageCardBody index={i} />
        </li>
      ))}
    </ol>
  </section>
)

/* ---------- the visual ---------- */

const subscribeToVisibility = (onChange: () => void) => {
  document.addEventListener('visibilitychange', onChange)
  return () => document.removeEventListener('visibilitychange', onChange)
}
const isPageVisible = () => !document.hidden

// Each layer slides against the pointer by a different amount, which is what reads as depth.
const ParallaxLayer = ({ x, y, reach, children }: { x: MotionValue<number>; y: MotionValue<number>; reach: number; children: ReactNode }) => {
  const tx = useTransform(x, (v) => v * reach)
  const ty = useTransform(y, (v) => v * reach)
  return (
    <m.div style={{ x: tx, y: ty }} className="pointer-events-none absolute inset-0">
      {children}
    </m.div>
  )
}

// The tilt toward the cursor and the slow float, shared by every layer that moves with the stack.
const Tilted = ({ rotateX, rotateY, children }: { rotateX: MotionValue<number>; rotateY: MotionValue<number>; children: ReactNode }) => (
  <div className="pointer-events-none absolute inset-0 [perspective:1400px]">
    <m.div style={{ rotateX, rotateY }} className="absolute inset-0">
      <div className="n3-float absolute inset-0">{children}</div>
    </m.div>
  </div>
)

const CoreVisual = () => {
  const [open, setOpen] = useState(false)
  const [hovered, setHovered] = useState<number | null>(null)
  const pointerType = useRef('mouse')
  const visualRef = useRef<HTMLDivElement>(null)
  const reduce = useReducedMotion() ?? false

  // The margin covers the outer orbit and its beads running a little past the visual's box.
  const onScreen = useInView(visualRef, { initial: true, margin: '40px' })
  const pageVisible = useSyncExternalStore(subscribeToVisibility, isPageVisible, () => true)

  const px = useMotionValue(0)
  const py = useMotionValue(0)
  const x = useSpring(px, { stiffness: 55, damping: 18, mass: 0.9 })
  const y = useSpring(py, { stiffness: 55, damping: 18, mass: 0.9 })
  const rotateY = useTransform(x, (v) => v * MOTION.tiltDegrees)

  // 0 = stacked, 1 = apart. One spring drives the plates, connectors, cards and shadow together.
  const target = useMotionValue(0)
  const progress = useSpring(target, reduce ? { duration: 0.01 } : EXPLODE.spring)

  // While it is open the stack also leans back a little more, which is where the extra depth comes from.
  const rotateX = useTransform([y, progress], (v: number[]) => at(v, 0) * -MOTION.tiltDegrees + at(v, 1) * 4)
  const restOpacity = useTransform(progress, [0, 0.04], [1, 0])
  const explodedOpacity = useTransform(progress, [0, 0.03], [0, 1])
  const shadowOpacity = useTransform(progress, [0, 1], [1, 0.55])
  const orbitOpacity = useTransform(progress, [0, 0.6], [1, MOTION.orbitOpenOpacity])
  const hintOpacity = useTransform(progress, [0, 0.25], [1, 0])

  // The beads hold still while the stack is open, off screen or in a hidden tab.
  const beadsPaused = open || !onScreen || !pageVisible

  useEffect(() => {
    target.set(open ? 1 : 0)
  }, [open, target])

  const handlePointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (reduce || e.pointerType !== 'mouse') return
    const box = e.currentTarget.getBoundingClientRect()
    px.set(((e.clientX - box.left) / box.width - 0.5) * 2)
    py.set(((e.clientY - box.top) / box.height - 0.5) * 2)
  }
  const handlePointerLeave = () => {
    px.set(0)
    py.set(0)
    setOpen(false)
  }
  // Hovering a card lights its connector and opens the stack, the same as hovering the object.
  const handleCardHover = (index: number | null) => {
    setHovered(index)
    if (index !== null) setOpen(true)
  }
  // A mouse opens it by hovering. Touch and keyboard have no hover, so they toggle instead.
  const handleCoreClick = (e: MouseEvent<HTMLButtonElement>) => {
    if (e.detail === 0 || pointerType.current !== 'mouse') setOpen((v) => !v)
  }

  return (
    <LazyMotion features={domAnimation}>
      <div
        ref={visualRef}
        onPointerMove={handlePointerMove}
        onPointerLeave={handlePointerLeave}
        className="n3-enter @container relative -my-[6%] -ml-[12.5%] aspect-square w-[125%] max-w-none md:mx-auto md:my-0 md:w-full md:max-w-[840px] lg:mx-0 lg:w-[104%] lg:max-w-none"
      >
        <div className="absolute inset-0">
          <div aria-hidden className="n3-halo pointer-events-none absolute inset-[6%]" />
          <div className="n3-fade-edge absolute inset-0">
            <ParallaxLayer x={x} y={y} reach={-MOTION.backdropParallax}>
              <DepthBackdrop className="absolute inset-0 size-full overflow-visible" />
              <TechnicalBackdrop className="absolute inset-0 size-full overflow-visible" />
            </ParallaxLayer>
          </div>
          {/* The orbits sit outside the faded layer: the outer ring runs past the visual's box. */}
          <ParallaxLayer x={x} y={y} reach={MOTION.ringParallax}>
            <m.div style={{ opacity: orbitOpacity }} className="absolute inset-0">
              <OrbitalSystem className="absolute inset-0 size-full overflow-visible" />
              <Particles half="back" animated={!reduce} paused={beadsPaused} className="absolute inset-0 size-full overflow-visible" />
            </m.div>
          </ParallaxLayer>
          <m.div style={{ opacity: shadowOpacity }} className="absolute inset-0">
            <CoreShadow className="pointer-events-none absolute inset-0 size-full overflow-visible" />
          </m.div>
          <Tilted rotateX={rotateX} rotateY={rotateY}>
            <m.div style={{ opacity: restOpacity }} className="absolute inset-0">
              <CoreObject className="absolute inset-0 size-full overflow-visible" />
            </m.div>
            <m.div style={{ opacity: explodedOpacity }} className="absolute inset-0">
              <ExplodedCore progress={progress} className="absolute inset-0 size-full overflow-visible" />
            </m.div>
            <div className="pointer-events-none absolute inset-0 hidden md:block">
              {STAGES.map((stage, i) => (
                <StageConnector key={stage.title} index={i} lit={hovered === i} active={open && !reduce} progress={progress} />
              ))}
            </div>
          </Tilted>
          <ParallaxLayer x={x} y={y} reach={MOTION.ringParallax}>
            <m.div style={{ opacity: orbitOpacity }} className="absolute inset-0">
              <Particles half="front" animated={!reduce} paused={beadsPaused} className="absolute inset-0 size-full overflow-visible" />
            </m.div>
          </ParallaxLayer>
          {/* The cards ride the same tilt and float in a layer of their own, above the front orbit. */}
          <Tilted rotateX={rotateX} rotateY={rotateY}>
            <StageCards progress={progress} open={open} hovered={hovered} onHover={handleCardHover} />
          </Tilted>
        </div>

        {/* A quiet invitation under the object, where it can be opened (tablet up; a phone lists the steps
            below instead). Touch screens have no hover, so they are told to tap. */}
        <m.p aria-hidden style={{ opacity: hintOpacity }} className="pointer-events-none absolute top-[84%] left-1/2 m-0 hidden -translate-x-1/2 items-center gap-1.5 text-[0.8125rem] whitespace-nowrap text-muted md:flex">
          <MousePointer2 className="size-3.5 text-accent" strokeWidth={1.8} />
          <span className="[@media(hover:none)]:hidden">Hover to see what a scan does</span>
          <span className="hidden [@media(hover:none)]:inline">Tap to see what a scan does</span>
        </m.p>

        <button
          type="button"
          aria-pressed={open}
          aria-label="Take the scan apart into its five steps"
          onPointerDown={(e) => { pointerType.current = e.pointerType }}
          onPointerEnter={(e) => { if (e.pointerType === 'mouse') setOpen(true) }}
          onClick={handleCoreClick}
          onBlur={() => setOpen(false)}
          className="absolute top-[30%] left-[22%] hidden h-[44%] w-[56%] cursor-default rounded-[3rem] md:block"
        />
      </div>
      <StageList />
    </LazyMotion>
  )
}

/* ---------- copy, floor, nav ---------- */

/** A button label drawn as two faces of a small cube; hovering the button turns the cube over. */
const FlipLabel = ({ children, className }: { children: ReactNode; className?: string }) => (
  <span className="n3-flip-box">
    <span className={cx('n3-flip-face', className)}>{children}</span>
    <span aria-hidden className={cx('n3-flip-face n3-flip-back', className)}>{children}</span>
  </span>
)

const HeroCopy = ({ signedIn }: { signedIn: boolean }) => (
  <div className="flex flex-col justify-center">
    <p className="n3-rise n3-delay-1 flex items-center gap-3 text-[0.75rem] font-medium tracking-[0.22em] text-muted uppercase">
      <span aria-hidden className="n3-dot size-2 rounded-full bg-accent" />
      {COPY.eyebrow}
    </p>
    <h1 id="n3-title" className="n3-rise n3-delay-2 n3-h1 mt-7 font-normal text-text">
      {COPY.headline.map((line, i) => (
        <span key={line} className="block">
          {line}
          {i === COPY.headline.length - 1 && <span className="text-accent"> {COPY.accentWord}</span>}
        </span>
      ))}
    </h1>
    <p className="n3-rise n3-delay-3 mt-7 max-w-[32rem] text-[1.0625rem] leading-[1.6] text-muted lg:text-[1.1875rem]">{COPY.body}</p>
    <div className="n3-rise n3-delay-4 mt-9 flex flex-wrap items-center gap-3">
      <Link to={signedIn ? '/' : '/login'} className="n3-flip inline-flex h-13 items-center rounded-full bg-accent px-7 text-base font-medium text-on-accent sm:h-14">
        <FlipLabel className="gap-2.5">
          {signedIn ? 'Open the dashboard' : 'Sign in'}
          <ArrowRight className="size-4" strokeWidth={1.8} aria-hidden />
        </FlipLabel>
      </Link>
      <a href={REPOSITORY} target="_blank" rel="noreferrer noopener" className="n3-flip inline-flex h-13 items-center rounded-full border border-border-strong bg-surface px-6 text-base text-text sm:h-14">
        <FlipLabel>Source code and documentation</FlipLabel>
        <span className="sr-only"> (opens in a new tab)</span>
      </a>
    </div>
    <dl className="n3-rise n3-delay-5 mt-12 grid grid-cols-3 sm:flex sm:items-stretch lg:mt-20">
      {FACTS.map(({ value, label, icon: Icon }, i) => (
        <div key={value} className={cx('flex flex-col items-start gap-2 pr-3 sm:flex-row sm:items-center sm:gap-3 sm:pr-8', i > 0 && 'border-l border-border pl-4 sm:pl-8')}>
          <Icon className="size-8 shrink-0 text-text" strokeWidth={1.25} aria-hidden />
          <div>
            <dt className="text-sm leading-5 font-medium text-text">{value}</dt>
            <dd className="text-[0.8125rem] leading-5 text-muted">{label}</dd>
          </div>
        </div>
      ))}
    </dl>
  </div>
)

// One diamond of the isometric floor: the same 30° axes the object is drawn on.
const CELL = { w: 84, h: 48 }

const FloorGrid = ({ id, stroke, strokeWidth = 0.8, ...props }: SVGProps<SVGSVGElement> & { id: string; stroke: string; strokeWidth?: number }) => (
  <svg aria-hidden width="100%" height="100%" {...props}>
    <defs>
      <pattern id={id} width={CELL.w} height={CELL.h} patternUnits="userSpaceOnUse">
        <path d={`M0 ${CELL.h / 2}L${CELL.w / 2} 0L${CELL.w} ${CELL.h / 2}M0 ${CELL.h / 2}L${CELL.w / 2} ${CELL.h}L${CELL.w} ${CELL.h / 2}`} fill="none" stroke={stroke} strokeWidth={strokeWidth} />
      </pattern>
    </defs>
    <rect width="100%" height="100%" fill={`url(#${id})`} />
  </svg>
)

// Diameter of the cursor spotlight, in px.
const SPOT = 340

/**
 * The floor grid, plus an accent-coloured copy seen through a round window that follows the cursor.
 * Window and grid move by opposite transforms only, so nothing repaints.
 */
const HeroFloor = () => {
  const ref = useRef<HTMLDivElement>(null)
  const spotRef = useRef<HTMLDivElement>(null)
  const litRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = ref.current
    const spot = spotRef.current
    const lit = litRef.current
    const section = el?.parentElement
    if (!el || !spot || !lit || !section) return

    spot.style.width = `${SPOT}px`
    spot.style.height = `${SPOT}px`
    // The lit grid matches the section's size, so its pattern lines up with the quiet one.
    const resize = new ResizeObserver((entries) => {
      const box = entries[0]?.contentRect
      if (!box) return
      lit.style.width = `${box.width}px`
      lit.style.height = `${box.height}px`
    })
    resize.observe(section)

    let frame = 0
    const handlePointerMove = (e: PointerEvent) => {
      if (e.pointerType !== 'mouse') return
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => {
        const box = section.getBoundingClientRect()
        const x = e.clientX - box.left - SPOT / 2
        const y = e.clientY - box.top - SPOT / 2
        spot.style.transform = `translate3d(${x}px, ${y}px, 0)`
        lit.style.transform = `translate3d(${-x}px, ${-y}px, 0)`
        el.dataset.spot = 'on'
      })
    }
    const handlePointerLeave = () => {
      cancelAnimationFrame(frame)
      el.dataset.spot = 'off'
    }
    section.addEventListener('pointermove', handlePointerMove)
    section.addEventListener('pointerleave', handlePointerLeave)
    return () => {
      cancelAnimationFrame(frame)
      resize.disconnect()
      section.removeEventListener('pointermove', handlePointerMove)
      section.removeEventListener('pointerleave', handlePointerLeave)
    }
  }, [])

  return (
    <div ref={ref} aria-hidden data-spot="off" className="pointer-events-none absolute inset-0 -z-10 overflow-hidden">
      <FloorGrid id="n3-floor-cell" stroke={C.edge} className="n3-floor absolute inset-0" />
      <div ref={spotRef} className="n3-floor-spot">
        <div ref={litRef} className="n3-floor-lit">
          <FloorGrid id="n3-floor-cell-lit" stroke={C.accent} strokeWidth={1} className="block size-full" />
        </div>
      </div>
    </div>
  )
}

const Navbar = ({ signedIn }: { signedIn: boolean }) => {
  const [scrolled, setScrolled] = useState(false)
  const [theme, setTheme] = useTheme()
  const wrapRef = useRef<HTMLElement>(null)

  useEffect(() => {
    const handleScroll = () => setScrolled(window.scrollY > 12)
    handleScroll()
    window.addEventListener('scroll', handleScroll, { passive: true })
    return () => window.removeEventListener('scroll', handleScroll)
  }, [])

  // The hero fills what the nav leaves, so the nav's real height is measured and kept up to date.
  useEffect(() => {
    const el = wrapRef.current
    const root = el?.closest<HTMLElement>('.n3-root')
    if (!el || !root) return
    const measure = () => root.style.setProperty('--n3-nav-space', `${el.getBoundingClientRect().height}px`)
    const observer = new ResizeObserver(measure)
    measure()
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  return (
    <header ref={wrapRef} className="n3-drop sticky top-0 z-50">
      <div className={cx('n3-nav-bar', scrolled && 'n3-nav-bar-scrolled')}>
        <nav aria-label="Primary" className="n3-frame mx-auto flex h-18 max-w-360 items-center justify-between lg:h-24">
          <Link to="/welcome" aria-label="Watchtower home" className="flex items-center rounded-md">
            <Brand />
          </Link>
          <div className="flex items-center gap-2 sm:gap-4">
            <button
              type="button"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              aria-label={theme === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme'}
              className="grid size-11 place-items-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text"
            >
              {theme === 'dark' ? <Sun aria-hidden className="size-5" strokeWidth={1.6} /> : <Moon aria-hidden className="size-5" strokeWidth={1.6} />}
            </button>
            <Link to={signedIn ? '/' : '/login'} className="n3-flip inline-flex h-11 items-center rounded-full bg-text px-5 text-[0.9375rem] font-medium text-bg sm:h-13 sm:px-6 sm:text-base">
              <FlipLabel className="gap-2">
                {signedIn ? 'Dashboard' : 'Sign in'}
                <ArrowRight className="size-4" strokeWidth={1.8} aria-hidden />
              </FlipLabel>
            </Link>
          </div>
        </nav>
      </div>
    </header>
  )
}

export function LandingPage() {
  // Whether a session exists only changes where the buttons lead; the page is public either way.
  const session = useQuery(sessionQuery)
  const signedIn = Boolean(session.data)
  return (
    <div className="n3-root n3-bg w-full text-text antialiased">
      <Navbar signedIn={signedIn} />
      <main>
        <section aria-labelledby="n3-title" className="n3-hero relative isolate overflow-x-clip">
          <HeroFloor />
          <div className="n3-frame mx-auto grid max-w-360 items-center gap-6 pt-6 pb-12 lg:min-h-[inherit] lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:gap-12 lg:py-10 xl:grid-cols-[minmax(0,0.92fr)_minmax(0,1.08fr)] xl:gap-20">
            <HeroCopy signedIn={signedIn} />
            <CoreVisual />
          </div>
        </section>
      </main>
    </div>
  )
}
