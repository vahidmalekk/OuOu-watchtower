// A page background: a grid that bends toward the pointer and sends a ring out from every click.
// It is drawn on a canvas in the theme's own colours (the page background, the text colour for the
// resting grid, the accent where the pointer is), read from the design tokens, so it follows the
// dark and the light theme. It is decoration only: hidden from assistive technology, it takes no
// pointer events, and with "reduce motion" set it is drawn once and stays still.
import { useEffect, useRef } from 'react'
import { useTheme } from '../lib/theme'

type RGB = { r: number; g: number; b: number }
type Ripple = { x: number; y: number; born: number }

const CELL = 55 // target size of a grid cell, in CSS pixels
const REACH = 260 // how far from the pointer the grid reacts
const MAX_WARP = 24 // how far a crossing is pulled, at most
const FOLLOW = 0.08 // how quickly the bend follows the pointer (per frame)
const DOT_GAP = 28
const WAVE = 55 // width of a click's ring
const FAR = -9999

/**
 * Reads a colour token of the current theme. The build shortens colours where it can (#ffffff
 * becomes #fff), so both hex forms are read. Null when the token is not a hex colour.
 */
function token(name: string): RGB | null {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(getComputedStyle(document.documentElement).getPropertyValue(name).trim())
  let hex = m?.[1]
  if (!hex) return null
  if (hex.length === 3) hex = hex.replace(/./g, (c) => c + c)
  const n = parseInt(hex, 16)
  return { r: n >> 16, g: (n >> 8) & 255, b: n & 255 }
}

const lerp = (a: number, b: number, t: number) => a + (b - a) * t
const smooth = (t: number) => t * t * (3 - 2 * t)
const paint = (from: RGB, to: RGB, t: number, alpha: number) =>
  `rgba(${Math.round(lerp(from.r, to.r, t))},${Math.round(lerp(from.g, to.g, t))},${Math.round(lerp(from.b, to.b, t))},${alpha.toFixed(3)})`
const at = (a: Float32Array, i: number) => a[i] ?? 0

export function KineticGrid() {
  const ref = useRef<HTMLCanvasElement>(null)
  const [theme] = useTheme()

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    const bg = token('--bg')
    const ink = token('--text')
    const accent = token('--accent')
    if (!canvas || !ctx || !bg || !ink || !accent) return
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches

    let w = 0
    let h = 0
    let raf = 0
    const mouse = { x: FAR, y: FAR }
    const target = { x: FAR, y: FAR }
    const ripples: Ripple[] = []

    const draw = (now: number) => {
      ctx.fillStyle = paint(bg, bg, 0, 1)
      ctx.fillRect(0, 0, w, h)

      // A faint field of dots under the grid.
      ctx.fillStyle = paint(ink, ink, 0, 0.05)
      for (let x = DOT_GAP / 2; x < w; x += DOT_GAP) {
        for (let y = DOT_GAP / 2; y < h; y += DOT_GAP) {
          ctx.beginPath()
          ctx.arc(x, y, 0.7, 0, Math.PI * 2)
          ctx.fill()
        }
      }

      for (let i = ripples.length - 1; i >= 0; i--) {
        const r = ripples[i]
        if (r && (now - r.born) / 1000 > 1 / 1.2) ripples.splice(i, 1)
      }

      // Where every crossing of the grid is now, and how close the pointer is to it (0..1).
      const cols = Math.max(2, Math.ceil(w / CELL)) + 1
      const rows = Math.max(2, Math.ceil(h / CELL)) + 1
      const cellW = w / (cols - 1)
      const cellH = h / (rows - 1)
      const xs = new Float32Array(cols * rows)
      const ys = new Float32Array(cols * rows)
      const near = new Float32Array(cols * rows)
      for (let row = 0; row < rows; row++) {
        for (let col = 0; col < cols; col++) {
          const gx = col * cellW
          const gy = row * cellH
          // The outer rows and columns stay put, so the grid keeps its frame.
          const colPin = Math.min(col / 1.5, (cols - 1 - col) / 1.5, 1)
          const rowPin = Math.min(row / 1.5, (rows - 1 - row) / 1.5, 1)
          const pin = colPin * colPin * rowPin * rowPin
          let x = gx
          let y = gy
          for (const r of ripples) {
            const age = Math.max(0, (now - r.born) / 1000)
            const dx = gx - r.x
            const dy = gy - r.y
            const diff = Math.hypot(dx, dy) - age * 400
            if (Math.abs(diff) < WAVE) {
              const push = (1 - Math.abs(diff) / WAVE) * Math.max(0, 1 - age * 1.2) * 18 * pin * (diff < 0 ? 1 : -1)
              const angle = Math.atan2(dy, dx)
              x += Math.cos(angle) * push
              y += Math.sin(angle) * push
            }
          }
          const dx = gx - mouse.x
          const dy = gy - mouse.y
          const dist = Math.hypot(dx, dy)
          if (dist < REACH && dist > 0 && pin > 0) {
            const t = dist / REACH
            const pull = (1 - t) * (1 - t) * Math.min(1, dist / 60) * MAX_WARP * pin
            const angle = Math.atan2(dy, dx)
            x -= Math.cos(angle) * pull
            y -= Math.sin(angle) * pull
          }
          const i = row * cols + col
          xs[i] = x
          ys[i] = y
          near[i] = Math.max(0, 1 - dist / REACH) * pin
        }
      }

      const segment = (a: number, b: number) => {
        const t = smooth((at(near, a) + at(near, b)) / 2)
        ctx.beginPath()
        ctx.moveTo(at(xs, a), at(ys, a))
        ctx.lineTo(at(xs, b), at(ys, b))
        ctx.strokeStyle = paint(ink, accent, t, lerp(0.1, 0.9, t))
        ctx.lineWidth = lerp(0.8, 1.5, t)
        ctx.stroke()
      }
      for (let row = 0; row < rows; row++) for (let col = 0; col < cols - 1; col++) segment(row * cols + col, row * cols + col + 1)
      for (let col = 0; col < cols; col++) for (let row = 0; row < rows - 1; row++) segment(row * cols + col, (row + 1) * cols + col)

      for (let i = 0; i < cols * rows; i++) {
        const t = smooth(at(near, i))
        const x = at(xs, i)
        const y = at(ys, i)
        const radius = lerp(1.8, 3.2, t)
        if (t > 0.3) {
          const glow = radius + lerp(0, 6, (t - 0.3) / 0.7)
          const g = ctx.createRadialGradient(x, y, radius * 0.5, x, y, glow)
          g.addColorStop(0, paint(accent, accent, 0, t * 0.3))
          g.addColorStop(1, paint(accent, accent, 0, 0))
          ctx.beginPath()
          ctx.arc(x, y, glow, 0, Math.PI * 2)
          ctx.fillStyle = g
          ctx.fill()
        }
        ctx.beginPath()
        ctx.arc(x, y, radius, 0, Math.PI * 2)
        ctx.fillStyle = paint(ink, accent, t, lerp(0.18, 1, t))
        ctx.fill()
      }

      for (const r of ripples) {
        const age = Math.max(0, (now - r.born) / 1000)
        ctx.beginPath()
        ctx.arc(r.x, r.y, age * 400, 0, Math.PI * 2)
        ctx.strokeStyle = paint(accent, accent, 0, Math.max(0, 1 - age * 1.2) * 0.28)
        ctx.lineWidth = 1.5
        ctx.stroke()
      }
    }

    const frame = (now: number) => {
      mouse.x = lerp(mouse.x, target.x, FOLLOW)
      mouse.y = lerp(mouse.y, target.y, FOLLOW)
      draw(now)
      raf = requestAnimationFrame(frame)
    }
    const resize = () => {
      const scale = Math.min(window.devicePixelRatio || 1, 2)
      w = window.innerWidth
      h = window.innerHeight
      canvas.width = Math.round(w * scale)
      canvas.height = Math.round(h * scale)
      ctx.setTransform(scale, 0, 0, scale, 0, 0)
      if (still) draw(performance.now())
    }
    const onMove = (e: PointerEvent) => {
      // The first position is taken at once, so the bend does not fly in from outside the page.
      if (mouse.x === FAR) {
        mouse.x = e.clientX
        mouse.y = e.clientY
      }
      target.x = e.clientX
      target.y = e.clientY
    }
    const onDown = (e: PointerEvent) => {
      ripples.push({ x: e.clientX, y: e.clientY, born: performance.now() })
    }

    resize()
    window.addEventListener('resize', resize)
    if (!still) {
      window.addEventListener('pointermove', onMove)
      window.addEventListener('pointerdown', onDown)
      raf = requestAnimationFrame(frame)
    }
    return () => {
      window.removeEventListener('resize', resize)
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerdown', onDown)
      cancelAnimationFrame(raf)
    }
  }, [theme])

  return <canvas ref={ref} aria-hidden className="pointer-events-none fixed inset-0 z-0 size-full" />
}
