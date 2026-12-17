import AxeBuilder from '@axe-core/playwright'
import { expect, type Browser, type Locator, type Page } from '@playwright/test'

// Shared helpers for the discovery specs, which run against the closed DNS lab (deploy/lab).

export const ADMIN = { email: 'admin@example.com', password: 'correct-horse-battery-staple' }
export const BASE = process.env.BASE_URL ?? 'http://127.0.0.1:28080'
export const SINK = process.env.SINK_URL ?? 'http://127.0.0.1:28081'
export const LAB_DNS = '10.213.77.53'
export const LAB_SINK = 'http://10.213.77.80:9000'

export async function open(browser: Browser, errors: string[]): Promise<Page> {
  const context = await browser.newContext({ baseURL: BASE, viewport: { width: 1440, height: 900 } })
  const page = await context.newPage()
  page.on('console', (m) => {
    if (m.type() === 'error' && !/Failed to load resource: the server responded with a status of 4\d\d/.test(m.text())) errors.push(m.text())
  })
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto('/login')
  await page.getByLabel('E-mail address').fill(ADMIN.email)
  await page.getByLabel('Password').fill(ADMIN.password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  return page
}

export async function audit(page: Page, name: string) {
  for (const theme of ['dark', 'light'] as const) {
    await page.evaluate((t) => {
      localStorage.setItem('watchtower.theme', t)
      document.documentElement.dataset.theme = t
    }, theme)
    await page.waitForTimeout(300) // let colour transitions finish before measuring contrast
    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze()
    const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.help} — ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`)
    expect(summary, `axe violations on ${name} [${theme}]`).toEqual([])
    await page.screenshot({ path: `e2e/screenshots/${name}-${theme}.png`, fullPage: true })
  }
  await page.evaluate(() => {
    localStorage.setItem('watchtower.theme', 'dark')
    document.documentElement.dataset.theme = 'dark'
  })
}

/** Click an entry of the main navigation. */
export async function nav(page: Page, name: string) {
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true }).click()
}

export type SinkRequest = { method: string; path: string; body: string }

export async function sinkRequests(page: Page): Promise<SinkRequest[]> {
  const r = await page.request.get(`${SINK}/__requests`)
  return ((await r.json()) as SinkRequest[] | null) ?? []
}

/** Starts a scan from the project page and waits until it has finished. Returns the scan page URL. */
export async function runScan(page: Page, project: string): Promise<void> {
  await page.goto('/projects')
  await page.getByRole('link', { name: project, exact: true }).click()
  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(page.getByText('Scan queued. Progress appears below.')).toBeVisible()
  // The progress bar is driven by real tool state.
  const bar = page.getByRole('progressbar', { name: new RegExp(`scan of ${project}`, 'i') })
  await expect(bar).toBeVisible({ timeout: 20_000 })
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeEnabled({ timeout: 120_000 })
}

/**
 * Every step of the scan completed: each named step has a row that says so, and every row of the
 * tool-runs table does. (The tests used to count a fixed number of completed steps; scans gained
 * steps since, such as finding the domains' own name servers, so the number told nothing.)
 */
export async function expectEveryStepCompleted(runs: Locator, steps: string[]) {
  for (const step of steps) {
    const row = runs.getByRole('row').filter({ has: runs.page().getByText(step, { exact: true }) })
    await expect(row.getByText('Completed', { exact: true }), `step "${step}"`).toBeVisible()
  }
  const rows = (await runs.getByRole('row').count()) - 1 // without the header row
  expect(rows, 'the scan ran no step').toBeGreaterThanOrEqual(steps.length)
  await expect(runs.getByText('Completed', { exact: true })).toHaveCount(rows)
}
