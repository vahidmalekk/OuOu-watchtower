import { expect, test } from '@playwright/test'
import { open } from './lab'

// Opt-in live check of the Subfinder integration: a PASSIVE-ONLY project, so Watchtower queries
// third-party data sources about the domain and sends nothing to the domain itself.
// Runs only when LIVE_DOMAIN is set, and is not part of scripts/e2e.sh:
//   LIVE_DOMAIN=example.com scripts/lab.sh test live-subfinder.spec.ts
// Use a domain you are authorized to assess (or a documentation domain such as example.com).

const domain = process.env.LIVE_DOMAIN ?? ''
test.skip(!domain, 'LIVE_DOMAIN not set')
// A domain with tens of thousands of known names takes several minutes to store (about 70 names per
// second on the 2-vCPU development host), so allow plenty of time.
test.setTimeout(20 * 60_000)

test('Subfinder runs for real in a passive-only project and its results are stored with their sources', async ({ browser }) => {
  const errors: string[] = []
  const page = await open(browser, errors)
  const session = await (await page.request.get('/api/v1/auth/session')).json()
  const headers = { 'X-CSRF-Token': session.csrf_token as string }

  // Keep the run short and bounded.
  const cfg = await page.request.patch('/api/v1/tools/subfinder', { headers, data: { enabled: true, config: { max_time_minutes: 1, source_timeout_seconds: 20, threads: 5 } } })
  expect(cfg.status()).toBe(200)
  const created = await page.request.post('/api/v1/projects', {
    headers,
    data: { name: `Live passive ${domain}`, targets: [{ value: domain }], max_intrusiveness: 0, scan_interval_seconds: null },
  })
  expect(created.status(), await created.text()).toBe(201)
  const project = await created.json()
  expect(project.tools.subfinder).toBe(true)

  await page.goto(`/projects/${project.id}`)
  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeEnabled({ timeout: 18 * 60_000 })

  const scans = await (await page.request.get(`/api/v1/scans?project_id=${project.id}`)).json()
  const scan = scans.items[0]
  const detail = await (await page.request.get(`/api/v1/scans/${scan.id}`)).json()
  const assets = await (await page.request.get(`/api/v1/assets?project_id=${project.id}&type=subdomain&limit=5`)).json()
  const execs = detail.tool_executions as { tool_id: string; state: string; findings: number; rejected: number; tool_version: string; error: string }[]
  console.log(`LIVE RESULT domain=${domain} scan=${scan.state} tools=${JSON.stringify(execs.map((e) => [e.tool_id, e.state, e.tool_version, e.findings, e.rejected, e.error]))} subdomains=${assets.total}`)
  for (const a of assets.items) console.log(`LIVE ASSET ${a.value} verification=${a.verification} scope=${a.scope_status} tools=${a.tools.join(',')}`)

  // Passive-only: exactly one tool ran, and it was Subfinder. No DNS tool may appear.
  expect(execs.map((e) => e.tool_id)).toEqual(['subfinder'])
  expect(execs[0]!.tool_version).toBe('2.17.0')
  expect(['COMPLETED', 'PARTIALLY_COMPLETED']).toContain(scan.state)
  expect(assets.total).toBeGreaterThan(0)
  for (const a of assets.items) {
    expect(a.value.endsWith('.' + domain)).toBe(true)
    expect(a.verification).toBe('unverified') // nothing was resolved
    expect(a.tools).toContain('subfinder')
  }
  const one = await (await page.request.get(`/api/v1/assets/${assets.items[0].id}`)).json()
  expect(one.sources.length).toBeGreaterThan(0)
  expect(one.sources[0].provider).not.toBe('') // attributed to the data source that reported it
  console.log(`LIVE SOURCES ${one.asset.value}: ${one.sources.map((s: { tool: string; provider: string }) => `${s.tool}/${s.provider}`).join(', ')}`)

  await page.getByRole('region', { name: 'Scan activity' }).getByRole('link').first().click()
  await expect(page.getByRole('heading', { level: 1 })).toContainText('Scan of Live passive')
  await page.screenshot({ path: 'e2e/screenshots/60-live-subfinder-scan-dark.png', fullPage: true })
  await page.goto(`/assets?project_id=${project.id}`)
  await expect(page.getByRole('region', { name: 'Assets table' })).toBeVisible()
  await page.screenshot({ path: 'e2e/screenshots/61-live-subfinder-assets-dark.png' })
  await page.close()
})
