import { expect, test, type Page } from '@playwright/test'
import { audit, nav, open, runScan, expectEveryStepCompleted } from './lab'

// Active probing, end to end, with the REAL httpx and naabu binaries against listeners inside the
// closed lab network: web.probe-lab.test (nginx on 80 and 8080) and db.probe-lab.test (a TCP
// listener on the PostgreSQL port). Nothing outside the lab is contacted.

test.describe.configure({ mode: 'serial' })
test.setTimeout(240_000)

let page: Page
const errors: string[] = []

test.beforeAll(async ({ browser }) => {
  page = await open(browser, errors)
})
test.afterAll(async () => {
  expect(errors, 'browser console errors').toEqual([])
  await page.close()
})

test('the probing tools are installed and their port list can be set', async () => {
  await nav(page, 'Tools')
  await expect(page.getByRole('heading', { name: 'Port scanning' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'HTTP probing and technology detection' })).toBeVisible()
  const naabu = page.getByRole('region', { name: 'naabu', exact: true })
  await naabu.getByRole('button', { name: 'Show details of naabu' }).click()
  await page.getByRole('button', { name: 'Show details of httpx' }).click()
  await expect(naabu.getByText('v2.8.0 (as tested)')).toBeVisible({ timeout: 60_000 })
  await expect(page.getByRole('region', { name: 'httpx', exact: true }).getByText('v1.13.1 (as tested)')).toBeVisible()
  await naabu.getByLabel('Scan exactly these ports').fill('80; cat /etc/passwd')
  await naabu.getByRole('button', { name: 'Save settings' }).click()
  await expect(naabu.getByLabel('Scan exactly these ports')).toHaveAccessibleDescription(/is not a port/)
  await naabu.getByLabel('Scan exactly these ports').fill('22\n80\n443\n5432\n8080')
  await naabu.getByRole('button', { name: 'Save settings' }).click()
  await expect(page.getByText('naabu settings saved. They apply from the next scan.')).toBeVisible()
})

test('a project must opt in to active probing', async () => {
  await page.goto('/projects/new')
  await page.getByLabel('Project name').fill('Probe Lab')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Authorized targets').fill('probe-lab.test')
  await page.getByRole('button', { name: 'Continue' }).click()
  // Without the opt-in the active tools cannot be selected.
  await expect(page.getByLabel(/^naabu/)).not.toBeChecked()
  await expect(page.getByLabel(/^httpx/)).not.toBeChecked()
  await expect(page.getByLabel(/^Nuclei/)).not.toBeChecked()
  await page.getByLabel(/^naabu/).check()
  await page.getByLabel(/^httpx/).check()
  await expect(page.getByText('This project will actively probe its targets')).toBeVisible()
  // Nothing outside the lab is contacted: the passive sources go off (see the file's header).
  for (const tool of [/^Subfinder/, /^crt\.sh/, /^Wayback Machine/, /^Amass/, /^alterx/, /^AI subdomain guesses/]) {
    await page.getByLabel(tool).uncheck()
  }
  await audit(page, '50-wizard-active-probing')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel(/^Manual only/).check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('main').getByText('Passive sources, DNS resolution, HTTP probing and port scanning')).toBeVisible()
  await page.getByRole('button', { name: 'Create project' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Probe Lab' })).toBeVisible()
})

test('scan: ports, HTTP status and technologies appear in the asset list', async () => {
  await runScan(page, 'Probe Lab')
  const activity = page.getByRole('region', { name: 'Scan activity' })
  await expect(activity.getByText('Completed')).toBeVisible()
  await activity.getByRole('link').first().click()
  const runs = page.getByRole('region', { name: 'Tool runs table' })
  await expect(runs.getByText('scan open ports', { exact: true })).toBeVisible()
  await expect(runs.getByText('probe HTTP', { exact: true })).toBeVisible()
  await expectEveryStepCompleted(runs, ['wildcard check', 'resolve hostnames', 'scan open ports', 'probe HTTP'])
  await expect(runs.getByText('v2.8.0')).toBeVisible()
  await expect(runs.getByText('v1.13.1')).toBeVisible()
  await audit(page, '51-scan-with-probing')

  await page.goto('/assets?type=subdomain&q=probe-lab')
  const table = page.getByRole('region', { name: 'Assets table' })
  const web = table.getByRole('row').filter({ hasText: 'web.probe-lab.test' })
  await expect(web.getByText('10.213.77.90')).toBeVisible()
  await expect(web.getByText('Direct — no CDN detected')).toBeVisible()
  await expect(web.getByText('Up · HTTP 200')).toBeVisible()
  await expect(web.getByText('Probe Lab Shop')).toBeVisible()
  await expect(web.getByText('80, 8080', { exact: true })).toBeVisible()
  const dbRow = table.getByRole('row').filter({ hasText: 'db.probe-lab.test' })
  await expect(dbRow.getByText('10.213.77.91')).toBeVisible()
  await expect(dbRow.getByText('5432', { exact: true })).toBeVisible()
  await expect(dbRow.getByText('No HTTP response')).toBeVisible()
  await audit(page, '52-assets-with-profiles')

  // Filter by technology and by service.
  await page.getByLabel('Technology', { exact: true }).selectOption('nginx')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await expect(table.getByRole('button', { name: 'web.probe-lab.test', exact: true })).toBeVisible()
  await expect(page).toHaveURL(/service=nginx/)
  await page.getByLabel('Technology', { exact: true }).selectOption('postgresql')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await expect(table.getByRole('button', { name: 'db.probe-lab.test', exact: true })).toBeVisible()
  await page.getByLabel('Technology', { exact: true }).selectOption('')
  await page.getByLabel('Open port').fill('8080')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await expect(table.getByRole('button', { name: 'web.probe-lab.test', exact: true })).toBeVisible()
  await page.getByLabel('Open port').fill('')
  // Filter by HTTP status: an exact code, or a class.
  await page.getByLabel('Status code', { exact: true }).fill('200')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await expect(table.getByRole('button', { name: 'web.probe-lab.test', exact: true })).toBeVisible()
  await expect(page).toHaveURL(/http_status=200/)
  await page.getByLabel('Status code', { exact: true }).fill('2xx')
  await expect(page).toHaveURL(/http_status=2xx/)
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await page.getByLabel('Status code', { exact: true }).fill('404')
  await expect(page).toHaveURL(/http_status=404/)
  await expect(table.getByRole('button', { name: 'web.probe-lab.test', exact: true })).toHaveCount(0)
  await page.getByLabel('Status code', { exact: true }).fill('')
  await expect(page).not.toHaveURL(/http_status/)
  await page.getByLabel('HTTP', { exact: true }).selectOption('up')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await page.getByLabel('HTTP', { exact: true }).selectOption('')
  await page.getByLabel('Hosting').selectOption('yes')
  await expect(page.getByText('No assets match these filters')).toBeVisible() // nothing in the lab is behind a CDN
  await page.getByLabel('Hosting').selectOption('')
  await page.getByLabel('Search').fill('10.213.77.91')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible() // search by exact IP address
  await page.getByLabel('Search').fill('probe-lab')

  // Detail view.
  await table.getByRole('button', { name: 'web.probe-lab.test', exact: true }).click()
  const detail = page.getByRole('dialog', { name: 'web.probe-lab.test' })
  await expect(detail.getByRole('heading', { name: 'Host profile' })).toBeVisible()
  await expect(detail.getByText('None detected — the addresses are the real ones')).toBeVisible()
  await expect(detail.getByText('http://web.probe-lab.test:8080')).toBeVisible()
  await expect(detail.getByText('8080 http-alt?')).toBeVisible()
  // Technologies and "found by" live in the detail view, not in the table.
  for (const tech of ['Nginx 1.30.6', 'PHP 8.3.1', 'WordPress 6.5']) await expect(detail.getByText(tech, { exact: true })).toBeVisible()
  await expect(detail.getByText('Found by (2)')).toBeVisible()
  await expect(table.getByRole('columnheader', { name: 'Technologies' })).toHaveCount(0)
  await expect(table.getByRole('columnheader', { name: 'Found by' })).toHaveCount(0)
  await audit(page, '53-asset-host-profile')
  await page.keyboard.press('Escape')
  await table.getByRole('button', { name: 'db.probe-lab.test', exact: true }).click()
  await expect(page.getByRole('dialog', { name: 'db.probe-lab.test' }).getByText('5432 postgresql?')).toBeVisible()
  await page.keyboard.press('Escape')

  // DNS records have their own column.
  await page.getByLabel('Type').selectOption('dns_record')
  await expect(table.getByRole('columnheader', { name: 'DNS record' })).toBeVisible()
  const rec = table.getByRole('row').filter({ hasText: '10.213.77.90' })
  await expect(rec.getByRole('button', { name: 'web.probe-lab.test A 10.213.77.90' })).toHaveText('web.probe-lab.test')
  await audit(page, '54-assets-dns-records')

  const csv = await (await page.request.get('/api/v1/assets/export?type=subdomain&q=web.probe-lab')).text()
  expect(csv.split('\n')[0]).toContain('ip_addresses,cdn,http_status,open_ports,technologies')
  expect(csv).toContain('10.213.77.90,,200,80 8080,MySQL; Nginx 1.30.6; PHP 8.3.1; WordPress 6.5') // WordPress implies MySQL in the fingerprint data
})
