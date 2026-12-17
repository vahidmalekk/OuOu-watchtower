import { expect, test, type Page } from '@playwright/test'
import { audit, LAB_SINK, nav, open, sinkRequests } from './lab'

// Vulnerability checks, end to end, with the REAL Nuclei binary against the lab web server
// (web.probe-lab.test). The worker downloads the current community templates from GitHub first —
// that is the one thing in this spec that leaves the lab — and then checks only lab hosts.
// Run it after discovery-1 (which points dnsx at the lab's DNS server).

test.describe.configure({ mode: 'serial' })
test.setTimeout(120_000)

let page: Page
const errors: string[] = []

test.beforeAll(async ({ browser }) => {
  page = await open(browser, errors)
})
test.afterAll(async () => {
  expect(errors, 'browser console errors').toEqual([])
  await page.close()
})

test('Nuclei is installed', async () => {
  await nav(page, 'Tools')
  await expect(page.getByRole('heading', { name: 'Vulnerability checks' })).toBeVisible()
  await page.getByRole('region', { name: 'Nuclei', exact: true }).getByRole('button', { name: 'Show details of Nuclei' }).click()
  await expect(page.getByRole('region', { name: 'Nuclei', exact: true }).getByText('v3.11.1 (as tested)')).toBeVisible({ timeout: 60_000 })
})

test('a channel chooses from which severity vulnerabilities are reported', async () => {
  await nav(page, 'Notifications')
  await page.getByRole('button', { name: 'Add channel' }).click()
  const dialog = page.getByRole('dialog', { name: 'Add notification channel' })
  await dialog.getByLabel('Name').fill('Vuln alerts')
  await dialog.getByLabel('Webhook URL').fill(`${LAB_SINK}/hooks/vuln-lab-secret`)
  await dialog.getByLabel('Report vulnerabilities from').selectOption('high')
  await audit(page, '60-channel-vulnerability-threshold')
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(page.getByRole('rowheader', { name: /Vuln alerts/ })).toBeVisible()
  await expect(page.getByText('Vulnerabilities: high and above')).toBeVisible()
})

test('a project must opt in to vulnerability checks', async () => {
  await page.goto('/projects/new')
  await page.getByLabel('Project name').fill('Vuln Lab')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Authorized targets').fill('probe-lab.test')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByLabel(/^Nuclei/)).not.toBeChecked()
  await page.getByLabel(/^Nuclei/).check()
  await expect(page.getByLabel(/^httpx/)).toBeChecked() // Nuclei needs the web servers httpx finds
  await page.getByLabel(/^naabu/).check()
  await expect(page.getByText('This project will run vulnerability checks')).toBeVisible()
  await page.getByLabel(/^Subfinder/).uncheck()
  await audit(page, '61-wizard-vulnerability-checks')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel(/^Manual only/).check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Also notify about everything found by the first scan').check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('main').getByText('Passive sources, DNS resolution, HTTP probing, port scanning and vulnerability checks')).toBeVisible()
  await page.getByRole('button', { name: 'Create project' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Vuln Lab' })).toBeVisible()
})

test('scan: templates are updated, findings are listed and sent with the new-subdomain alert', async () => {
  test.setTimeout(1_500_000)
  await page.goto('/projects')
  await page.getByRole('link', { name: 'Vuln Lab', exact: true }).click()
  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(page.getByText('Scan queued. Progress appears below.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeEnabled({ timeout: 1_200_000 })
  const activity = page.getByRole('region', { name: 'Scan activity' })
  await activity.getByRole('link').first().click()
  const runs = page.getByRole('region', { name: 'Tool runs table' })
  await expect(runs.getByText('update templates', { exact: true })).toBeVisible()
  await expect(runs.getByText(/Templates (installed|are up to date|updated)/)).toBeVisible()
  await expect(runs.getByText('check for vulnerabilities', { exact: true })).toBeVisible()
  await expect(runs.getByText('v3.11.1').first()).toBeVisible()
  await expect(runs.getByText('Failed')).toHaveCount(0)
  await audit(page, '62-scan-with-vulnerability-check')

  await nav(page, 'Vulnerabilities')
  const table = page.getByRole('region', { name: 'Vulnerabilities table' })
  await expect(table.getByText('web.probe-lab.test').first()).toBeVisible()
  await expect(table.getByText('Open', { exact: true }).first()).toBeVisible()
  await expect(table.getByText('critical').first()).toBeVisible()
  await audit(page, '63-vulnerabilities')
  await table.locator('summary').first().click()
  await audit(page, '64-vulnerability-detail')

  // The alert about the new subdomains carries the Nuclei report of each.
  await expect
    .poll(async () => (await sinkRequests(page)).filter((r) => r.path.includes('vuln-lab-secret') && r.body.includes('Vuln Lab')).length, { timeout: 60_000 })
    .toBe(1)
  const body = (await sinkRequests(page)).find((r) => r.path.includes('vuln-lab-secret') && r.body.includes('Vuln Lab'))!.body
  expect(body).toContain('New subdomain web.probe-lab.test')
  expect(body).toMatch(/New subdomain web\.probe-lab\.test.{0,80}Nuclei: \d+ finding\(s\)/)
  expect(body).toMatch(/New subdomain db\.probe-lab\.test.{0,80}Nuclei: not checked/)
})
