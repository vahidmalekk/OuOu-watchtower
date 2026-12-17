import { expect, test, type Page } from '@playwright/test'
import { audit, LAB_DNS, LAB_SINK, nav, open, runScan, sinkRequests, expectEveryStepCompleted } from './lab'

// End-to-end discovery, part 1: configure tools, credentials and notifications in the browser,
// create a project for the lab zone, run the first (baseline) scan with the REAL dnsx binary
// against the lab's DNS server, and inspect the results.

test.describe.configure({ mode: 'serial' })
test.setTimeout(180_000)

let page: Page
const errors: string[] = []

test.beforeAll(async ({ browser }) => {
  page = await open(browser, errors)
})
test.afterAll(async () => {
  expect(errors, 'browser console errors').toEqual([])
  await page.close()
})

test('tools page shows the real, detected tools and validates settings', async () => {
  await nav(page, 'Tools')
  await expect(page.getByRole('heading', { level: 1, name: 'Tools' })).toBeFocused()
  // Versions come from running the binaries on the worker, not from configuration.
  const subfinder = page.getByRole('region', { name: 'Subfinder' })
  const dnsx = page.getByRole('region', { name: 'dnsx', exact: true })
  // Each tool's details are behind its own drop-down.
  await subfinder.getByRole('button', { name: 'Show details of Subfinder' }).click()
  await dnsx.getByRole('button', { name: 'Show details of dnsx', exact: true }).click()
  await expect(subfinder.getByText('v2.17.0 (as tested)')).toBeVisible({ timeout: 60_000 })
  await expect(dnsx.getByText('v1.3.1 (as tested)')).toBeVisible()
  await expect(dnsx.getByText('Installed', { exact: true })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Subdomain enumeration' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'DNS resolution and monitoring' })).toBeVisible()

  // An attempt to smuggle a command through a setting is rejected with a field error.
  await dnsx.getByLabel('Resolvers').fill('8.8.8.8; id')
  await dnsx.getByRole('button', { name: 'Save settings' }).click()
  await expect(dnsx.getByLabel('Resolvers')).toHaveAccessibleDescription(/is not an IP address/)
  await expect(dnsx.getByLabel('Resolvers')).toBeFocused()
  await dnsx.getByLabel('Concurrency').fill('99999')
  await dnsx.getByRole('button', { name: 'Save settings' }).click()
  await expect(dnsx.getByLabel('Concurrency')).toHaveAccessibleDescription(/between 1 and 200/)
  await audit(page, '20-tools-validation')

  // Point dnsx at the lab's DNS server (the only resolver the lab zone exists on).
  await dnsx.getByLabel('Resolvers').fill(LAB_DNS)
  await dnsx.getByLabel('Concurrency').fill('10')
  await dnsx.getByRole('button', { name: 'Save settings' }).click()
  await expect(page.getByText('dnsx settings saved. They apply from the next scan.')).toBeVisible()
  // Saving keeps the details open with what was saved.
  await expect(dnsx.getByLabel('Resolvers')).toHaveValue(LAB_DNS)
  // After a reload the details are closed again (each tool's details are behind its drop-down);
  // opened, they show the stored settings.
  await page.reload()
  await page.getByRole('region', { name: 'dnsx', exact: true }).getByRole('button', { name: 'Show details of dnsx', exact: true }).click()
  await expect(page.getByRole('region', { name: 'dnsx', exact: true }).getByLabel('Resolvers')).toHaveValue(LAB_DNS)

  // Disabling explains the effect first; the module stays usable through its other tool.
  await subfinder.getByRole('button', { name: 'Disable Subfinder' }).click()
  const dialog = page.getByRole('dialog', { name: 'Disable Subfinder?' })
  await expect(dialog).toContainText('Passive subdomain discovery stops')
  await dialog.getByRole('button', { name: 'Disable for all projects' }).click()
  await expect(page.getByRole('region', { name: 'Subfinder' }).getByText('Disabled', { exact: true })).toBeVisible()
  await expect(page.getByText('This module cannot run')).toHaveCount(0)
  await page.getByRole('button', { name: 'Enable Subfinder' }).click()
  await expect(page.getByRole('region', { name: 'Subfinder' }).getByText('Enabled', { exact: true })).toBeVisible()
  await audit(page, '21-tools')
})

test('API credentials: providers come from the installed tool; keys are write-only', async () => {
  await nav(page, 'API Credentials')
  await expect(page.getByRole('rowheader', { name: 'shodan', exact: true })).toBeVisible()
  expect(await page.getByRole('table').getByRole('row').count()).toBeGreaterThan(20) // dozens of real Subfinder sources
  await expect(page.getByRole('rowheader', { name: 'securitytrails', exact: true })).toBeVisible()
  await page.getByLabel('Find a provider').fill('shodan')
  await page.getByRole('button', { name: 'Add API key for shodan' }).click()
  const dialog = page.getByRole('dialog', { name: 'API key for shodan' })
  await dialog.getByRole('button', { name: 'Store key' }).click()
  await expect(dialog.getByLabel('API key')).toHaveAccessibleDescription(/between 1 and 10 keys/)
  await expect(dialog.getByLabel('API key')).toHaveAttribute('type', 'password')
  await dialog.getByLabel('API key').fill('LAB-FAKE-SHODAN-KEY-000000001234')
  await dialog.getByRole('button', { name: 'Store key' }).click()
  await expect(page.getByText('1 key stored')).toBeVisible()
  await expect(page.getByText('••••1234')).toBeVisible()
  await expect(page.getByText('LAB-FAKE-SHODAN-KEY')).toHaveCount(0)
  expect(await (await page.request.get('/api/v1/credentials')).text()).not.toContain('LAB-FAKE')
  await audit(page, '22-credentials')
  await page.getByRole('button', { name: 'Delete API key for shodan' }).click()
  await page.getByRole('dialog', { name: 'Delete API key?' }).getByRole('button', { name: 'Delete key' }).click()
  await expect(page.getByText('Not configured')).toBeVisible()
})

test('notifications: Mattermost and Telegram channels deliver test messages; unsafe destinations are refused', async () => {
  await nav(page, 'Notifications')
  await expect(page.getByText('No notification channels')).toBeVisible()
  await audit(page, '23-notifications-empty')

  // Mattermost
  await page.getByRole('button', { name: 'Add channel' }).click()
  let dialog = page.getByRole('dialog', { name: 'Add notification channel' })
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(dialog.getByLabel('Name')).toHaveAccessibleDescription(/1 to 80 characters/)
  await dialog.getByLabel('Name').fill('SecOps Mattermost')
  await dialog.getByLabel('Webhook URL').fill('ftp://chat.example.com/hooks/x')
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(dialog.getByLabel('Webhook URL')).toHaveAccessibleDescription(/must start with https/)
  await audit(page, '24-channel-form-errors')
  await dialog.getByLabel('Webhook URL').fill(`${LAB_SINK}/hooks/mattermost-lab-secret`)
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(page.getByRole('rowheader', { name: /SecOps Mattermost/ })).toBeVisible()
  await expect(page.getByText('mattermost-lab-secret')).toHaveCount(0) // the URL path is a secret
  await page.getByRole('button', { name: 'Send a test message to SecOps Mattermost' }).click()
  await expect(page.getByText('Test message delivered')).toBeVisible({ timeout: 30_000 })

  // Telegram
  await page.getByRole('button', { name: 'Add channel' }).click()
  dialog = page.getByRole('dialog', { name: 'Add notification channel' })
  await dialog.getByLabel('Type').selectOption('telegram')
  await dialog.getByLabel('Name').fill('On-call Telegram')
  await dialog.getByLabel('Bot token').fill('123456789:LABlabLABlabLABlabLABlabLABlabLAB')
  await dialog.getByLabel('Chat ID').fill('not-a-chat')
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(dialog.getByLabel('Chat ID')).toHaveAccessibleDescription(/numeric chat ID/)
  await dialog.getByLabel('Chat ID').fill('-1001234567890')
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await expect(page.getByRole('rowheader', { name: /On-call Telegram/ })).toBeVisible()
  await page.getByRole('button', { name: 'Send a test message to On-call Telegram' }).click()
  await expect(page.getByText('Test of “On-call Telegram”')).toBeVisible()
  await expect(page.getByText('Test message delivered')).toBeVisible({ timeout: 30_000 })

  // What actually arrived at the destination.
  const got = await sinkRequests(page)
  const mm = got.find((r) => r.path === '/hooks/mattermost-lab-secret')
  const tg = got.find((r) => r.path === '/telegram/bot123456789:LABlabLABlabLABlabLABlabLABlabLAB/sendMessage')
  expect(mm?.body).toContain('WATCHTOWER | Test notification')
  expect(JSON.parse(tg?.body ?? '{}')).toMatchObject({ chat_id: '-1001234567890' })
  expect(tg?.body).toContain('Channel: On-call Telegram')

  // A destination on an internal network that was not allow-listed is refused by the worker's
  // network policy, and the reason is shown.
  await page.getByRole('button', { name: 'Add channel' }).click()
  dialog = page.getByRole('dialog', { name: 'Add notification channel' })
  await dialog.getByLabel('Type').selectOption('webhook')
  await dialog.getByLabel('Name').fill('Internal (not allowed)')
  await dialog.getByLabel('Webhook URL').fill('https://10.0.0.5/internal-admin')
  await dialog.getByRole('button', { name: 'Create channel' }).click()
  await page.getByRole('button', { name: 'Send a test message to Internal (not allowed)' }).click()
  await expect(page.getByText('The test message was not delivered')).toBeVisible({ timeout: 30_000 })
  await expect(page.getByText(/blocked by network policy: private address/).first()).toBeVisible()
  await audit(page, '25-notifications')
  await page.getByRole('button', { name: 'Delete Internal (not allowed)' }).click()
  await page.getByRole('dialog', { name: 'Delete notification channel?' }).getByRole('button', { name: 'Delete channel' }).click()
  await expect(page.getByRole('rowheader', { name: /Internal/ })).toHaveCount(0)
})

test('project wizard: targets are checked, scope and tools chosen, configuration reviewed', async () => {
  await nav(page, 'Projects')
  await expect(page.getByText('No projects yet')).toBeVisible()
  await audit(page, '26-projects-empty')
  await page.getByRole('link', { name: 'New project' }).click()
  await expect(page.getByRole('heading', { name: 'Step 1 of 6: General' })).toBeFocused()

  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByLabel('Project name')).toHaveAccessibleDescription('Enter a project name.')
  await expect(page.getByLabel('Project name')).toBeFocused()
  await page.getByLabel('Project name').fill('Acme Lab')
  await page.getByLabel('Description').fill('Closed DNS lab used to verify discovery end to end.')
  await page.getByLabel('Tags').fill('lab, test')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { name: 'Step 2 of 6: Targets and scope' })).toBeFocused()
  await page.getByLabel('Authorized targets').fill('acme-lab.test\nco.uk\n10.1.2.3\nnot a target!')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByLabel('Authorized targets')).toHaveAccessibleDescription(/3 targets are not valid/)
  const results = page.getByRole('region', { name: 'Target check results table' })
  await expect(results.getByText(/public suffix/)).toBeVisible()
  await expect(results.getByText(/Private \(internal\) addresses/)).toBeVisible()
  await expect(results.getByText('Target: Root domain acme-lab.test')).toBeVisible()
  await audit(page, '27-wizard-target-errors')
  // Import from a text file, as an alternative to typing.
  await page.getByLabel('Authorized targets').fill('')
  await page.getByLabel('Import targets from a text file').setInputFiles({ name: 'targets.txt', mimeType: 'text/plain', buffer: Buffer.from('# lab targets\nACME-LAB.test.\n203.0.113.0/24\n') })
  await expect(page.getByLabel('Authorized targets')).toHaveValue('ACME-LAB.test.\n203.0.113.0/24')
  // The page explains how to write exclusions, and a bare prefix gets a specific hint.
  await expect(page.getByRole('heading', { name: 'How to write an exclusion' })).toBeVisible()
  await expect(page.getByRole('region', { name: 'How to write an exclusion table' }).getByText('review-*', { exact: true })).toBeVisible()
  await page.getByLabel('Exclusions').fill('review-')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByLabel('Exclusions')).toHaveAccessibleDescription(/1 exclusion is not valid/)
  await expect(page.getByRole('region', { name: 'Target check results table' }).getByText(/write review-\* \(with the star\)/)).toBeVisible()
  await audit(page, '27b-wizard-exclusion-help')
  await page.getByLabel('Exclusions').fill('legacy.acme-lab.test\nreview-*')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { name: 'Step 3 of 6: Discovery' })).toBeFocused()
  // Passive and DNS tools are ticked by default; tools that contact the targets are not.
  await expect(page.getByLabel(/^dnsx brute force/)).toBeChecked()
  await expect(page.getByLabel(/^naabu/)).not.toBeChecked()
  await expect(page.getByLabel(/^Nuclei/)).not.toBeChecked()
  await expect(page.getByText('This project will use: passive sources and dns resolution.')).toBeVisible()
  // The lab zone exists only on the lab DNS server, so the passive sources have nothing to find, and
  // they would contact services on the internet: switch them off for this project. (The sources added
  // after this test was written are switched off too, so that the scan stays inside the lab.)
  for (const tool of [/^Subfinder/, /^crt\.sh/, /^Wayback Machine/, /^Amass/, /^alterx/, /^AI subdomain guesses/]) {
    await page.getByLabel(tool).uncheck()
  }
  await expect(page.getByLabel(/^dnsx brute force/)).toBeChecked()
  await audit(page, '28-wizard-discovery')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { name: 'Step 4 of 6: Schedule' })).toBeFocused()
  await expect(page.getByLabel('Every 24 hours')).toBeChecked()
  await page.getByLabel('Custom interval').check()
  await page.getByLabel('Every', { exact: true }).fill('1')
  await page.getByLabel('Unit').selectOption('60')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByLabel('Every', { exact: true })).toHaveAccessibleDescription(/between 5 minutes and 30 days/)
  await page.getByLabel(/^Manual only/).check()
  await expect(page.getByText('No scans will start automatically')).toBeVisible()
  await page.getByLabel(/Mark an asset inactive after/).fill('1')
  await audit(page, '29-wizard-schedule')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { name: 'Step 5 of 6: Notifications' })).toBeFocused()
  await expect(page.getByText('SecOps Mattermost')).toBeVisible()
  await expect(page.getByText('On-call Telegram')).toBeVisible()
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { name: 'Step 6 of 6: Review' })).toBeFocused()
  const review = page.getByRole('main')
  for (const text of ['Acme Lab', 'ACME-LAB.test.', 'legacy.acme-lab.test', 'review-*', 'Passive sources and DNS resolution', 'dnsx brute force, dnsx', 'Manual only', '1 consecutive negative checks', '2 channels, not for the first scan']) {
    await expect(review.getByText(text, { exact: false }).first()).toBeVisible()
  }
  await audit(page, '30-wizard-review')
  // Going back keeps what was entered.
  await page.getByRole('button', { name: 'Back' }).click()
  await page.getByRole('button', { name: 'Back' }).click()
  await expect(page.getByLabel(/^Manual only/)).toBeChecked()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Create project' }).click()

  await expect(page.getByRole('heading', { level: 1, name: 'Acme Lab' })).toBeVisible()
  await expect(page.getByText('This project has not been scanned yet.')).toBeVisible()
  // Targets were canonicalised and typed by the server.
  const scope = page.getByRole('region', { name: 'Targets and exclusions table' })
  await expect(scope.getByText('acme-lab.test', { exact: true })).toBeVisible()
  await expect(scope.getByText('203.0.113.0/24')).toBeVisible()
  await expect(scope.getByText('legacy.acme-lab.test')).toBeVisible()
  await expect(scope.getByText('review-*', { exact: true })).toBeVisible()
  await expect(scope.getByText('Every name matching this pattern: never resolved, scanned or reported')).toBeVisible()
  await expect(page.getByText('Manual only').first()).toBeVisible()
  await audit(page, '31-project-new')
})

test('first scan: real dnsx against the lab DNS server, with live progress', async () => {
  await runScan(page, 'Acme Lab')
  await expect(page.getByText('No scan is running right now.')).toBeVisible()
  const activity = page.getByRole('region', { name: 'Scan activity' })
  await expect(activity.getByText('Completed')).toBeVisible()
  await expect(activity.getByText('Manual only').first()).toBeVisible()

  // The scan's own page: every tool run, its state and counts.
  await activity.getByRole('link').first().click()
  await expect(page.getByRole('heading', { level: 1, name: 'Scan of Acme Lab' })).toBeVisible()
  await expect(page.getByText(/first \(baseline\) scan/)).toBeVisible()
  const runs = page.getByRole('region', { name: 'Tool runs table' })
  await expectEveryStepCompleted(runs, ["find the domains' own name servers", 'wildcard check', 'acme-lab.test', 'resolve hostnames', 'confirm missing names'])
  await expect(runs.getByText('v1.3.1').first()).toBeVisible()
  await expect(runs.getByText('subfinder')).toHaveCount(0) // disabled for this project
  await expect(page.getByRole('progressbar')).toHaveAttribute('value', '100')
  await audit(page, '32-scan-detail')

  // The inventory, populated by the scan (the list opens on all hosts, the root domain included; the
  // subdomains are what this test is about).
  await page.goto('/assets?type=subdomain')
  const table = page.getByRole('region', { name: 'Assets table' })
  for (const host of ['www.acme-lab.test', 'api.acme-lab.test', 'mail.acme-lab.test', 'vpn.acme-lab.test', 'dev.acme-lab.test', 'ns1.acme-lab.test']) {
    await expect(table.getByRole('button', { name: host, exact: true })).toBeVisible()
  }
  await expect(page.getByText('1–6 of 6 assets')).toBeVisible()
  await expect(table.getByText('Verified')).toHaveCount(6)
  await audit(page, '33-assets')

  // Search, filters and the detail view.
  await page.getByLabel('Search').fill('api.')
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await table.getByRole('button', { name: 'api.acme-lab.test' }).click()
  const detail = page.getByRole('dialog', { name: 'api.acme-lab.test' })
  await expect(detail.getByText('dnsx-bruteforce').first()).toBeVisible()
  await expect(detail.getByText('Found by (2)')).toBeVisible()
  await expect(detail.getByText('First seen')).toBeVisible()
  await expect(detail.getByText('Last seen')).toBeVisible()
  await expect(detail.getByRole('button', { name: '192.0.2.20', exact: true })).toBeVisible()
  await expect(detail.getByRole('button', { name: 'api.acme-lab.test A 192.0.2.20' })).toBeVisible()
  await expect(detail.getByText('api.acme-lab.test verified by DNS resolution')).toBeVisible()
  await audit(page, '34-asset-detail')
  await detail.getByRole('button', { name: '192.0.2.20', exact: true }).click()
  await expect(page.getByRole('dialog', { name: '192.0.2.20' }).getByText('Out of scope')).toBeVisible() // resolved-to address is not authorized by association
  await page.keyboard.press('Escape')
  await page.getByLabel('Search').fill('')
  await page.getByLabel('Type').selectOption('dns_record')
  for (const rec of ['acme-lab.test MX mail.acme-lab.test', 'acme-lab.test TXT v=spf1 -all', 'www.acme-lab.test AAAA 2001:db8::10', 'dev.acme-lab.test CNAME www.acme-lab.test', 'acme-lab.test NS ns1.acme-lab.test']) {
    await expect(table.getByRole('button', { name: rec, exact: true })).toBeVisible()
  }
  await expect(page).toHaveURL(/type=dns_record/) // filters live in the URL
  await page.getByLabel('Type').selectOption('subdomain')
  await page.getByLabel('Verification').selectOption('unverified')
  await expect(page.getByText('No assets match these filters')).toBeVisible()
  const csv = await (await page.request.get('/api/v1/assets/export?type=subdomain')).text()
  expect(csv.split('\n')[0]).toContain('project,type,value,status,verification,scope,first_seen_utc,last_seen_utc,sources')
  expect(csv).toContain('Acme Lab,subdomain,api.acme-lab.test,active,verified,in_scope,')

  // The first scan is the baseline: recorded, but nobody is paged about it.
  await page.goto('/events')
  await expect(page.getByText('baseline').first()).toBeVisible()
  await expect(page.getByText(/New subdomain www\.acme-lab\.test — found by dnsx-bruteforce/)).toBeVisible()
  await audit(page, '35-events-baseline')
  await page.goto('/notifications')
  await expect(page.getByRole('region', { name: 'Delivery history table' }).getByText(/changes? in Acme Lab/)).toHaveCount(0)
  expect((await sinkRequests(page)).filter((r) => r.body.includes('Acme Lab'))).toHaveLength(0)
})

test('a scheduled project gets its first scan automatically; wildcard DNS does not create phantom assets', async () => {
  await page.goto('/projects/new')
  await page.getByLabel('Project name').fill('Wild Lab')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Authorized targets').fill('wild-lab.test')
  await page.getByRole('button', { name: 'Continue' }).click()
  // Inside the lab only, as for Acme Lab: the passive sources go off.
  for (const tool of [/^Subfinder/, /^crt\.sh/, /^Wayback Machine/, /^Amass/, /^alterx/, /^AI subdomain guesses/]) {
    await page.getByLabel(tool).uncheck()
  }
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Every 6 hours').check()
  await expect(page.getByText('The first scan starts right after the project is created, then every 6 hours')).toBeVisible()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Create project' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Wild Lab' })).toBeVisible()
  // No click on "Start scan": the scheduler queues the baseline scan by itself.
  const activity = page.getByRole('region', { name: 'Scan activity' })
  await expect(activity.getByText('Completed')).toBeVisible({ timeout: 120_000 })
  await expect(activity.getByText(/\(in 5h 5\dm\)/)).toBeVisible() // next run: one interval after the first
  await expect(activity.getByText('Every 6 hours')).toBeVisible()
  await audit(page, '36-project-scheduled')

  await page.goto('/scans')
  await expect(page.getByRole('region', { name: 'Scans table' }).getByText('schedule · first scan')).toBeVisible()
  await page.goto('/assets?type=subdomain&q=wild-lab')
  const table = page.getByRole('region', { name: 'Assets table' })
  // The zone answers for every guessed name (more than 100); only the two that have their own
  // address (not the wildcard answer) are assets.
  await expect(table.getByRole('button', { name: 'api.wild-lab.test', exact: true })).toBeVisible()
  await expect(table.getByRole('button', { name: 'ns1.wild-lab.test', exact: true })).toBeVisible()
  await expect(page.getByText('1–2 of 2 assets')).toBeVisible()
  await page.goto('/scans')
  await page.getByRole('region', { name: 'Scans table' }).getByRole('link', { name: 'Wild Lab' }).first().click()
  await page.goto('/projects')
  await page.getByRole('link', { name: 'Wild Lab', exact: true }).click()
  await page.getByRole('region', { name: 'Scan activity' }).getByRole('link').first().click()
  const brute = page.getByRole('region', { name: 'Tool runs table' }).getByRole('row').filter({ hasText: 'dnsx-bruteforce' })
  await expect(brute.getByRole('cell').nth(5)).toHaveText('2') // accepted
  expect(Number(await brute.getByRole('cell').nth(6).textContent())).toBeGreaterThan(100) // rejected as wildcard matches
  await audit(page, '38-scan-wildcard')
  await page.goto('/assets?type=root_domain&q=wild-lab')
  await table.getByRole('button', { name: 'wild-lab.test', exact: true }).click()
  await expect(page.getByRole('dialog', { name: 'wild-lab.test' }).getByText('This zone answers for any name (wildcard DNS).')).toBeVisible()
  await page.keyboard.press('Escape')
  await page.goto('/workers')
  await expect(page.getByText('Running', { exact: true })).toBeVisible()
  await expect(page.getByText(/1\.0 CPU · 1\.5 GiB/)).toBeVisible()
  await audit(page, '37-workers')
})
