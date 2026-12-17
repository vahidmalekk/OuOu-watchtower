import { expect, test, type Page } from '@playwright/test'
import { audit, open, runScan, sinkRequests } from './lab'

// End-to-end discovery, part 2. Before this file runs, scripts/e2e.sh replaces the lab zone:
//   + staging.acme-lab.test   (new)
//   ~ api.acme-lab.test       192.0.2.20 -> 192.0.2.99
//   - vpn.acme-lab.test       (removed)
// A second scan must detect exactly these changes and notify both channels once.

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

test('second scan detects the new subdomain, the moved address and the vanished host', async () => {
  await runScan(page, 'Acme Lab')
  const changes = page.getByRole('region', { name: 'Recent changes table' })
  await expect(changes.getByText(/New subdomain staging\.acme-lab\.test — found by dnsx-bruteforce/)).toBeVisible({ timeout: 15_000 })
  await expect(changes.getByText('api.acme-lab.test now resolves to 192.0.2.99 (was 192.0.2.20)')).toBeVisible()
  await expect(changes.getByText('vpn.acme-lab.test no longer exists in DNS (NXDOMAIN in 1 consecutive checks)')).toBeVisible()
  await expect(changes.getByText('DNS record removed: api.acme-lab.test A 192.0.2.20')).toBeVisible()
  await expect(changes.getByText('New DNS record: api.acme-lab.test A 192.0.2.99')).toBeVisible()
  await audit(page, '40-project-after-changes')

  await page.goto('/events?type=ASSET_INACTIVE')
  await expect(page.getByRole('region', { name: 'Events table' }).getByText(/vpn\.acme-lab\.test no longer exists/)).toBeVisible()
  await expect(page.getByRole('region', { name: 'Events table' }).getByRole('row')).toHaveCount(2)
  await page.goto('/events')
  await audit(page, '41-events')

  // The vanished host is kept as inactive, not deleted.
  await page.goto('/assets?type=subdomain&status=inactive')
  const table = page.getByRole('region', { name: 'Assets table' })
  await expect(table.getByRole('button', { name: 'vpn.acme-lab.test', exact: true })).toBeVisible()
  await expect(page.getByText('1–1 of 1 assets')).toBeVisible()
  await table.getByRole('button', { name: 'vpn.acme-lab.test' }).click()
  const detail = page.getByRole('dialog', { name: 'vpn.acme-lab.test' })
  await expect(detail.getByText('Inactive').first()).toBeVisible()
  await expect(detail.getByText(/no longer exists in DNS/)).toBeVisible()
  await page.keyboard.press('Escape')
  await page.goto('/assets?type=subdomain&new_within_hours=24&q=staging')
  await expect(table.getByRole('button', { name: 'staging.acme-lab.test', exact: true })).toBeVisible()
})

test('both channels were notified exactly once, with the real changes', async () => {
  await page.goto('/notifications')
  const history = page.getByRole('region', { name: 'Delivery history table' })
  await expect(history.getByText(/\d+ changes in Acme Lab/)).toHaveCount(2, { timeout: 30_000 })
  // Every message was delivered: the two test messages, the two scan digests counted above, and the
  // Telegram channel's card for each new subdomain (one message per host, a feature added after
  // this test was written, so the total is no longer a fixed four).
  await expect.poll(async () => {
    const rows = (await history.getByRole('row').count()) - 1
    const delivered = await history.getByText('Delivered', { exact: true }).count()
    return rows >= 4 && delivered === rows
  }, { message: 'every row of the delivery history says Delivered', timeout: 30_000 }).toBe(true)
  await history.getByRole('button', { name: /Show the message sent to SecOps Mattermost/ }).first().click()
  const msg = page.getByRole('dialog', { name: 'Message' })
  await expect(msg).toContainText('WATCHTOWER | 5 changes in Acme Lab')
  await expect(msg).toContainText('New subdomain staging.acme-lab.test')
  await audit(page, '42-notification-message')
  await page.keyboard.press('Escape')

  const got = (await sinkRequests(page)).filter((r) => r.body.includes('changes in Acme Lab'))
  expect(got.map((r) => r.path).sort()).toEqual(['/hooks/mattermost-lab-secret', '/telegram/bot123456789:LABlabLABlabLABlabLABlabLABlabLAB/sendMessage'])
  const hostLines = ['New assets (1)', 'New subdomain staging.acme-lab.test', 'Assets no longer active (1)', 'vpn.acme-lab.test no longer exists in DNS', 'IP address changes (1)', 'api.acme-lab.test now resolves to 192.0.2.99 (was 192.0.2.20)']
  const recordLines = ['DNS records added (1)', 'DNS records removed (1)']
  for (const r of got) {
    expect(r.body).not.toContain('SCAN_COMPLETED')
    if (r.path.startsWith('/hooks/')) {
      // Mattermost: everything in the one digest.
      for (const line of [...hostLines, ...recordLines]) expect(r.body, `${r.path} should mention: ${line}`).toContain(line)
      continue
    }
    // Telegram sends each host that changed as a message of its own (a card with report buttons,
    // added after this test was written); the digest keeps the rest and says that the cards follow.
    const digest = JSON.parse(r.body).text as string
    for (const line of [...recordLines, '3 host(s) follow as separate messages']) expect(digest, `Telegram digest should mention: ${line}`).toContain(line)
    const cards = (await sinkRequests(page)).filter((c) => c.path === r.path && c.body !== r.body).map((c) => JSON.parse(c.body).text as string)
    const card = (host: string) => cards.find((t) => t.includes(`<code>${host}</code>`)) ?? ''
    expect(card('staging.acme-lab.test'), 'card of the new subdomain').toContain('New subdomain')
    expect(card('vpn.acme-lab.test'), 'card of the host that is gone').toContain('no longer exists in DNS')
    expect(card('api.acme-lab.test'), 'card of the host whose address changed').toContain('now resolves to 192.0.2.99 (was 192.0.2.20)')
  }
})

test('a third scan with nothing changed reports nothing and notifies nobody', async () => {
  await runScan(page, 'Acme Lab')
  await page.getByRole('region', { name: 'Recent scans table' }).getByRole('link').first().click()
  await expect(page.getByRole('heading', { level: 1, name: 'Scan of Acme Lab' })).toBeVisible()
  await expect(page.getByText('This scan found nothing new and nothing different.')).toBeVisible()
  await audit(page, '43-scan-no-changes')
  expect((await sinkRequests(page)).filter((r) => r.body.includes('changes in Acme Lab'))).toHaveLength(2)
})

test('overview reflects real activity: last scan, next scan, growth and sources', async () => {
  await page.goto('/')
  const activity = page.getByRole('region', { name: 'Discovery activity' })
  await expect(activity.getByRole('link', { name: 'Acme Lab' })).toBeVisible() // last finished scan
  await expect(activity.getByText('Completed')).toBeVisible()
  await expect(activity.getByText(/\(in 5h \d+m\)/)).toBeVisible() // Wild Lab's next scheduled run
  await expect(page.getByRole('img', { name: /new subdomains? in the last 30 days/ })).toBeVisible()
  // The "Discovery sources" card was replaced by the chart of new open ports (10 December 2026).
  await expect(page.getByRole('img', { name: /new open ports? in the last 30 days/i })).toBeVisible()
  await expect(page.getByRole('region', { name: 'Recent changes table' }).getByText(/staging\.acme-lab\.test/).first()).toBeVisible()
  await expect(page.getByRole('region', { name: 'Platform health' }).getByText('Operational')).toHaveCount(6)
  // The chart has an equivalent table.
  // (There are two charts now; this is the one of new subdomains, which lists all 30 days.)
  const growth = page.getByRole('region', { name: 'New subdomains per day', exact: true })
  await growth.getByRole('button', { name: 'Show as table' }).click()
  await expect(page.getByRole('region', { name: 'New subdomains per day table' }).getByRole('row')).toHaveCount(31)
  await growth.getByRole('button', { name: 'Show chart' }).click()
  await audit(page, '44-overview')
  await page.goto('/projects')
  await audit(page, '45-projects')
  await page.goto('/scans')
  await audit(page, '46-scans')
  await page.setViewportSize({ width: 390, height: 844 })
  for (const [path, name] of [['/', '47-overview-mobile'], ['/assets', '48-assets-mobile'], ['/tools', '49-tools-mobile']] as const) {
    await page.goto(path)
    await page.waitForLoadState('networkidle')
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), `horizontal overflow on ${path}`).toBeLessThanOrEqual(0)
    await page.screenshot({ path: `e2e/screenshots/${name}.png`, fullPage: true })
  }
})
