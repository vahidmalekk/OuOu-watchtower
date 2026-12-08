import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

// One serial journey through a brand-new instance: setup → sign in → every Phase 1 screen.
// Each screen is checked with axe (WCAG 2.0–2.2 A/AA rules) in both themes and captured as a
// screenshot for visual review. Console errors (including CSP violations) fail the run.

test.describe.configure({ mode: 'serial' })

const SETUP_TOKEN = process.env.SETUP_TOKEN ?? ''
const ADMIN = { name: 'Ada Admin', email: 'admin@example.com', password: 'correct-horse-battery-staple' }
const VIEWER = { name: 'Vera Viewer', email: 'viewer@example.com', password: 'viewer-passphrase-123' }

let page: Page
const consoleErrors: string[] = []

async function axe(name: string) {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze()
  const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.help} — ${v.nodes.length} node(s): ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`)
  expect(summary, `axe violations on ${name}`).toEqual([])
}

async function setTheme(theme: 'dark' | 'light') {
  await page.evaluate((t) => {
    localStorage.setItem('watchtower.theme', t)
    document.documentElement.dataset.theme = t
  }, theme)
  await page.waitForTimeout(300) // let colour transitions finish before measuring contrast
}

/** axe + screenshot in both themes. */
async function audit(name: string) {
  for (const theme of ['dark', 'light'] as const) {
    await setTheme(theme)
    await axe(`${name} [${theme}]`)
    await page.screenshot({ path: `e2e/screenshots/${name}-${theme}.png`, fullPage: true })
  }
  await setTheme('dark')
}

async function noHorizontalScroll(name: string) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(overflow, `horizontal overflow on ${name}`).toBeLessThanOrEqual(0)
}

test.beforeAll(async ({ browser }) => {
  expect(SETUP_TOKEN, 'SETUP_TOKEN must be provided').not.toEqual('')
  const context = await browser.newContext({ baseURL: process.env.BASE_URL ?? 'http://127.0.0.1:28080', viewport: { width: 1440, height: 900 } })
  page = await context.newPage()
  page.on('console', (m) => {
    // 4xx responses to deliberately invalid submissions are expected and logged by the browser.
    if (m.type() === 'error' && !/Failed to load resource: the server responded with a status of 4\d\d/.test(m.text())) consoleErrors.push(m.text())
  })
  page.on('pageerror', (e) => consoleErrors.push(String(e)))
})

test.afterAll(async () => {
  expect(consoleErrors, 'browser console errors / CSP violations').toEqual([])
  await page.close()
})

test('a new instance sends visitors to first-run setup', async () => {
  await page.goto('/')
  await expect(page).toHaveURL(/\/setup$/)
  await expect(page.getByRole('heading', { level: 1, name: 'First-run setup' })).toBeFocused()
  await expect(page).toHaveTitle('First-run setup · Watchtower')
  await audit('01-setup')
})

test('security headers are present on the page and the API', async () => {
  const doc = await page.request.get('/')
  expect(doc.headers()['content-security-policy']).toContain("default-src 'self'")
  expect(doc.headers()['x-frame-options']).toBe('DENY')
  expect(doc.headers()['x-content-type-options']).toBe('nosniff')
  expect(doc.headers()['server'] ?? '').not.toMatch(/\d/)
  const apiRes = await page.request.get('/api/v1/setup/status')
  expect(apiRes.headers()['cache-control']).toBe('no-store')
  // Internal endpoints are not reachable through the published port.
  for (const path of ['/metrics', '/readyz', '/healthz']) {
    const r = await page.request.get(path)
    expect((await r.text()).includes('<div id="root">'), `${path} must not be proxied to the API`).toBe(true)
  }
})

test('setup rejects a wrong code and weak input with accessible errors', async () => {
  await page.getByLabel('One-time setup code').fill('not-the-code')
  await page.getByLabel('Your name').fill(ADMIN.name)
  await page.getByLabel('E-mail address').fill(ADMIN.email)
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.password)
  await page.getByLabel('Confirm password').fill('something-else-entirely')
  await page.getByRole('button', { name: 'Create administrator' }).click()
  const confirm = page.getByLabel('Confirm password')
  await expect(confirm).toBeFocused()
  await expect(confirm).toHaveAttribute('aria-invalid', 'true')
  await expect(confirm).toHaveAccessibleDescription(/do not match/)

  await confirm.fill(ADMIN.password)
  await page.getByRole('button', { name: 'Create administrator' }).click()
  await expect(page.getByRole('alert').first()).toContainText('setup code is not valid')
  await expect(page.getByLabel('One-time setup code')).toHaveAccessibleDescription(/not valid/)
  await expect(page.getByLabel('One-time setup code')).toBeFocused() // focus moves to the rejected field
  await audit('02-setup-error')

  await page.getByLabel('One-time setup code').fill(SETUP_TOKEN)
  await page.getByLabel('Password', { exact: true }).fill('short')
  await page.getByLabel('Confirm password').fill('short')
  await page.getByRole('button', { name: 'Create administrator' }).click()
  await expect(page.getByLabel('Password', { exact: true })).toHaveAccessibleDescription(/at least 12 characters/)
})

test('setup creates the administrator exactly once', async () => {
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.password)
  await page.getByLabel('Confirm password').fill(ADMIN.password)
  await page.getByRole('button', { name: 'Create administrator' }).click()
  await expect(page).toHaveURL(/\/login\?setup=done$/)
  await expect(page.getByRole('status')).toContainText('Administrator account created')
  await page.goto('/setup')
  await expect(page.getByRole('heading', { level: 1, name: 'Setup is complete' })).toBeVisible()
  const again = await page.request.post('/api/v1/setup', { data: { setup_token: SETUP_TOKEN, email: 'x@example.com', display_name: 'x', password: ADMIN.password } })
  expect(again.status()).toBe(409)
})

test('sign-in reports failures and works with the keyboard alone', async () => {
  await page.goto('/login')
  await audit('03-login')
  await page.getByLabel('E-mail address').fill(ADMIN.email)
  await page.getByLabel('Password').fill('wrong-password-attempt')
  await page.keyboard.press('Enter')
  const alert = page.getByRole('alert')
  await expect(alert).toContainText('Invalid e-mail or password')
  await expect(alert).toBeFocused()
  await page.screenshot({ path: 'e2e/screenshots/03-login-error-dark.png' })
  await page.getByLabel('Password').fill(ADMIN.password)
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/$/)
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeFocused()
})

test('overview shows real platform health and an honest empty state', async () => {
  const health = page.getByRole('region', { name: 'Platform health' })
  for (const name of ['API', 'Database', 'Scheduler', 'Workers']) await expect(health.getByText(name, { exact: true })).toBeVisible()
  // The scheduler and a worker really are running in this stack, and the page says so from live data.
  await expect(health.getByText('Operational')).toHaveCount(6, { timeout: 30_000 })
  await expect(page.getByRole('heading', { name: 'Discovery activity' })).toBeVisible()
  await expect(page.getByText('No scans have run yet')).toBeVisible()
  await expect(page.getByText('Nothing is scheduled')).toBeVisible()
  await expect(page.getByRole('progressbar', { name: 'Current scan progress' })).toHaveAttribute('aria-valuetext', 'No scan is running')
  await expect(page.getByText(/schema v\d+/)).toBeVisible()
  // Server resources come from the kernel counters of the machine running this stack: real, changing
  // figures, so the test checks their shape and their agreement with the API, not fixed values.
  const res = page.getByRole('region', { name: 'Server resources' })
  for (const name of ['CPU', 'Memory', 'Storage', 'Disk I/O']) await expect(res.getByRole('progressbar', { name, exact: true })).toBeVisible()
  await expect(res.getByRole('progressbar', { name: 'CPU', exact: true })).toHaveAttribute('aria-valuetext', /^\d+ percent of \d+ processors? in use$/, { timeout: 30_000 })
  await expect(res.getByRole('progressbar', { name: 'Disk I/O', exact: true })).toHaveAttribute('aria-valuetext', /^Disk busy \d+ percent/, { timeout: 30_000 })
  const host = (await (await page.request.get('/api/v1/system/status')).json()).host
  expect(host.available).toBe(true)
  expect(host.problems).toEqual([])
  expect(host.cpu.cores).toBeGreaterThan(0)
  expect(host.memory.total_bytes).toBeGreaterThan(host.memory.used_bytes)
  expect(host.storage.total_bytes).toBeGreaterThan(0)
  expect(host.disk_io.devices.length).toBeGreaterThan(0)
  await expect(res.getByText(new RegExp(`${host.cpu.cores} processors? · load`))).toBeVisible()
  await audit('04-overview-empty')
})

test('keyboard: skip link is first, navigation is reachable, focus is always visible', async () => {
  await page.goto('/')
  // After navigation focus sits on the page heading (inside <main>), so walk backwards to the top.
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeFocused()
  const skip = page.getByRole('link', { name: 'Skip to main content' })
  for (let i = 0; i < 30 && !(await skip.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press('Shift+Tab')
  await expect(skip).toBeFocused()
  await expect(skip).toBeInViewport()
  const isFirst = await page.evaluate(() => {
    const focusable = [...document.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])')]
    return focusable[0] === document.activeElement
  })
  expect(isFirst, 'skip link is the first focusable element').toBe(true)
  await page.keyboard.press('Enter')
  await expect(page.locator('main#main')).toBeFocused()

  // Tab through the whole page from the top: every stop must be visible and show a focus indicator.
  await skip.focus()
  const seen: string[] = []
  const seenFirst = 'Skip to main content'
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press('Tab')
    const info = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null
      if (!el || el === document.body) return null
      const cs = getComputedStyle(el)
      const r = el.getBoundingClientRect()
      return { name: (el.getAttribute('aria-label') || el.textContent || el.tagName).trim().slice(0, 40), outline: cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2, visible: r.width > 0 && r.height > 0 }
    })
    if (!info) break
    expect(info.visible, `focused element "${info.name}" is not visible`).toBe(true)
    expect(info.outline, `focused element "${info.name}" has no visible focus ring`).toBe(true)
    seen.push(info.name)
  }
  seen.unshift(seenFirst)
  for (const expected of ['Skip to main content', 'Overview', 'Projects', 'Assets', 'Scans', 'Events', 'Tools', 'API Credentials', 'Notifications', 'Workers', 'Audit Logs', 'Settings', 'Light theme', 'Sign out']) {
    expect(seen.some((s) => s.includes(expected)), `"${expected}" reachable by keyboard (saw: ${seen.join(', ')})`).toBe(true)
  }
})

test('API tokens: create, shown once, revoke through a dialog that restores focus', async () => {
  await page.getByRole('link', { name: 'Settings' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Settings' })).toBeFocused()
  await audit('05-settings-account')
  await page.getByRole('link', { name: 'API tokens' }).click()
  await expect(page.getByText('No API tokens')).toBeVisible()
  await audit('06-tokens-empty')

  await page.getByRole('button', { name: 'Create token' }).click()
  await expect(page.getByLabel('Token name')).toHaveAccessibleDescription(/1 to 60 characters/)
  await page.getByLabel('Token name').fill('ci-pipeline')
  await page.getByRole('button', { name: 'Create token' }).click()
  const created = page.getByRole('status').filter({ hasText: 'copy it now' })
  await expect(created).toBeVisible()
  const token = (await created.locator('code').textContent()) ?? ''
  expect(token).toMatch(/^wtp_[A-Za-z0-9_-]{40,}$/)
  await audit('07-token-created')
  const viaToken = await page.request.get('/api/v1/system/status', { headers: { Authorization: `Bearer ${token}`, Cookie: '' } })
  expect(viaToken.status()).toBe(200)

  await page.reload()
  await expect(page.getByRole('rowheader', { name: 'ci-pipeline' })).toBeVisible()
  await expect(page.getByText(token)).toHaveCount(0) // never shown again

  const revoke = page.getByRole('button', { name: 'Revoke token ci-pipeline' })
  await revoke.focus()
  await page.keyboard.press('Enter')
  const dialog = page.getByRole('dialog', { name: 'Revoke API token?' })
  await expect(dialog).toBeVisible()
  await audit('08-token-revoke-dialog')
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(revoke).toBeFocused()
  await page.keyboard.press('Enter')
  await dialog.getByRole('button', { name: 'Revoke token' }).click()
  await expect(page.getByText('No API tokens')).toBeVisible()
  await expect(page.getByText('Token revoked. It can no longer be used.')).toBeVisible()
})

test('users: validation, creation and role change', async () => {
  await page.getByRole('link', { name: 'Users' }).click()
  await page.getByRole('button', { name: 'Add user' }).click()
  const dialog = page.getByRole('dialog', { name: 'Add user' })
  await dialog.getByRole('button', { name: 'Create user' }).click()
  await expect(dialog.getByLabel('E-mail address')).toHaveAccessibleDescription(/valid e-mail/)
  await expect(dialog.getByLabel('Name')).toBeFocused()
  await audit('09-add-user-errors')
  await dialog.getByLabel('Name').fill(VIEWER.name)
  await dialog.getByLabel('E-mail address').fill(VIEWER.email)
  await dialog.getByLabel('Initial password').fill(VIEWER.password)
  await dialog.getByRole('button', { name: 'Create user' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByRole('rowheader', { name: /Vera Viewer/ })).toBeVisible()
  await expect(page.getByLabel(`Role of ${ADMIN.email}`)).toBeDisabled() // cannot demote yourself
  await audit('10-users')
})

test('audit log lists what just happened and opens entry details', async () => {
  await page.getByRole('link', { name: 'Audit Logs' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Audit Logs' })).toBeFocused()
  const table = page.getByRole('table')
  for (const action of ['setup.completed', 'auth.login', 'auth.token_create', 'auth.token_revoke', 'user.create']) {
    await expect(table.getByText(action, { exact: true }).first()).toBeVisible()
  }
  await expect(table.getByText('Failure').first()).toBeVisible() // the wrong-password attempt
  await audit('11-audit-logs')
  await page.getByRole('button', { name: /^Details of user\.create/ }).click()
  const dialog = page.getByRole('dialog', { name: 'Audit entry' })
  await expect(dialog).toContainText(VIEWER.email)
  await expect(dialog).not.toContainText(VIEWER.password)
  await audit('12-audit-detail')
  await page.keyboard.press('Escape')
})

test('small screens: no horizontal scrolling at 320 px, navigation behind a menu button', async () => {
  await page.setViewportSize({ width: 320, height: 640 })
  for (const path of ['/', '/projects', '/projects/new', '/assets', '/scans', '/events', '/tools', '/credentials', '/notifications', '/workers', '/audit-logs', '/settings/account', '/settings/tokens', '/settings/users']) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    await page.waitForLoadState('networkidle')
    await noHorizontalScroll(path)
  }
  await page.goto('/')
  await page.screenshot({ path: 'e2e/screenshots/13-overview-320.png', fullPage: true })
  const menu = page.getByRole('button', { name: 'Menu' })
  await expect(menu).toHaveAttribute('aria-expanded', 'false')
  await menu.click()
  await expect(menu).toHaveAttribute('aria-expanded', 'true')
  await axe('mobile menu open')
  await page.screenshot({ path: 'e2e/screenshots/14-mobile-menu.png' })
  await page.getByRole('link', { name: 'Settings' }).click()
  await expect(page).toHaveURL(/\/settings\/account$/)
  await expect(menu).toHaveAttribute('aria-expanded', 'false')
  await page.setViewportSize({ width: 768, height: 900 })
  await page.goto('/')
  await page.screenshot({ path: 'e2e/screenshots/15-overview-768.png', fullPage: true })
  await page.setViewportSize({ width: 1440, height: 900 })
})

test('signing out ends the session; a viewer sees no admin features', async () => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/login$/)
  expect((await page.request.get('/api/v1/auth/session')).status()).toBe(401)
  await page.goto('/settings/users')
  await expect(page).toHaveURL(/\/login$/)

  await page.getByLabel('E-mail address').fill(VIEWER.email)
  await page.getByLabel('Password').fill(VIEWER.password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Audit Logs' })).toHaveCount(0)
  for (const hidden of ['API Credentials', 'Notifications']) await expect(page.getByRole('link', { name: hidden })).toHaveCount(0)
  for (const shown of ['Projects', 'Assets', 'Scans', 'Events', 'Tools', 'Workers']) await expect(page.getByRole('link', { name: shown, exact: true })).toBeVisible()
  await page.goto('/projects')
  await expect(page.getByRole('link', { name: 'New project' })).toHaveCount(0) // viewers cannot create projects
  await expect(page.getByText('Your role is read-only')).toBeVisible() // and the page says why
  for (const [path, need] of [['/projects/new', 'operator or administrator'], ['/credentials', 'administrator'], ['/notifications', 'operator or administrator']] as const) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1, name: 'You do not have permission for this page' })).toBeFocused()
    await expect(page.getByText(`This page needs the ${need} role`)).toBeVisible()
    await expect(page.getByRole('main').getByText(VIEWER.email)).toBeVisible()
  }
  await audit('17-forbidden-viewer')
  expect((await page.request.post('/api/v1/projects', { data: { name: 'x', targets: [{ value: 'example.com' }] } })).status()).toBe(403)
  // Pages the role may not use explain why, instead of silently redirecting.
  for (const path of ['/audit-logs', '/settings/users']) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1, name: 'You do not have permission for this page' })).toBeVisible()
    await expect(page.getByText('This page needs the administrator role')).toBeVisible()
  }
  expect((await page.request.get('/api/v1/users')).status()).toBe(403)
  await page.goto('/')
  await audit('16-overview-viewer')
})

test('unknown addresses show a not-found page', async () => {
  await page.goto('/no/such/page')
  await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
  await axe('not found')
})
