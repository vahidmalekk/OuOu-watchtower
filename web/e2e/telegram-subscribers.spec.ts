import { expect, test, type Page } from '@playwright/test'
import { audit, nav, open, SINK, sinkRequests } from './lab'

// Telegram subscribers: a channel that sends to everyone who starts its bot. The lab's sink plays
// Telegram's update feed (POST /__telegram/update queues what a person would send to the bot) and
// records what the worker sends. Chat 403403 behaves like someone who blocked the bot.

test.describe.configure({ mode: 'serial' })
test.setTimeout(180_000)

const TOKEN = '555555555:SUBSsubsSUBSsubsSUBSsubsSUBSsubsSUB'
let page: Page
const errors: string[] = []

test.beforeAll(async ({ browser }) => {
  page = await open(browser, errors)
})
test.afterAll(async () => {
  expect(errors, 'browser console errors').toEqual([])
  await page.close()
})

async function startBot(id: number, first: string, username: string) {
  const r = await page.request.post(`${SINK}/__telegram/update`, { data: { message: { chat: { id, type: 'private', first_name: first, username }, text: '/start' } } })
  expect(r.ok()).toBe(true)
}

test('people who start the bot are listed with their Telegram IDs, approved, and then receive the messages', async () => {
  await nav(page, 'Notifications')
  await page.getByRole('button', { name: 'Add channel' }).click()
  const form = page.getByRole('dialog', { name: 'Add notification channel' })
  await form.getByLabel('Type').selectOption('telegram')
  await form.getByLabel('Name').fill('Bot subscribers')
  await form.getByLabel('Bot token').fill(TOKEN)
  // Neither a chat nor subscribers: there would be nobody to send to.
  await form.getByRole('button', { name: 'Create channel' }).click()
  await expect(form.getByLabel('Chat ID')).toHaveAccessibleDescription(/let the channel send to everyone who starts the bot/)
  await form.getByLabel('Also send to everyone who starts the bot').check()
  // Approval is the default; switching it off shows what that means.
  const approval = form.getByLabel('New people must be approved here before they receive anything')
  await expect(approval).toBeChecked()
  await approval.uncheck()
  await expect(form.getByText('Anyone who finds the bot will receive your findings')).toBeVisible()
  await approval.check()
  await audit(page, '60-telegram-subscribers-form')
  await form.getByRole('button', { name: 'Create channel' }).click()
  const row = page.getByRole('row', { name: /Bot subscribers/ })
  await expect(row.getByText('0 subscribers')).toBeVisible()

  // Two people press Start in Telegram. The worker reads that from the bot's updates.
  await startBot(4242, 'Ada', 'ada_l')
  await startBot(403403, 'Bob', '')
  await expect(row.getByText('2 waiting for approval')).toBeVisible({ timeout: 40_000 })
  await expect(row.getByText('@watchtower_lab_bot')).toBeVisible()
  await page.getByRole('button', { name: 'Recipients of Bot subscribers' }).click()
  const people = page.getByRole('dialog', { name: 'Recipients of Bot subscribers' })
  const ada = people.getByRole('row', { name: /4242/ })
  const bob = people.getByRole('row', { name: /403403/ })
  await expect(ada.getByText('Ada', { exact: true })).toBeVisible()
  await expect(ada.getByText('@ada_l')).toBeVisible()
  await expect(ada.getByText('Waiting for approval')).toBeVisible()
  await expect(bob.getByText('Waiting for approval')).toBeVisible()
  await audit(page, '61-telegram-recipients-pending')
  // The bot told them where they stand, without revealing anything about the installation.
  const replies = (await sinkRequests(page)).filter((r) => r.path === `/telegram/bot${TOKEN}/sendMessage`)
  const toAda = replies.map((r) => JSON.parse(r.body)).find((b) => b.chat_id === '4242')
  expect(toAda.text).toContain('An operator has to approve it')
  expect(toAda.text).toContain('Telegram ID of this chat: 4242')

  await page.getByRole('button', { name: 'Approve Ada (4242)' }).click()
  await expect(ada.getByText('Receives messages')).toBeVisible()
  await page.getByRole('button', { name: 'Approve Bob (403403)' }).click()
  await expect(bob.getByText('Receives messages')).toBeVisible()
  await people.getByRole('button', { name: 'Close', exact: true }).click()
  await expect(row.getByText('2 subscribers')).toBeVisible()

  // The test message goes to both; Telegram refuses Bob's (he blocked the bot), and the page says who got it.
  await page.getByRole('button', { name: 'Send a test message to Bot subscribers' }).click()
  await expect(page.getByText('Test message delivered')).toBeVisible({ timeout: 30_000 })
  await expect(page.getByText(/Sent to 1 of 2 Telegram recipients: 4242/)).toBeVisible()
  const sent = (await sinkRequests(page)).filter((r) => r.path === `/telegram/bot${TOKEN}/sendMessage`).map((r) => JSON.parse(r.body))
  expect(sent.filter((b) => b.chat_id === '4242' && b.text.includes('Channel: Bot subscribers'))).toHaveLength(1)

  // Delivery history shows the recipients of that message by Telegram ID.
  const history = page.getByRole('region', { name: 'Delivery history' })
  await expect(history.getByText('1 of 2 recipients').first()).toBeVisible({ timeout: 15_000 })
  await history.getByRole('button', { name: /Show the message sent to Bot subscribers/ }).first().click()
  const message = page.getByRole('dialog', { name: 'Message' })
  await expect(message.getByRole('listitem').filter({ hasText: '4242' }).getByText('Delivered')).toBeVisible()
  await expect(message.getByRole('listitem').filter({ hasText: '403403' }).getByText('Not delivered')).toBeVisible()
  await audit(page, '62-telegram-delivery-recipients')
  await message.getByRole('button', { name: 'Close', exact: true }).click()

  // Bob is no longer a recipient; Ada is, with the time of her last message. An operator can remove her.
  await page.getByRole('button', { name: 'Recipients of Bot subscribers' }).click()
  await expect(bob.getByText('Stopped the bot')).toBeVisible({ timeout: 15_000 })
  await expect(ada.getByText('Receives messages')).toBeVisible()
  await expect(ada.getByText(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}/).last()).toBeVisible()
  await audit(page, '63-telegram-recipients')
  await page.getByRole('button', { name: 'Remove Ada (4242)' }).click()
  await expect(ada.getByText('Removed')).toBeVisible()
  await expect(ada.getByRole('button', { name: 'Allow again' })).toBeVisible()
  await people.getByRole('button', { name: 'Close', exact: true }).click()
  await expect(row.getByText('0 subscribers')).toBeVisible()

  // Leave the lab as the other specs expect it: this channel would otherwise take part in their scans.
  await page.getByRole('button', { name: 'Delete Bot subscribers' }).click()
  await page.getByRole('dialog', { name: 'Delete notification channel?' }).getByRole('button', { name: 'Delete channel' }).click()
  await expect(page.getByRole('row', { name: /Bot subscribers/ })).toHaveCount(0)
})
