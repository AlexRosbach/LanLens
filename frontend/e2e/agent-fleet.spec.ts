import { expect, test } from '@playwright/test'

// Only the API, not the source modules below /src/api/ of the dev server.
const API = /^https?:\/\/[^/]+\/api\//
const item = {
  device_id: 1, name: 'app-01', platform: 'linux', segment_name: 'Data center', state: 'running', position: null,
  last_report_at: '2026-12-16T05:00:00', last_report_seconds: 42, slot_capable: true, version: '1.7.0', build: 'old',
  outdated: true, update_capable: true, update_status: null, update_error: null, update_target: null, update_updated_at: null,
}
const overview = {
  agents: 2000, average_report_seconds: 60, average_measured: true,
  counts: { running: 4, waiting: 1996, failed: 0, not_capable: 3 },
  updates: { outdated: 12, manual: 2, queued: 0, downloading: 0, installing: 0, succeeded: 0, failed: 1, rolled_back: 0 },
  locations: [
    { segment_id: 1, name: 'Data center', own_limit: 40, agents: 1990, running: 4, waiting: 1986, reports_per_second: 1990 / 86400 },
    { segment_id: null, name: null, own_limit: null, agents: 10, running: 0, waiting: 10, reports_per_second: 10 / 86400 },
  ],
  items: [item, { ...item, device_id: 2, name: 'app-02', state: 'waiting', position: 1, expected_seconds: 720 },
    { ...item, device_id: 3, name: 'app-03', state: 'idle', update_status: 'rolled_back', update_error: 'restart_failed', update_target: '1.7.1' }],
  item_total: 2000,
}

test('agent limits, queue status and gradual updates are managed in the settings', async ({ page }, testInfo) => {
  let saved = { enabled: true, max_overall: 4, max_per_location: 2, start_delay_seconds: 30, lease_minutes: 15, max_retry_minutes: 30, max_parallel_updates: 10 }
  const views: string[] = []
  await page.route(API, route => route.fulfill({ json: [] }))
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: { advanced_view_enabled: false, show_build_info: false, dhcp_ranges: [] } }))
  await page.route('**/api/settings/update/check', route => route.fulfill({ json: { update_available: false } }))
  await page.route('**/api/devices', route => route.fulfill({ json: { items: [], total: 0 } }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/settings/agent-reporting', async route => {
    if (route.request().method() === 'PUT') saved = route.request().postDataJSON()
    await route.fulfill({ json: saved })
  })
  await page.route('**/api/agents/overview**', async route => {
    views.push(new URL(route.request().url()).searchParams.get('view') ?? '')
    await route.fulfill({ json: overview })
  })
  await page.route('**/api/agents/updates', route => route.fulfill({ json: { queued: 5, current: 0, active: 0, manual: 2, failed_before: 1 } }))

  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Automation' }).click()
  await page.getByRole('button', { name: 'Settings section: Agents' }).click()
  const estimate = page.getByTestId('agent-round-estimate')
  await expect(estimate).toContainText('about 8 h 20 min for 2000 agents')

  // The estimate follows the entered values before they are saved.
  await page.getByLabel('Simultaneous reports, overall', { exact: true }).fill('40')
  await expect(estimate).toContainText('about 50 min')
  const save = page.getByRole('button', { name: 'Save Changes', exact: true }).first()
  await page.getByLabel('Simultaneous reports, overall', { exact: true }).fill('500')
  await expect(page.getByText('Enter a whole number from 1 to 200.')).toBeVisible()
  await expect(save).toBeDisabled()
  await page.getByLabel('Simultaneous reports, overall', { exact: true }).fill('40')
  await save.click()
  await expect(page.getByText('Agent settings saved', { exact: true })).toBeVisible()
  expect(saved.max_overall).toBe(40)

  const table = page.getByTestId('agent-table')
  await expect(table.getByRole('row', { name: /app-02/ })).toContainText('Waiting · #1')
  await expect(table.getByRole('row', { name: /app-02/ })).toContainText('starts in about 12 min')
  await expect(table.getByRole('row', { name: /app-03/ })).toContainText('restart failed')
  await page.getByLabel('Show', { exact: true }).selectOption('update_failed')
  await expect.poll(() => views.at(-1)).toBe('update_failed')

  await page.getByLabel('Number of agents', { exact: true }).fill('5')
  page.on('dialog', dialog => dialog.accept())
  const request = page.waitForRequest(value => value.url().endsWith('/api/agents/updates') && value.method() === 'POST')
  await page.getByRole('button', { name: 'Update outdated agents', exact: true }).click()
  expect((await request).postDataJSON()).toEqual({ limit: 5, retry_failed: false })
  await expect(page.getByText(/5 updates requested/)).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('agent-fleet.png'), fullPage: true })
})

test('a segment can carry its own agent report limit', async ({ page }) => {
  await page.route(API, route => route.fulfill({ json: [] }))
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: { advanced_view_enabled: false, show_build_info: false, dhcp_ranges: [] } }))
  await page.route(/\/api\/devices(?:$|\?)/, route => route.fulfill({ json: { items: [], total: 0 } }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/segments', async route => {
    if (route.request().method() === 'POST') {
      await route.fulfill({ status: 201, json: { id: 1, created_at: '2026-12-17T00:00:00', description: null, ...route.request().postDataJSON() } })
    } else await route.fulfill({ json: [] })
  })
  await page.goto('/segments')
  await page.getByRole('button', { name: 'New Segment' }).first().click()
  await page.getByLabel('Segment Name', { exact: true }).fill('Branch')
  await page.getByPlaceholder('192.168.1.1', { exact: true }).fill('10.0.0.1')
  await page.getByPlaceholder('192.168.1.254', { exact: true }).fill('10.0.0.254')
  await page.getByLabel('Simultaneous agent reports', { exact: true }).fill('1')
  const request = page.waitForRequest(value => value.url().endsWith('/api/segments') && value.method() === 'POST')
  await page.getByRole('button', { name: 'Save Segment', exact: true }).click()
  expect((await request).postDataJSON().agent_report_limit).toBe(1)
})
