import { expect, test } from '@playwright/test'

// Only the API, not the source modules below /src/api/ of the dev server.
const API = /^https?:\/\/[^/]+\/api\//
const item = {
  agent_id: 'agent-1', device_id: 1, name: 'app-01', ip_address: '10.0.0.1', revoked: false, schedule_owner: 'central',
  schedule: { mode: 'weekly', interval_minutes: 60, days: [0, 1, 2, 3, 4, 5, 6], time: '05:00', pending: false }, platform: 'linux', segment_name: 'Data center', state: 'running', position: null,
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
  items: [item, { ...item, agent_id: 'agent-2', device_id: 2, name: 'app-02', state: 'waiting', position: 1, expected_seconds: 720 },
    { ...item, agent_id: 'agent-3', device_id: 3, schedule_owner: 'local', name: 'app-03', state: 'idle', update_status: 'rolled_back', update_error: 'restart_failed', update_target: '1.7.1' }],
  item_total: 2000, revoked: 1,
}

test('agent limits, queue status and gradual updates are managed under Deep Scan', async ({ page }, testInfo) => {
  let saved = { enabled: true, max_overall: 4, max_per_location: 2, start_delay_seconds: 30, lease_minutes: 15, max_retry_minutes: 30, max_parallel_updates: 10 }
  const views: string[] = []
  const bulk: { path: string; body: Record<string, unknown> }[] = []
  await page.setViewportSize({ width: 1500, height: 1000 })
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
    const params = new URL(route.request().url()).searchParams
    views.push(params.get('view') ?? '')
    await route.fulfill({ json: params.get('include_ids') ? { ...overview, matching_ids: Array.from({ length: 2000 }, (_, index) => `agent-${index + 1}`) } : overview })
  })
  await page.route('**/api/agents/updates', route => route.fulfill({ json: { queued: 5, current: 0, active: 0, manual: 2, failed_before: 1 } }))

  await page.route(/\/api\/agents\/bulk\/\w+$/, route => {
    const path = new URL(route.request().url()).pathname.split('/').at(-1) ?? ''
    bulk.push({ path, body: route.request().postDataJSON() })
    return route.fulfill({ json: { changed: 1999, local: 1, unavailable: 0, queued: 2, current: 0, active: 0, manual: 0, revoked: 2 } })
  })

  await page.goto('/deep-scan-settings')
  await page.getByRole('button', { name: 'Agents', exact: true }).click()
  await expect(page).toHaveURL(/tab=agents/)
  await expect(page.getByRole('heading', { name: 'Installed agents', exact: true })).toBeVisible()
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
  await expect(table.getByRole('row', { name: /app-01/ })).toContainText('Daily · 05:00')
  await page.screenshot({ path: testInfo.outputPath('installed-agents.png'), fullPage: true })

  // One agent: its own schedule is shown, and a locally managed one explains itself.
  await page.getByRole('button', { name: 'Edit: app-03', exact: true }).click()
  await expect(page.getByText(/sudo lanlens-agent settings/)).toBeVisible()
  await expect(page.getByRole('button', { name: 'Save schedule', exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()

  // Many agents: the selection can grow beyond the visible page.
  await page.getByLabel('Select app-01', { exact: true }).check()
  await page.getByLabel('Select app-02', { exact: true }).check()
  const actions = page.getByRole('region', { name: 'Actions for selected agents' })
  await expect(actions).toContainText('2 selected')
  await actions.getByRole('button', { name: 'Select all 2000', exact: true }).click()
  await expect(actions).toContainText('2000 selected')
  await actions.getByRole('button', { name: 'Change schedule', exact: true }).click()
  await page.getByRole('button', { name: 'Sunday', exact: true }).click()
  await page.getByLabel('Time', { exact: true }).fill('22:15')
  await page.screenshot({ path: testInfo.outputPath('agent-schedule.png') })
  await page.getByRole('button', { name: 'Save schedule', exact: true }).click()
  await expect(page.getByText(/Schedule changed for 1999 agents. Skipped: 1 managed locally/)).toBeVisible()
  expect(bulk[0].path).toBe('schedule')
  expect(bulk[0].body).toMatchObject({ schedule_mode: 'weekly', schedule_days: [0, 1, 2, 3, 4, 5], schedule_time: '22:15' })
  expect(bulk[0].body.agent_ids).toHaveLength(2000)
  await expect(actions).toHaveCount(0)

  page.on('dialog', dialog => dialog.accept())
  await page.getByLabel('Select all agents on this page', { exact: true }).check()
  await actions.getByRole('button', { name: 'Update', exact: true }).click()
  await expect.poll(() => bulk.at(-1)?.body).toEqual({ agent_ids: ['agent-1', 'agent-2', 'agent-3'] })
  await page.getByLabel('Select app-02', { exact: true }).check()
  await actions.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect.poll(() => bulk.at(-1)).toEqual({ path: 'revoke', body: { agent_ids: ['agent-2'] } })

  await page.getByRole('combobox', { name: 'Show', exact: true }).selectOption('update_failed')
  await expect.poll(() => views.at(-1)).toBe('update_failed')

  await page.getByLabel('Number of agents', { exact: true }).fill('5')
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
