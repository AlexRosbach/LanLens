import { expect, test } from '@playwright/test'

const now = '2026-10-28T10:00:00Z'
const baseDevice = {
  id: 1,
  mac_address: 'AA:BB:CC:DD:EE:01',
  ip_address: '192.0.2.10',
  hostname: 'nas-01',
  label: 'NAS',
  device_class: 'NAS',
  vendor: 'Corrected Vendor',
  vendor_detected: 'Detected Vendor',
  vendor_override: 'Corrected Vendor',
  segment_id: null,
  segment_name: null,
  segment_color: null,
  is_dhcp: false,
  purpose: null,
  description: null,
  location: 'Rack A',
  responsible: 'Alex',
  password_location: null,
  os_info: null,
  asset_tag: null,
  notes: null,
  cmdb_id: null,
  ignored: false,
  notifications_muted: false,
  maintenance_until: null,
  maintenance_note: null,
  is_archived: false,
  archived_at: null,
  idoit_enabled: false,
  idoit_sync_enabled: false,
  is_registered: true,
  is_new: false,
  is_online: true,
  first_seen: now,
  last_seen: now,
  latest_scan: null,
  services: [],
  manual_connect_entries: [{
    id: 11,
    device_id: 1,
    label: 'NAS Portal',
    url: 'https://nas.example.com',
    protocol: 'https',
    sort_order: 0,
    created_at: now,
    updated_at: now,
  }],
  ip_history: [],
}

const settings = {
  advanced_view_enabled: false,
  show_cmdb_integrations: false,
  show_services_nav: false,
  show_dhcp_monitor_nav: false,
  show_network_topology_nav: false,
  show_plugin_api: false,
  show_passive_discovery: false,
  show_mdns_discovery: false,
  show_ssdp_discovery: false,
  show_tls_checks: false,
  show_ping_history: false,
  show_build_info: false,
  app_version: '1.6.1',
  build_code: 'test',
  build_commit: 'test',
  build_branch: 'test',
  build_created: now,
}

async function mockShell(page: import('@playwright/test').Page) {
  await page.route('**/api/auth/me', (route) => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', (route) => route.fulfill({ json: settings }))
  await page.route('**/api/settings/update/check', (route) => route.fulfill({ json: { current_version: '1.6.1', latest_version: '1.6.1', update_available: false } }))
  await page.route('**/api/notifications/unread-count', (route) => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', (route) => route.fulfill({ json: { ok: true } }))
}

test('dashboard bulk edits devices, starts a selected extended scan, and shows manual links', async ({ page }) => {
  const devices = [baseDevice, { ...baseDevice, id: 2, mac_address: 'AA:BB:CC:DD:EE:02', ip_address: '192.0.2.11', label: 'Server', manual_connect_entries: [] }]
  let bulkUpdatePayload: Record<string, unknown> | null = null
  let scanPayload: Record<string, unknown> | null = null
  let scanStatus = { job_id: null, status: 'idle', total: 0, completed: 0, succeeded: 0, failed: 0, skipped: 0, cancel_requested: false, started_at: null, finished_at: null }

  await mockShell(page)
  await page.route('**/api/segments', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/bulk-update', async (route) => {
    bulkUpdatePayload = route.request().postDataJSON() as Record<string, unknown>
    await route.fulfill({ json: { updated: 2, message: 'Updated 2 devices' } })
  })
  await page.route('**/api/devices/bulk-port-scan/status', (route) => route.fulfill({ json: scanStatus }))
  await page.route('**/api/devices/bulk-port-scan', async (route) => {
    scanPayload = route.request().postDataJSON() as Record<string, unknown>
    scanStatus = { ...scanStatus, job_id: 'job-1', status: 'running', total: 2, completed: 0, started_at: now }
    await route.fulfill({ status: 202, json: scanStatus })
  })
  await page.route('**/api/devices**', (route) => {
    if (new URL(route.request().url()).pathname !== '/api/devices') return route.fallback()
    return route.fulfill({ json: { items: devices, total: 2, online: 2, offline: 0, unregistered: 0, archived: 0 } })
  })

  await page.goto('/')
  await expect(page.getByRole('link', { name: 'NAS Portal' })).toBeVisible()
  await page.getByRole('checkbox', { name: 'Select all visible devices' }).check()
  await page.getByRole('button', { name: 'Edit selected (2)' }).click()
  await page.getByRole('checkbox', { name: 'Responsible' }).check()
  await page.getByPlaceholder('e.g. IT Admin').fill('Network Team')
  await page.getByRole('button', { name: 'Apply changes' }).click()

  await expect.poll(() => bulkUpdatePayload).toEqual({ device_ids: [1, 2], responsible: 'Network Team' })
  await page.getByRole('button', { name: 'Scan selected (2)' }).click()
  await expect.poll(() => scanPayload).toEqual({ device_ids: [1, 2] })
  await expect(page.getByText('Extended scan: 0 / 2 devices')).toBeVisible()
})

test('dashboard marks multiple selected devices as not new', async ({ page }) => {
  const devices = [
    { ...baseDevice, id: 1, is_new: true, is_registered: false },
    { ...baseDevice, id: 2, mac_address: 'AA:BB:CC:DD:EE:02', label: 'Server', is_new: true, is_registered: false },
  ]
  let payload: Record<string, unknown> | null = null

  await mockShell(page)
  await page.route('**/api/segments', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/bulk-port-scan/status', (route) => route.fulfill({ json: { job_id: null, status: 'idle', total: 0, completed: 0, succeeded: 0, failed: 0, skipped: 0, cancel_requested: false, started_at: null, finished_at: null } }))
  await page.route('**/api/devices/bulk-mark-viewed', async (route) => {
    payload = route.request().postDataJSON() as Record<string, unknown>
    await route.fulfill({ json: { message: 'Marked 2 devices as viewed' } })
  })
  await page.route('**/api/devices**', (route) => {
    if (new URL(route.request().url()).pathname !== '/api/devices') return route.fallback()
    return route.fulfill({ json: { items: devices, total: 2, online: 2, offline: 0, unregistered: 2, archived: 0 } })
  })

  await page.goto('/')
  await page.getByRole('checkbox', { name: 'Select all visible devices' }).check()
  await page.getByRole('button', { name: 'Mark selected as not new (2)' }).click()
  await expect.poll(() => payload).toEqual({ device_ids: [1, 2] })
  await expect(page.getByText('Marked 2 devices as not new')).toBeVisible()
})

test('dashboard batches bulk edits for more than one thousand selected devices', async ({ page }) => {
  const batchSizes: number[] = []

  await page.route('**/api/devices/bulk-update', async (route) => {
    const payload = route.request().postDataJSON() as { device_ids: number[] }
    batchSizes.push(payload.device_ids.length)
    await route.fulfill({ json: { updated: payload.device_ids.length, message: 'Updated devices' } })
  })

  await page.goto('/login')
  const updated = await page.evaluate(async () => {
    const { devicesApi } = await import('/src/api/devices.ts')
    const result = await devicesApi.bulkUpdate(
      Array.from({ length: 1001 }, (_, index) => index + 1),
      { responsible: 'Network Team' },
    )
    return result.updated
  })

  await expect.poll(() => batchSizes).toEqual([1000, 1])
  expect(updated).toBe(1001)
})

test('dashboard discovers a port scan that starts after the initial idle status', async ({ page }) => {
  let statusRequests = 0
  let deviceRequests = 0

  await mockShell(page)
  await page.route('**/api/segments', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/bulk-port-scan/status', (route) => {
    statusRequests += 1
    const status = statusRequests === 1 ? 'idle' : statusRequests === 2 ? 'running' : 'completed'
    return route.fulfill({ json: {
      job_id: status === 'idle' ? null : 'automatic-job',
      status,
      total: status === 'idle' ? 0 : 1,
      completed: status === 'completed' ? 1 : 0,
      succeeded: status === 'completed' ? 1 : 0,
      failed: 0,
      skipped: 0,
      cancel_requested: false,
      started_at: status === 'idle' ? null : now,
      finished_at: status === 'completed' ? now : null,
    } })
  })
  await page.route('**/api/devices**', (route) => {
    if (new URL(route.request().url()).pathname !== '/api/devices') return route.fallback()
    deviceRequests += 1
    return route.fulfill({ json: { items: [baseDevice], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })

  await page.goto('/')

  await expect(page.getByText('Extended scan completed: 1 / 1 devices scanned')).toBeVisible({ timeout: 8000 })
  expect(statusRequests).toBeGreaterThanOrEqual(3)
  expect(deviceRequests).toBeGreaterThanOrEqual(2)
})

test('device detail adds a manual connection link', async ({ page }) => {
  let createPayload: Record<string, unknown> | null = null
  const device = { ...baseDevice, manual_connect_entries: [] }

  await mockShell(page)
  await page.route('**/api/devices/1/mark-viewed', (route) => route.fulfill({ json: { message: 'ok' } }))
  await page.route('**/api/devices/1/ip-history', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/timeline', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/deep-scan/**', (route) => route.fulfill({ json: route.request().url().includes('/config') ? {} : [] }))
  await page.route('**/api/credentials', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/dns-names/config', (route) => route.fulfill({ json: { dns_names_enabled: false, enabled: false, zones: [] } }))
  await page.route('**/api/devices/1/manual-connect', async (route) => {
    createPayload = route.request().postDataJSON() as Record<string, unknown>
    await route.fulfill({ status: 201, json: { id: 22, device_id: 1, ...createPayload, sort_order: 0, created_at: now, updated_at: now } })
  })
  await page.route('**/api/devices/1', (route) => route.fulfill({ json: device }))
  await page.route('**/api/devices**', (route) => {
    if (new URL(route.request().url()).pathname !== '/api/devices') return route.fallback()
    return route.fulfill({ json: { items: [device], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })

  await page.goto('/devices/1')
  await page.getByLabel('Label', { exact: true }).fill('Reverse proxy')
  await page.getByLabel('Connection URL').fill('https://lanlens.example.com')
  await page.getByRole('button', { name: 'Add', exact: true }).click()

  await expect.poll(() => createPayload).toMatchObject({ label: 'Reverse proxy', url: 'https://lanlens.example.com', protocol: 'https' })
  await expect(page.getByRole('link', { name: 'Reverse proxy', exact: true })).toBeVisible()
})

test('Scan Now waits for discovery and automatic port scanning before refreshing connections', async ({ page }) => {
  let statusRequests = 0
  let scanStarted = false
  let deviceRequests = 0
  const device = { ...baseDevice, latest_scan: null }

  await mockShell(page)
  await page.route('**/api/segments', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/bulk-port-scan/status', (route) => route.fulfill({
    json: { job_id: null, status: 'idle', total: 0, completed: 0, succeeded: 0, failed: 0, skipped: 0, cancel_requested: false, started_at: null, finished_at: null },
  }))
  await page.route('**/api/scan/start', async (route) => {
    scanStarted = true
    await route.fulfill({ json: { message: 'Network discovery and port scan started', success: true } })
  })
  await page.route('**/api/scan/status', async (route) => {
    statusRequests += 1
    const running = statusRequests === 1
    await route.fulfill({ json: {
      is_running: running,
      last_scan: { id: 1, started_at: now, finished_at: running ? null : now, scan_type: 'manual', devices_found: 1, devices_new: 0, devices_offline: 0, status: running ? 'running' : 'done', error_message: null },
      current_stats: { total: 1, online: 1, offline: 0, new: 0, archived: 0, unread_notifications: 0 },
    } })
  })
  await page.route('**/api/devices**', (route) => {
    if (new URL(route.request().url()).pathname !== '/api/devices') return route.fallback()
    deviceRequests += 1
    const latest = deviceRequests > 1
      ? { id: 10, scanned_at: now, open_ports: [{ port: 443, protocol: 'tcp', service: 'https', state: 'open' }], ssh_available: false, rdp_available: false, http_available: false, https_available: true }
      : null
    return route.fulfill({ json: { items: [{ ...device, latest_scan: latest }], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Scan Now' }).evaluate((button: HTMLButtonElement) => button.click())

  await expect.poll(() => scanStarted).toBe(true)
  await expect(page.getByText('Network discovery started; port scanning will follow automatically')).toBeVisible()
  await expect(page.getByText('Scan complete, 1 devices found and connections updated')).toBeVisible({ timeout: 7000 })
  await expect(page.getByRole('link', { name: 'HTTPS' })).toBeVisible()
  expect(statusRequests).toBeGreaterThanOrEqual(2)
})
