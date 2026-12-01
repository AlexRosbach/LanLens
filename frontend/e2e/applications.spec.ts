import { expect, test } from '@playwright/test'

const now = '2026-11-25T12:00:00Z'
const settings = {
  advanced_view_enabled: true,
  show_cmdb_integrations: true,
  show_services_nav: true,
  show_applications_nav: true,
  show_dhcp_monitor_nav: false,
  show_network_topology_nav: true,
  show_plugin_api: false,
  show_passive_discovery: false,
  show_mdns_discovery: false,
  show_ssdp_discovery: false,
  show_tls_checks: true,
  show_ping_history: true,
  show_build_info: true,
  show_debug_tools: false,
  show_vsphere: true,
  debug_log_level: 'warning',
  app_version: '1.7.0',
  build_code: 'test',
  build_commit: 'test',
  build_branch: 'test',
  build_created: now,
}

test('applications inventory remains discoverable, filterable and drillable', async ({ page }, testInfo) => {
  await page.clock.install()
  await page.setViewportSize({ width: 1440, height: 980 })
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: settings }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/inventory/applications**', route => {
    const url = new URL(route.request().url())
    if (url.searchParams.get('application_id')) {
      return route.fulfill({ json: {
        products: [], devices: [], total: 1, product_count: 1, device_count: 1, installation_count: 1,
        installations: [{ device_id: 7, device_name: 'Demo Linux Server', ip_address: '192.0.2.70', version: '1.7.0', architecture: 'x64', observed_at: now, source: 'agent' }],
      } })
    }
    return route.fulfill({ json: {
      total: 1, product_count: 1, device_count: 1, installation_count: 1, devices: [], installations: [],
      products: [{ id: 'lanlens', name: 'LanLens Agent', publisher: 'LanLens', versions: ['1.7.0'], device_count: 1, installation_count: 1 }],
    } })
  })

  await page.goto('/applications')
  await expect(page.getByRole('heading', { name: 'Applications' })).toBeVisible()
  await expect(page.getByRole('button', { name: /LanLens Agent/ })).toBeVisible()
  await expect(page.getByText('1 / 1 Device')).toBeVisible()
  await page.getByRole('button', { name: /LanLens Agent/ }).click()
  await page.clock.runFor(350)
  await expect(page.getByLabel('LanLens Agent installations')).toBeVisible()
  await expect(page.getByText('Demo Linux Server', { exact: true })).toBeVisible()
  await expect(page.getByText('192.0.2.70', { exact: true })).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('applications-inventory.png'), fullPage: true })
})

test('catalog presence stays separate from device assignment and unknown remains filterable', async ({ page }) => {
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: settings }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  const products = [
    { id: 'tool', name: 'Example Tool', publisher: 'Example', versions: ['1', '2'], device_count: 2, installation_count: 2, catalog_status: 'present', catalog_object_id: '42', catalog_counts: { present: 2, missing: 0, ambiguous: 0, unknown: 0 }, sync_status: 'partial', sync_counts: { synced: 1, not_synced: 1, error: 0, unknown: 0 } },
    { id: 'unknown', name: 'Unresolved App', publisher: 'Example', versions: ['3'], device_count: 1, installation_count: 1, catalog_status: 'unknown', sync_status: 'unknown' },
  ]
  const requests: URL[] = []
  await page.route('**/api/inventory/applications**', route => {
    const url = new URL(route.request().url()); requests.push(url)
    if (url.searchParams.get('application_id')) return route.fulfill({ json: {
      devices: [], products: [], total: 2, product_count: 1, device_count: 2, installation_count: 2,
      installations: [
        { device_id: 1, device_name: 'server-01', version: '1', architecture: 'x64', observed_at: now, catalog_status: 'present', catalog_object_id: '42', sync_status: 'synced' },
        { device_id: 2, device_name: 'server-02', version: '2', architecture: 'x64', observed_at: now, catalog_status: 'present', catalog_object_id: '42', sync_status: 'not_synced' },
      ],
    } })
    const filtered = url.searchParams.get('catalog_status') === 'unknown' ? [products[1]] : products
    return route.fulfill({ json: { products: filtered, devices: [], installations: [], total: filtered.length, product_count: filtered.length, device_count: 2, installation_count: 3, idoit_configured: true } })
  })
  await page.goto('/applications')
  const row = page.getByRole('row').filter({ has: page.getByRole('button', { name: /Example Tool/ }) })
  await expect(row.getByText('Present', { exact: true })).toBeVisible()
  await expect(row.getByText('Partially assigned', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: /Example Tool/ }).click()
  const second = page.getByRole('row').filter({ hasText: 'server-02' })
  await expect(second.getByText('Present', { exact: true }).last()).toBeVisible()
  await expect(second.getByText('Not assigned', { exact: true }).last()).toBeVisible()
  await page.getByRole('combobox', { name: 'i-doit catalog', exact: true }).selectOption('unknown')
  await expect(page.getByRole('button', { name: /Example Tool/ })).toHaveCount(0)
  const unresolved = page.getByRole('row').filter({ has: page.getByRole('button', { name: /Unresolved App/ }) })
  await expect(unresolved.getByText('Unknown', { exact: true })).toHaveCount(2)
  await expect(unresolved.getByText('Missing', { exact: true })).toHaveCount(0)
  expect(requests.some(url => url.searchParams.get('catalog_status') === 'unknown' && url.searchParams.get('offset') === '0')).toBe(true)
})

test('catalog refresh is global and partial failures do not claim complete results', async ({ page }) => {
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: settings }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  let reads = 0
  await page.route('**/api/inventory/applications?**', route => {
    reads += 1
    return route.fulfill({ json: { products: [], devices: [], installations: [], total: 0, product_count: 0, device_count: 0, installation_count: 0, idoit_configured: true } })
  })
  await page.route('**/api/inventory/applications/refresh-catalog', route => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postData()).toBeNull()
    return route.fulfill({ status: 202, json: { job_id: 'catalog-job-1', status: 'queued' } })
  })
  await page.route('**/api/inventory/applications/catalog-refresh/catalog-job-1', route => route.fulfill({ json: { job_id: 'catalog-job-1', status: 'partial', checked: 1, counts: { present: 1, missing: 0, ambiguous: 0, unknown: 2 }, checked_at: now } }))
  await page.goto('/applications')
  await page.getByRole('button', { name: 'Refresh i-doit catalog' }).click()
  await expect(page.getByText('Some catalog lookups failed. Unresolved results remain unknown.')).toBeVisible()
  await expect.poll(() => reads).toBeGreaterThan(1)
})
