import { expect, test, type Page } from '@playwright/test'

const dashboard = {
  id: 7,
  name: 'Production servers',
  description: 'Registered Linux servers with the production role.',
  filters: [{ field: 'purpose', operator: 'contains', value: 'Production' }],
  columns: ['location', 'responsible', 'idoit_sysid'],
  created_at: '2026-11-30T12:00:00Z',
  updated_at: '2026-11-30T12:00:00Z',
}

const preview = {
  total: 2,
  online: 2,
  offline: 0,
  registered: 2,
  columns: dashboard.columns,
  devices: [
    { id: 1, name: 'api-01', ip_address: '192.0.2.21', mac_address: '02:00:00:00:00:21', device_class: 'Server', is_online: true, is_registered: true, is_archived: false, values: { location: 'Rack A', responsible: 'Platform team', idoit_sysid: 'SYS-1001' } },
    { id: 2, name: 'worker-01', ip_address: '192.0.2.22', mac_address: '02:00:00:00:00:22', device_class: 'Server', is_online: true, is_registered: true, is_archived: false, values: { location: 'Rack B', responsible: 'Platform team', idoit_sysid: 'SYS-1002' } },
  ],
}

async function mockEditor(page: Page) {
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: { advanced_view_enabled: true, show_custom_dashboards: true } }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/dashboards/queries', route => route.fulfill({ json: [] }))
  await page.route('**/api/dashboards', route => route.fulfill({ json: [dashboard] }))
  await page.route('**/api/dashboards/7/preview**', route => route.fulfill({ json: preview }))
  await page.goto('/dashboards')
  await expect(page.getByRole('heading', { name: 'Filter builder' })).toBeVisible()
}

test('filter editor restricts operators by field type and accepts numeric lists', async ({ page }) => {
  await mockEditor(page)
  const field = page.getByLabel('Filter 1 field')
  const operator = page.getByLabel('Filter 1 operator')
  await field.selectOption('hostname')
  await operator.selectOption('contains')
  await field.selectOption('id')
  await expect(operator).toHaveValue('is')
  await expect(operator.locator('option[value="contains"]')).toHaveCount(0)
  await operator.selectOption('in')
  const value = page.getByLabel('Filter 1 value')
  await expect(value).toHaveAttribute('type', 'text')
  await value.fill('1, 2')
  let submitted: unknown
  await page.route('**/api/dashboards/preview**', async route => {
    submitted = route.request().postDataJSON()
    await route.fulfill({ json: preview })
  })
  await page.getByRole('button', { name: 'Run filter', exact: true }).click()
  await expect(page.getByText('api-01')).toBeVisible()
  expect(submitted).toEqual([{ field: 'id', operator: 'in', value: '1, 2' }])
  await field.selectOption('last_seen')
  await expect(operator).toHaveValue('is')
  await expect(operator.locator('option[value="in"]')).toHaveCount(0)
  await expect(value).toHaveAttribute('type', 'datetime-local')
  await field.selectOption('is_online')
  await expect(operator.locator('option')).toHaveCount(2)
})

test('date filters preserve the entered local time as UTC on the wire', async ({ page }) => {
  await mockEditor(page)
  await page.getByLabel('Filter 1 field').selectOption('last_seen')
  await page.getByLabel('Filter 1 operator').selectOption('gte')
  await page.getByLabel('Filter 1 value').fill('2026-11-30T14:30')
  const expected = await page.evaluate(() => new Date('2026-11-30T14:30').toISOString())
  let submitted: Array<{ value: string }> = []
  await page.route('**/api/dashboards/preview**', async route => {
    submitted = route.request().postDataJSON()
    await route.fulfill({ json: preview })
  })
  await page.getByRole('button', { name: 'Run filter', exact: true }).click()
  await expect(page.getByText('api-01')).toBeVisible()
  expect(submitted[0].value).toBe(expected)
})

test('invalid previews clear old results and show validation details', async ({ page }) => {
  await mockEditor(page)
  await page.getByRole('button', { name: 'Production servers' }).click()
  await expect(page.getByText('api-01')).toBeVisible()
  await page.route('**/api/dashboards/preview**', route => route.fulfill({ status: 422, json: { detail: [{ msg: 'Value must be an integer' }] } }))
  await page.getByRole('button', { name: 'Run filter', exact: true }).click()
  await expect(page.getByText('Value must be an integer')).toBeVisible()
  await expect(page.getByText('api-01')).toHaveCount(0)
})

test('clearing a description persists null and columns stop at the API limit', async ({ page }) => {
  await mockEditor(page)
  await page.getByRole('button', { name: 'Production servers' }).click()
  await page.getByPlaceholder('Optional context').fill('')
  let submitted: { description?: string | null; columns?: string[] } = {}
  await page.route('**/api/dashboards/7', async route => {
    submitted = route.request().postDataJSON()
    await route.fulfill({ json: { ...dashboard, ...submitted } })
  })
  await page.route('**/api/dashboards/preview**', route => route.fulfill({ json: preview }))
  const checkboxes = page.getByRole('checkbox')
  for (const checkbox of await checkboxes.all()) {
    if (!(await checkbox.isChecked()) && await checkbox.isEnabled()) await checkbox.check()
  }
  await expect(page.locator('input[type="checkbox"]:checked')).toHaveCount(20)
  await expect(page.locator('input[type="checkbox"]:not(:checked):not(:disabled)')).toHaveCount(0)
  await page.getByRole('button', { name: 'Save dashboard', exact: true }).click()
  await expect(page.getByText('Dashboard updated')).toBeVisible()
  expect(submitted.description).toBeNull()
  expect(submitted.columns).toHaveLength(20)
})

test('custom dashboards present saved operational views without leaking private data', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 980 })
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: { advanced_view_enabled: true, show_custom_dashboards: true, show_services_nav: false, show_applications_nav: false, show_dhcp_monitor_nav: false, show_network_topology_nav: false, show_build_info: false, app_version: '1.7.0', build_code: '20261130.0014' } }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/dashboards/queries', route => route.fulfill({ json: [{ id: 3, name: 'Production', filters: dashboard.filters, created_at: dashboard.created_at, updated_at: dashboard.updated_at }] }))
  await page.route('**/api/dashboards/7/preview**', route => route.fulfill({ json: preview }))
  await page.route('**/api/dashboards', route => route.fulfill({ json: [dashboard] }))

  await page.goto('/dashboards')
  await expect(page.getByRole('heading', { name: 'Custom dashboards' })).toBeVisible()
  await page.getByRole('button', { name: 'Production servers' }).click()
  await expect(page.getByRole('heading', { name: 'Filtered devices' })).toBeVisible()
  await expect(page.getByText('api-01')).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('custom-dashboards.png'), fullPage: true })
})

test('application catalog filters use explicit states and display mixed counts', async ({ page }) => {
  await mockEditor(page)
  await page.getByLabel('Filter 1 field').selectOption('application')
  await page.getByLabel('Filter 1 operator').selectOption('contains')
  await page.getByLabel('Filter 1 value').fill('Example Tool')
  await page.getByRole('button', { name: '+ Add filter', exact: true }).click()
  await page.getByLabel('Filter 2 field').selectOption('application_idoit_catalog')
  const operator = page.getByLabel('Filter 2 operator')
  await expect(operator.locator('option')).toHaveCount(3)
  await expect(operator.locator('option[value="contains"]')).toHaveCount(0)
  await operator.selectOption('in')
  await page.getByLabel('Filter 2 value').selectOption(['missing', 'unknown'])
  await page.getByRole('checkbox', { name: 'Installed application: i-doit catalog', exact: true }).check()
  let submitted: unknown
  await page.route('**/api/dashboards/preview**', route => {
    submitted = route.request().postDataJSON()
    return route.fulfill({ json: { ...preview, columns: ['application_idoit_catalog'], devices: [{ ...preview.devices[0], values: { application_idoit_catalog: { present: 3, missing: 2, ambiguous: 0, unknown: 1 } } }] } })
  })
  await page.getByRole('button', { name: 'Run filter', exact: true }).click()
  await expect(page.getByText('api-01', { exact: true })).toBeVisible()
  expect(submitted).toEqual([{ field: 'application', operator: 'contains', value: 'Example Tool' }, { field: 'application_idoit_catalog', operator: 'in', value: ['missing', 'unknown'] }])
  const result = page.getByRole('row').filter({ hasText: 'api-01' })
  await expect(result.getByText('Missing', { exact: true })).toBeVisible()
  await expect(result.getByText('Unknown', { exact: true })).toBeVisible()
  await expect(result.getByText('Present', { exact: true })).toBeVisible()
  await operator.selectOption('is')
  await expect(page.getByLabel('Filter 2 value')).toHaveValue('missing')
})
