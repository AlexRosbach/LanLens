import { expect, test } from '@playwright/test'

test('weekly VMware setup saves the displayed default time and stable tag category mapping', async ({ page }) => {
  let config = {
    enabled: true, endpoint: 'https://vc.example.test', username: 'reader', has_password: true,
    verify_tls: true, writeback_sysid: false, sysid_field_key: null, read_sysid: false,
    custom_attribute_read_method: 'vi_json', attribute_mappings: {}, device_field_mappings: {},
    visible_fields: ['cpu_count', 'memory_size_mib', 'tags'], auto_scan_enabled: false,
    scan_interval_minutes: 60, scan_schedule_mode: 'interval', scan_schedule_days: [],
    scan_schedule_time: null, scan_schedule_timezone: 'Europe/Berlin',
    last_scan_attempt_at: null, next_scan_at: null, last_discovery_at: null,
  }
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: { advanced_view_enabled: true, show_vsphere: true, show_build_info: false } }))
  await page.route('**/api/settings/update/check', route => route.fulfill({ json: { update_available: false } }))
  await page.route('**/api/devices', route => route.fulfill({ json: { items: [], total: 0 } }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/credentials', route => route.fulfill({ json: [] }))
  await page.route('**/api/auto-scan-rules', route => route.fulfill({ json: [] }))
  await page.route('**/api/vsphere/config', async route => {
    if (route.request().method() === 'PUT') config = { ...config, ...route.request().postDataJSON() }
    await route.fulfill({ json: config })
  })
  await page.route('**/api/vsphere/custom-fields', route => route.fulfill({ json: [] }))
  await page.route('**/api/vsphere/tag-categories', route => route.fulfill({ json: [{ key: 'tag:category-1', name: 'Role', cardinality: 'MULTIPLE' }] }))
  await page.route('**/api/vsphere/inventory**', route => route.fulfill({ json: { items: [], total: 0 } }))
  await page.route('**/api/vsphere/discover/status', route => route.fulfill({ json: { status: 'idle', result: null, error: null } }))
  await page.goto('/deep-scan-settings?tab=vsphere') // address of earlier versions
  const subpages = page.getByRole('navigation', { name: 'View', exact: true })
  await subpages.getByRole('link', { name: 'Fields', exact: true }).click()
  await page.getByRole('combobox', { name: 'Add a field', exact: true }).selectOption('tag:category-1')
  await expect(page.getByRole('textbox', { name: 'Name on the device for Role', exact: true })).toHaveValue('Role')
  await page.getByRole('combobox', { name: 'LanLens field for Role', exact: true }).selectOption('purpose')
  // The draft survives switching to the connection page.
  await subpages.getByRole('link', { name: 'Connection and schedule', exact: true }).click()
  await page.getByRole('switch', { name: 'Discover automatically', exact: true }).click()
  await page.getByRole('combobox', { name: 'Schedule', exact: true }).selectOption('weekly')
  const save = page.getByRole('button', { name: 'Save Changes', exact: true })
  await expect(save).toBeDisabled() // no weekday chosen yet
  await page.getByRole('button', { name: 'Monday', exact: true }).click()
  await expect(page.getByLabel('Time (Europe/Berlin)', { exact: true })).toHaveValue('05:00')
  await expect(save).toBeEnabled()
  const request = page.waitForRequest(request => request.url().endsWith('/api/vsphere/config') && request.method() === 'PUT')
  await save.click()
  const saved = (await request).postDataJSON()
  expect(saved.scan_schedule_time).toBe('05:00')
  expect(saved.scan_schedule_days).toEqual([0])
  expect(saved.auto_scan_enabled).toBe(true)
  expect(saved.device_field_mappings['tag:category-1']).toEqual({ target: 'purpose', overwrite: false })
  expect(saved.attribute_mappings['tag:category-1']).toBe('Role')
  expect(saved).not.toHaveProperty('has_password')
  await expect(page.getByText('Settings saved', { exact: true })).toBeVisible()
})
