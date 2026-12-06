import { expect, test, type Page } from '@playwright/test'

const created = '2026-12-01T08:00:00Z'
const baseSettings = {
  advanced_view_enabled: false, rest_api_enabled: true,
  show_cmdb_integrations: false, show_services_nav: false, show_applications_nav: false,
  show_dhcp_monitor_nav: false, show_network_topology_nav: false, show_plugin_api: false,
  show_passive_discovery: false, show_mdns_discovery: false, show_ssdp_discovery: false,
  show_tls_checks: false, show_ping_history: false, show_build_info: false, show_debug_tools: false,
  show_vsphere: false, show_custom_dashboards: false, show_os_inference: false, debug_log_level: 'warning',
  server_url: '', https_enabled: false, https_configured: false, https_port: 443,
  https_redirect_http: false, app_version: '1.7.0', build_code: 'test',
}
const exampleToken = {
  id: 1, name: 'n8n inventory', token_prefix: 'example', scopes: ['inventory:read'],
  created_at: created, expires_at: '2027-03-01T08:00:00Z', last_used_at: null, revoked_at: null as string | null,
}

async function mockSettings(page: Page, initial: Partial<typeof baseSettings> = {}) {
  let settings = { ...baseSettings, ...initial }
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: settings }))
  await page.route('**/api/settings/ui', route => {
    settings = { ...settings, ...route.request().postDataJSON() }
    return route.fulfill({ json: { message: 'UI settings updated' } })
  })
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/settings/update/check', route => route.fulfill({ json: { update_available: false } }))
  await page.route('**/api/scan-nodes', route => route.fulfill({ json: [] }))
  await page.route('**/api/snmp/**', route => route.fulfill({ json: [] }))
  await page.route('**/api/api-tokens', route => route.fulfill({ json: { enabled: settings.rest_api_enabled, legacy_configured: false, legacy_read_only: true, tokens: [] } }))
  return () => settings
}

test('API tokens default to read-only, reveal once and can be revoked', async ({ page }) => {
  await mockSettings(page)
  const secret = 'example-token-only-never-a-real-credential'
  let tokens: typeof exampleToken[] = []
  let body: Record<string, unknown> = {}
  await page.route('**/api/api-tokens', route => {
    if (route.request().method() === 'POST') {
      body = route.request().postDataJSON()
      tokens = [exampleToken]
      return route.fulfill({ status: 201, json: { ...exampleToken, token: secret } })
    }
    return route.fulfill({ json: { enabled: true, legacy_configured: false, legacy_read_only: true, tokens } })
  })
  await page.route('**/api/api-tokens/1', route => {
    expect(route.request().method()).toBe('DELETE')
    tokens = [{ ...exampleToken, revoked_at: created }]
    return route.fulfill({ json: tokens[0] })
  })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: API & integrations' }).click()
  await expect(page.getByText('API access enabled', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Read inventory', { exact: true })).toBeChecked()
  await expect(page.getByLabel('Allow starting scans', { exact: true })).not.toBeChecked()
  await page.getByLabel('Token name', { exact: true }).fill('n8n inventory')
  await page.getByRole('button', { name: 'Create token', exact: true }).click()
  await expect(page.getByLabel('New token', { exact: true })).toHaveValue(secret)
  expect(body).toEqual({ name: 'n8n inventory', scopes: ['inventory:read'], expires_in_days: 90 })
  const stored = await page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]))
  expect(stored).not.toContain(secret)
  await page.getByRole('button', { name: 'I have saved the token', exact: true }).click()
  await expect(page.getByLabel('New token', { exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Settings area: System' }).click()
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: API & integrations' }).click()
  await expect(page.getByLabel('New token', { exact: true })).toHaveCount(0)
  await expect(page.getByText('Never used', { exact: true })).toBeVisible()
  page.once('dialog', dialog => dialog.accept())
  await page.getByRole('button', { name: 'Revoke n8n inventory', exact: true }).click()
  await expect(page.getByText('Revoked', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Revoke n8n inventory', exact: true })).toBeDisabled()
  await expect(page.getByRole('link', { name: 'OpenAPI schema', exact: true })).toHaveAttribute('href', '/api/openapi.json')
})

test('feature saving enables token creation and scan permission remains explicit', async ({ page }) => {
  const settings = await mockSettings(page, { rest_api_enabled: false, advanced_view_enabled: true })
  let createdBody: Record<string, unknown> = {}
  await page.route('**/api/api-tokens', route => {
    if (route.request().method() === 'POST') {
      createdBody = route.request().postDataJSON()
      return route.fulfill({ status: 201, json: { ...exampleToken, ...createdBody, token: 'another-example-only', expires_at: null } })
    }
    return route.fulfill({ json: { enabled: settings().rest_api_enabled, legacy_configured: false, legacy_read_only: true, tokens: [] } })
  })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: API & integrations' }).click()
  await expect(page.getByText('API access disabled', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Create token', exact: true })).toBeDisabled()
  await page.getByRole('button', { name: 'Manage features', exact: true }).click()
  await page.getByRole('switch', { name: /^REST API access/ }).click()
  await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
  await expect(page.getByText('UI settings saved', { exact: true })).toBeVisible()
  expect(settings().rest_api_enabled).toBe(true)
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: API & integrations' }).click()
  await expect(page.getByText('API access enabled', { exact: true })).toBeVisible()
  await page.getByLabel('Token name', { exact: true }).fill('n8n scan job')
  await page.getByLabel('Allow starting scans', { exact: true }).check()
  await page.getByRole('combobox', { name: 'Expires after', exact: true }).selectOption('none')
  await page.getByRole('button', { name: 'Create token', exact: true }).click()
  await expect(page.getByLabel('New token', { exact: true })).toHaveValue('another-example-only')
  expect(createdBody).toEqual({ name: 'n8n scan job', scopes: ['inventory:read', 'scans:trigger'], expires_in_days: null })
})

test('turning off Advanced View does not silently disable REST API access', async ({ page }) => {
  const settings = await mockSettings(page, { advanced_view_enabled: true, rest_api_enabled: true })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: System' }).click()
  await page.getByRole('button', { name: 'Settings section: Features & advanced' }).click()
  await page.getByRole('switch', { name: /^Enable advanced view/ }).click()
  await expect(page.getByRole('switch', { name: /^REST API access/ })).toHaveAttribute('aria-checked', 'true')
  await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
  await expect(page.getByText('UI settings saved', { exact: true })).toBeVisible()
  expect(settings().advanced_view_enabled).toBe(false)
  expect(settings().rest_api_enabled).toBe(true)
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await expect(page.getByRole('button', { name: 'Settings section: API & integrations' })).toBeVisible()
})
