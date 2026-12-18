import { expect, test, type Page } from '@playwright/test'

const baseSettings = {
  advanced_view_enabled: false, rest_api_enabled: false,
  user_management_enabled: false, ldap_enabled: false, entra_enabled: false,
  show_cmdb_integrations: false, show_services_nav: false, show_applications_nav: false,
  show_dhcp_monitor_nav: false, show_network_topology_nav: false, show_plugin_api: false,
  show_passive_discovery: false, show_mdns_discovery: false, show_ssdp_discovery: false,
  show_tls_checks: false, show_ping_history: false, show_build_info: false, show_debug_tools: false,
  show_vsphere: false, show_custom_dashboards: false, show_os_inference: false, debug_log_level: 'warning',
  server_url: '', https_enabled: false, https_configured: false, https_port: 443,
  https_redirect_http: false, app_version: '1.7.0', build_code: 'test',
}
const admin = {
  id: 1, username: 'admin', display_name: null, email: null, role: 'admin', is_active: true, auth_source: 'local',
  force_password_change: false, created_at: '2026-12-01T08:00:00Z', updated_at: null, last_login: null, deactivated_at: null,
}

async function mockSettings(page: Page) {
  let settings = { ...baseSettings }
  await page.route('**/api/auth/me', route => route.fulfill({ json: { ...admin, last_login: null } }))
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
  await page.route('**/api/auth-providers/audit**', route => route.fulfill({ json: [] }))
  return () => settings
}

test('administrators enable user management and create a viewer', async ({ page }) => {
  const settings = await mockSettings(page)
  let users = [admin]
  let createdBody: Record<string, unknown> = {}
  await page.route('**/api/users', route => {
    if (route.request().method() === 'POST') {
      createdBody = route.request().postDataJSON()
      const created = { ...admin, id: 2, username: String(createdBody.username), role: 'viewer', force_password_change: true }
      users = [...users, created]
      return route.fulfill({ status: 201, json: created })
    }
    return route.fulfill({ json: users })
  })

  await page.goto('/settings')
  await expect(page.getByRole('button', { name: 'Settings section: Users & sign-in' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Settings section: Features & advanced' }).click()
  await page.getByRole('switch', { name: /^User management/ }).click()
  await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
  await expect.poll(() => settings().user_management_enabled).toBe(true)

  await page.getByRole('button', { name: 'Settings section: Users & sign-in' }).click()
  await expect(page.getByText('Access audit log', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Add user', exact: true }).first().click()
  await page.getByLabel('Username', { exact: true }).fill('viewer1')
  await page.getByLabel('Initial password', { exact: true }).fill('viewer-password')
  await page.locator('form').getByRole('button', { name: 'Add user', exact: true }).click()
  await expect(page.getByText('viewer1', { exact: true })).toBeVisible()
  expect(createdBody).toMatchObject({ username: 'viewer1', password: 'viewer-password', role: 'viewer', force_password_change: true })
})

test('login offers Microsoft sign-in only when Entra ID is active and explains SSO errors', async ({ page }) => {
  await page.route('**/api/auth/me', route => route.fulfill({ status: 401, json: { detail: 'Not authenticated' } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  let providers = { local: true, ldap: false, entra: false }
  await page.route('**/api/auth/providers', route => route.fulfill({ json: providers }))

  await page.goto('/login')
  await expect(page.getByRole('button', { name: 'Sign In', exact: false })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Sign in with Microsoft' })).toHaveCount(0)

  providers = { local: true, ldap: true, entra: true }
  await page.goto('/login?sso_error=no_role')
  await expect(page.getByRole('link', { name: 'Sign in with Microsoft' })).toHaveAttribute('href', '/api/auth/entra/start')
  await expect(page.getByText('Directory accounts sign in with their directory username and password.')).toBeVisible()
  await expect(page.getByText('Your account is not assigned to a LanLens role.')).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
})
