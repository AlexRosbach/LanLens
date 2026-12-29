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

async function mockSettings(page: Page, initial: Partial<typeof baseSettings> = {}) {
  let settings = { ...baseSettings, ...initial }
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

for (const outcome of ['ok', 'failed'] as const) {
  test(`an active Entra mapping needs its own sign-in test before saving (${outcome})`, async ({ page }) => {
    await mockSettings(page, { entra_enabled: true })
    const config = {
      enabled: true, tenant_id: 'example.onmicrosoft.com', client_id: '11111111-2222-4333-8444-555555555555',
      redirect_uri: 'https://lanlens.example.test/api/auth/entra/callback',
      role_mappings: [{ group: 'LanLens.Readers', role: 'viewer' }], default_role: '',
    }
    const changed = { ...config, role_mappings: [{ group: 'LanLens.Operators', role: 'operator' }] }
    const lastTest = {
      ok: true, current: true, tested_at: '2026-12-01T10:00:00Z', tested_user: 'tester@example.test',
      mapped_role: 'viewer', message: null,
    }
    const active = { ...config, client_secret_configured: true, active: true, callback_path: '/api/auth/entra/callback', last_test: lastTest }
    const draft = {
      ...changed, draft_id: 'test123', client_secret_configured: true,
      last_test: { ...lastTest, ok: outcome === 'ok', mapped_role: outcome === 'ok' ? 'operator' : null },
    }
    const drafts: unknown[] = [], starts: unknown[] = [], saves: unknown[] = []
    await page.route('**/api/auth-providers/entra', route => {
      if (route.request().method() === 'PUT') {
        saves.push(route.request().postDataJSON())
        return route.fulfill({ json: { ...active, ...changed, last_test: draft.last_test } })
      }
      // The old mapping remains active even after the redirect. Only the draft has the new role.
      return route.fulfill({ json: { ...active, draft: starts.length ? draft : null } })
    })
    await page.route('**/api/auth-providers/entra/draft', route => {
      const request = route.request()
      drafts.push({ method: request.method(), body: request.postDataJSON() })
      return route.fulfill({ json: { draft_id: draft.draft_id } })
    })
    await page.route('**/api/auth/entra/start**', route => {
      const request = route.request()
      const url = new URL(request.url())
      starts.push({ path: url.pathname, navigation: request.isNavigationRequest(), params: Object.fromEntries(url.searchParams) })
      return route.fulfill({ status: 302, headers: { location: `/settings?entra_test=${outcome}` } })
    })

    await page.goto('/settings')
    await page.getByRole('button', { name: 'Settings section: Users & sign-in' }).click()
    const group = page.getByRole('textbox', { name: 'Group object ID or app role value' })
    const role = group.locator('..').getByRole('combobox')
    const signIn = page.getByRole('button', { name: 'Test sign-in with Microsoft', exact: true })
    const save = page.getByRole('button', { name: 'Save Changes', exact: true })
    await expect(page.getByText('Sign-in active', { exact: true })).toBeVisible()
    await expect(page.getByText('Test succeeded', { exact: true })).toBeVisible()
    await expect(group).toHaveValue('LanLens.Readers')
    await expect(signIn).toBeEnabled()
    await group.fill('LanLens.Operators')
    await role.selectOption('operator')
    await expect(signIn).toBeVisible()
    await expect(signIn).toBeEnabled()
    await expect(save).toBeDisabled()
    expect(saves).toEqual([])

    await signIn.click()
    await expect.poll(() => starts).toEqual([{
      path: '/api/auth/entra/start', navigation: true, params: { mode: 'test', draft_id: 'test123' },
    }])
    expect(drafts).toEqual([{ method: 'POST', body: changed }]) // no blank client_secret or response fields
    await expect(page).toHaveURL(/\/settings$/)
    await expect(group).toHaveValue('LanLens.Operators')
    await expect(role).toHaveValue('operator')
    if (outcome === 'failed') {
      await expect(page.getByText('Test failed', { exact: true })).toBeVisible()
      await expect(save).toBeDisabled()
      await expect(signIn).toBeEnabled()
      expect(saves).toEqual([])
      return
    }

    await expect(page.getByText(/Role: operator/)).toBeVisible()
    await expect(save).toBeEnabled()
    expect(saves).toEqual([])
    await save.click()
    await expect.poll(() => saves).toEqual([{ ...changed, draft_id: 'test123' }])
  })
}
