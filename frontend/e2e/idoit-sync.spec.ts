import { expect, test, type Page } from '@playwright/test'

const now = '2026-11-30T12:00:00Z'
const settings = {
  advanced_view_enabled: true, show_cmdb_integrations: true, show_vsphere: false,
  show_services_nav: false, show_ping_history: false, show_tls_checks: false,
  show_scan_nodes: false, show_snmp: false, show_debug_tools: false,
  cmdb_id_prefix: 'LL', cmdb_id_digits: 5, app_version: '1.7.0',
}
const config = {
  idoit_enabled: true, idoit_base_url: 'https://idoit.example.test', idoit_jsonrpc_path: '/src/jsonrpc.php',
  idoit_portal_url: '', idoit_api_key_configured: true, idoit_basic_username: '',
  idoit_basic_password_configured: false, idoit_timeout_seconds: 15, idoit_verify_tls: true,
  idoit_default_object_type: 'C__OBJTYPE__CLIENT', idoit_auto_sync_enabled: false,
  idoit_sync_scope: 'all', idoit_create_policy: 'match_only', idoit_sync_interval_minutes: 60,
  idoit_offline_retire_days: 7, idoit_sync_status_field: '', idoit_mapping_json: '{}',
  idoit_mapping_raw: '{}', mapping_errors: [],
}

async function setup(page: Page, job: Record<string, unknown>, deviceOverrides: Record<string, unknown> = {}, language = 'en') {
  await page.addInitScript(lang => localStorage.setItem('lanlens.language', lang), language)
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    if (!path.startsWith('/api/')) return route.fallback()
    let json: unknown = []
    if (path === '/api/auth/me') json = { username: 'admin', force_password_change: false }
    if (path === '/api/settings') json = settings
    if (path === '/api/notifications/unread-count') json = { count: 0 }
    if (path === '/api/settings/update/check') json = { update_available: false }
    if (path === '/api/idoit/config') json = config
    if (path === '/api/devices') json = { items: [], total: 0, online: 0, offline: 0, unregistered: 0, archived: 0 }
    if (path === '/api/dns-names/config') json = { dns_names_enabled: false, enabled: false, zones: [] }
    if (path === '/api/devices/1') json = {
      id: 1, mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.1', hostname: 'demo-device',
      label: 'Demo device', device_class: 'Workstation', is_registered: true, is_online: true,
      first_seen: now, last_seen: now, latest_scan: null, services: [], manual_connect_entries: [],
      idoit_enabled: true, idoit_sync_enabled: true, idoit_sync_status: 'never_synced', vsphere_inventory: [],
      ...deviceOverrides,
    }
    if (path === '/api/devices/1/deep-scan/config') json = { device_id: 1, enabled: false, credential_id: null, auto_scan_enabled: false }
    if (path === '/api/devices/1/deep-scan/agent-status') json = null
    if (path === '/api/idoit/devices/1/sync' || path === '/api/idoit/sync-all') {
      return route.fulfill({ status: 202, json: { job_id: 'test-job', status: 'queued' } })
    }
    if (path === '/api/idoit/sync-jobs/test-job') json = { job_id: 'test-job', ...job }
    return route.fulfill({ json })
  })
}

test('i-doit settings keep HTTPS mandatory and make the TLS exception explicit', async ({ page }) => {
  await setup(page, {})
  const requests: Record<string, unknown>[] = []
  await page.route('**/api/idoit/config', route => {
    if (route.request().method() === 'PUT') requests.push(route.request().postDataJSON())
    return route.fulfill({ json: config })
  })
  await page.route('**/api/idoit/test-connection', route => {
    requests.push(route.request().postDataJSON())
    return route.fulfill({ json: { ok: true } })
  })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: CMDB' }).click()
  await expect(page.getByText('HTTPS with a valid certificate is required. Trust the issuing CA in the LanLens container.')).toBeVisible()
  const tlsException = page.getByRole('checkbox', { name: /Skip TLS certificate verification/ })
  await expect(tlsException).not.toBeChecked()
  await page.getByRole('button', { name: 'Test connection', exact: true }).click()
  await expect.poll(() => requests.length).toBe(1)
  const integration = page.getByRole('heading', { name: 'i-doit Integration', exact: true }).locator('..')
  await integration.getByRole('button', { name: 'Save Changes', exact: true }).click()
  await expect.poll(() => requests.length).toBe(2)
  for (const payload of requests) {
    expect(payload.idoit_base_url).toBe('https://idoit.example.test')
    expect(payload.idoit_verify_tls).toBe(true)
    expect(payload).not.toHaveProperty('idoit_allow_insecure_http')
    expect(payload).not.toHaveProperty('idoit_skip_tls_verification')
  }
})

test('bulk sync conditions must be nonempty and saved before running', async ({ page }) => {
  await setup(page, {})
  let saved: Record<string, unknown> = { ...config }
  let tested: Record<string, unknown> | undefined
  await page.route('**/api/idoit/config', route => {
    if (route.request().method() === 'PUT') saved = { ...saved, ...route.request().postDataJSON() }
    return route.fulfill({ json: saved })
  })
  await page.route('**/api/idoit/test-connection', route => {
    tested = route.request().postDataJSON()
    return route.fulfill({ json: { ok: true } })
  })

  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: CMDB' }).click()
  const integration = page.getByRole('heading', { name: 'i-doit Integration', exact: true }).locator('..')
  const save = integration.getByRole('button', { name: 'Save Changes', exact: true })
  const sync = integration.getByRole('button', { name: 'Sync all now', exact: true })
  const scope = integration.getByRole('combobox', { name: 'Device sync policy' })
  const match = integration.getByRole('combobox', { name: 'Match conditions' })
  const sysid = integration.getByRole('checkbox', { name: 'Known i-doit SYSID' })
  const agent = integration.getByRole('checkbox', { name: 'LanLens agent installed' })

  await expect(scope).toHaveValue('all')
  await scope.selectOption('custom')
  await expect(save).toBeDisabled()
  await expect(sync).toBeDisabled()
  await expect(integration.getByText('Select at least one condition.')).toBeVisible()
  await sysid.check()
  await agent.check()
  await expect(match).toHaveValue('all')
  await expect(sync).toBeDisabled()
  const expected = { idoit_sync_scope: 'custom', idoit_sync_match: 'all', idoit_sync_conditions: ['agent_installed', 'known_sysid'] }
  await integration.getByRole('button', { name: 'Test connection', exact: true }).click()
  await expect.poll(() => tested).toMatchObject(expected)
  await save.click()
  await expect(sync).toBeEnabled()
  expect(saved).toMatchObject(expected)
  await expect(sysid).toBeChecked()
  await expect(agent).toBeChecked()

  await match.selectOption('any')
  await integration.getByRole('checkbox', { name: 'Sync enabled on the device' }).check()
  await sysid.uncheck()
  await expect(sync).toBeDisabled()
  await save.click()
  await expect(sync).toBeEnabled()
  expect(saved).toMatchObject({ idoit_sync_match: 'any', idoit_sync_conditions: ['agent_installed', 'manual'] })
})

for (const [name, job, message] of [
  ['unchanged device', { status: 'completed', result: { status: 'synced', action: 'unchanged', upstream_write_performed: false } }, 'Already up to date. No changes were sent to i-doit.'],
  ['mapping error', { status: 'failed', error: { message: 'Invalid target field' }, result: { status: 'mapping_error' } }, 'Invalid target field'],
  ['legacy completed mapping error', { status: 'completed', result: { status: 'mapping_error', errors: ['Invalid target field'] } }, 'Invalid target field'],
  ['missing match', { status: 'partial', result: { status: 'match_required', skipped: true, skip_reason: 'match_required' } }, 'No matching i-doit object was found. No data was synchronized.'],
  ['category warning', { status: 'partial', result: { status: 'synced_with_warnings', upstream_write_performed: true } }, 'i-doit sync completed with warnings. See the sync logs for details.'],
] as const) {
  test(`single i-doit sync reports ${name} without a success notification`, async ({ page }) => {
    await setup(page, job)
    await page.goto('/devices/1')
    await page.getByRole('button', { name: 'Sync now', exact: true }).click()
    await expect(page.getByRole('status')).toContainText(message)
    await expect(page.getByText('i-doit sync completed', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Sync now', exact: true })).toBeEnabled()
  })
}

for (const [status, tone, label, hint] of [
  ['skipped', 'muted', 'Skipped', 'This device is excluded from automatic synchronization'],
  ['match_required', 'muted', 'No matching object', 'No matching i-doit object is linked'],
  ['synced_with_warnings', 'warning', 'Synchronized with notes', 'Synchronization completed with notes'],
  ['mapping_error', 'danger', 'Check configuration', 'The configured mapping prevented synchronization'],
  ['error', 'danger', 'Synchronization failed', 'The last synchronization failed'],
  ['validated_pending_sync', 'primary', 'Preview ready', 'The mapping was checked without writing to i-doit'],
] as const) {
  test(`device i-doit ${status} has an appropriate label and collapsible details`, async ({ page }) => {
    await setup(page, {}, {
      idoit_sync_status: status,
      idoit_sync_enabled: status !== 'skipped',
      idoit_last_error: 'Technical diagnostic from the last attempt',
    })
    await page.goto('/devices/1')
    const statusPanel = page.getByTestId('idoit-sync-status')
    await expect(statusPanel).toHaveAttribute('data-tone', tone)
    await expect(page.getByText(label, { exact: true })).toBeVisible()
    await expect(statusPanel).toContainText(hint)
    const detail = statusPanel.locator('details')
    await expect(detail).not.toHaveAttribute('open', '')
    await expect(statusPanel.getByText('Technical diagnostic from the last attempt', { exact: true })).toBeHidden()
    if (tone !== 'danger') {
      await expect(statusPanel).not.toHaveClass(/text-danger/)
      await expect(statusPanel.locator('.text-danger')).toHaveCount(0)
    }
    await detail.locator('summary').click()
    await expect(statusPanel.getByText('Technical diagnostic from the last attempt', { exact: true })).toBeVisible()
  })
}

test('single i-doit sync confirms an actual successful result', async ({ page }) => {
  await setup(page, { status: 'completed', result: { status: 'synced', upstream_write_performed: true } })
  await page.goto('/devices/1')
  await page.getByRole('button', { name: 'Sync now', exact: true }).click()
  await expect(page.getByRole('status')).toHaveText('i-doit sync completed')
})

for (const [name, job, message] of [
  ['complete failure', { status: 'failed', result: { total: 2, success: 0, failure: 2, skipped: 0, results: [] }, error: { message: 'i-doit sync failed: 2 failed, 0 skipped' } }, 'i-doit sync failed: 2 failed, 0 skipped'],
  ['legacy complete failure', { status: 'completed', result: { total: 2, success: 0, failure: 2, skipped: 0, results: [] } }, 'i-doit sync failed: 2 failed, 0 skipped'],
  ['partial success', { status: 'partial', result: { total: 2, success: 1, failure: 1, skipped: 0, warnings: 0, results: [] } }, 'i-doit sync completed with issues: 1 synchronized (0 with warnings), 1 failed, 0 skipped'],
  ['category warnings', { status: 'partial', result: { total: 1, success: 1, failure: 0, skipped: 0, warnings: 1, results: [] } }, 'i-doit sync completed with issues: 1 synchronized (1 with warnings), 0 failed, 0 skipped'],
  ['policy skips', { status: 'partial', result: { total: 2, success: 0, failure: 0, skipped: 2, warnings: 0, results: [] } }, 'i-doit sync finished: 0 synchronized, 2 skipped. See the sync logs for reasons.'],
  ['empty selection', { status: 'completed', result: { total: 0, success: 0, failure: 0, skipped: 0, results: [] } }, 'No devices match the synchronization policy.'],
] as const) {
  test(`bulk i-doit sync reports ${name} honestly`, async ({ page }) => {
    await setup(page, job)
    await page.goto('/settings')
    await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
    await page.getByRole('button', { name: 'Settings section: CMDB' }).click()
    await page.getByRole('button', { name: 'Sync all now', exact: true }).click()
    await expect(page.getByRole('status')).toContainText(message)
    await expect(page.getByRole('button', { name: 'Sync all now', exact: true })).toBeEnabled()
  })
}

test('German device sync notes fit a mobile screen and retain readable diagnostics', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await setup(page, {}, {
    idoit_sync_status: 'synced_with_warnings',
    idoit_last_error: 'C__CATG__OPERATING_SYSTEM: no unique Operating System object match',
  }, 'de')
  await page.goto('/devices/1')
  const statusPanel = page.getByTestId('idoit-sync-status')
  await expect(page.getByText('Mit Hinweisen synchronisiert', { exact: true })).toBeVisible()
  await expect(statusPanel).toHaveAttribute('data-tone', 'warning')
  const card = statusPanel.locator('..')
  await card.scrollIntoViewIfNeeded()
  await expect(card).toBeVisible()
  const box = await card.boundingBox()
  expect(box?.x).toBeGreaterThanOrEqual(0)
  expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(390)
  await card.screenshot({ path: testInfo.outputPath('idoit-notes-mobile-de.png') })
  await statusPanel.locator('summary').click()
  await expect(statusPanel.getByText('C__CATG__OPERATING_SYSTEM: no unique Operating System object match')).toBeVisible()
})

test('duplicate certificates are listed first and archived only after confirmation', async ({ page }) => {
  await setup(page, {})
  const copies = (object_id: number, name: string, ids: number[]) => ({ object_id, device_id: object_id, device_name: name,
    common_name: `${name}.example.test`, expire_date: '2027-07-01', keep_entry_id: 1, copy_entry_ids: ids })
  const base = { total: 3, success: 3, failure: 0, skipped: 0, copies: 0, unclear: 0, archived: 0, changed: 0, results: [], errors: [] }
  const archived: unknown[] = []
  let searches = 0
  await page.route('**/api/idoit/certificate-copies/**', route => {
    const search = route.request().url().endsWith('/search')
    if (search) searches += 1
    else archived.push(route.request().postDataJSON())
    return route.fulfill({ status: 202, json: { job_id: search ? `search-${searches}` : 'archive', status: 'queued' } })
  })
  await page.route('**/api/idoit/sync-jobs/**', route => {
    const job = new URL(route.request().url()).pathname.split('/').pop()
    const result = job === 'search-1'
      ? { ...base, copies: 5, unclear: 2, results: [copies(11, 'web-01', [2, 3, 4]), copies(12, 'web-02', [7, 8])] }
      : job === 'archive' ? { ...base, total: 1, archived: 2, changed: 1 } : base
    return route.fulfill({ json: { job_id: job, status: 'completed', result } })
  })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Settings area: Inventory tools' }).click()
  await page.getByRole('button', { name: 'Settings section: CMDB' }).click()
  await page.getByRole('button', { name: 'Search for duplicates' }).click()
  const table = page.getByTestId('certificate-copies')
  await expect(table.getByRole('row')).toHaveCount(3)
  await expect(page.getByText('Copies found: 5.')).toBeVisible()
  await expect(page.getByText('Entries without an expiration date: 2.')).toBeVisible()
  await table.getByRole('checkbox', { name: 'Select web-02.example.test on web-02' }).uncheck()
  await page.getByRole('button', { name: 'Archive copies (3)' }).click()
  const dialog = page.getByRole('dialog', { name: 'Archive copies in i-doit?' })
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  expect(archived).toEqual([])
  await page.getByRole('button', { name: 'Archive copies (3)' }).click()
  await dialog.getByRole('button', { name: 'Archive copies (3)' }).click()
  await expect(page.getByText('Archived copies: 2')).toBeVisible()
  await expect(page.getByText('Skipped because the entry has changed since the search: 1')).toBeVisible()
  await expect(page.getByText('No duplicate certificates found')).toBeVisible()
  expect(archived).toEqual([{ objects: [{ object_id: 11, entry_ids: [2, 3, 4] }] }])
  expect(searches).toBe(2)
})
