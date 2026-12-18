import { expect, test, type Page } from '@playwright/test'

// Only the API, not the source modules below /src/api/ of the dev server.
const API = /^https?:\/\/[^/]+\/api\//
const result = (succeeded: number, failed: number, last_error: string | null = null) => ({ succeeded, failed, last_error, last_run_at: succeeded + failed ? '2026-12-18T05:00:00' : null })
const release = { version: '1.8.0', build: 'new' }
const overview = {
  agents: {
    total: 2023, window_hours: 24, reported: 1987, failed: 6, outdated: 34, manual_updates: 1, failed_updates: 0, available: { windows: release, linux: release },
    platforms: { windows: { agents: 1412, reported: 1390, failed: 6, last_report_at: '2026-12-18T07:31:00' }, linux: { agents: 611, reported: 597, failed: 0, last_report_at: '2026-12-18T07:29:00' } },
  },
  rules: [{ rule_id: 1, devices: 12, ...result(9, 3, 'Authentication failed') }], credentials: [{ credential_id: 1, rules: 1, devices: 12, ...result(9, 3, 'Authentication failed') }, { credential_id: 2, rules: 0, devices: 0, ...result(0, 0) }],
  agentless: { devices: 12, ...result(9, 3) }, device_classes: { 'Linux Server': 12, NAS: 2, 'Windows Server': 9 }, vmware: null,
}
const credentials = [
  { id: 1, name: 'linux-dmz', credential_type: 'linux_ssh', auth_method: 'password', username: 'reader', description: 'DMZ', created_at: '', updated_at: '' },
  { id: 2, name: 'windows', credential_type: 'windows_winrm', auth_method: 'password', username: 'EXAMPLE\\reader', description: null, created_at: '', updated_at: '' },
]
const rule = { id: 1, name: 'DMZ servers', device_class: 'Linux Server', credential_id: 1, scan_profile: 'os_services', interval_minutes: 720, enabled: true, created_at: '', updated_at: '' }

async function open(page: Page, address: string, rules: unknown[] = [rule]) {
  const writes: { method: string; path: string; body: unknown }[] = []
  await page.route(API, route => {
    const request = route.request(), path = new URL(request.url()).pathname
    if (request.method() !== 'GET') {
      writes.push({ method: request.method(), path, body: request.postDataJSON() })
      if (path.endsWith('/test')) return route.fulfill({ json: { success: false, message: 'Authentication failed', latency_ms: null } })
      return route.fulfill({ json: rule })
    }
    const answers: Record<string, unknown> = {
      '/api/auth/me': { username: 'admin', force_password_change: false }, '/api/settings': { advanced_view_enabled: true, show_build_info: false, dhcp_ranges: [] },
      '/api/settings/update/check': { update_available: false }, '/api/devices': { items: [], total: 0 }, '/api/notifications/unread-count': { count: 0 },
      '/api/deep-scan/overview': overview, '/api/credentials': credentials, '/api/auto-scan-rules': rules,
    }
    return route.fulfill({ json: answers[path] ?? [] })
  })
  await page.goto(address)
  return writes
}

test('the overview names what needs attention and leads there', async ({ page }, testInfo) => {
  await open(page, '/deep-scan-settings')
  await expect(page.getByRole('heading', { name: 'Deep Scan', exact: true })).toBeVisible()
  await expect(page.getByText('6 agents could not report', { exact: true })).toBeVisible()
  await expect(page.getByText('Scans with “linux-dmz” failed on 3 devices', { exact: true })).toBeVisible()
  await expect(page.getByTestId('deep-scan-sources').getByRole('row', { name: /Agentless scan/ })).toContainText('3 failed')
  await expect(page.getByRole('link', { name: 'VMware', exact: true })).toHaveCount(0) // feature is off
  await page.screenshot({ path: testInfo.outputPath('deep-scan-overview.png'), fullPage: true })
  await expect(page.getByRole('link', { name: 'View agents', exact: true })).toHaveAttribute('href', '/deep-scan-settings?tab=agents&state=failed')
  await page.getByRole('link', { name: 'Check credentials', exact: true }).click()
  await expect(page.getByTestId('credentials').getByRole('row', { name: /linux-dmz/ })).toContainText('3 failed')
})

test('scan rules only offer what the credentials can do', async ({ page }) => {
  const writes = await open(page, '/deep-scan-settings?tab=scans')
  const row = page.getByTestId('scan-rules').getByRole('row', { name: /DMZ servers/ })
  await expect(row).toContainText('12 devices')
  await expect(row).toContainText('every 12 h')
  await row.getByRole('switch', { name: 'DMZ servers active', exact: true }).click()
  await expect.poll(() => writes.at(-1)).toEqual({ method: 'PUT', path: '/api/auto-scan-rules/1', body: { enabled: false } })

  await page.getByRole('button', { name: 'Add rule', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'New scan rule' })
  await dialog.getByLabel('Name', { exact: true }).fill('Windows servers')
  await dialog.getByRole('combobox', { name: 'Credentials', exact: true }).selectOption({ label: 'windows (WinRM, EXAMPLE\\reader)' })
  await expect(dialog.getByRole('combobox', { name: 'Which devices?', exact: true }).locator('option')).toHaveText(['All device classes', 'Windows Server', 'Windows VM', 'Windows Workstation'])
  await expect(dialog).toContainText('9 devices match.')
  await dialog.getByRole('combobox', { name: 'What should be read?', exact: true }).selectOption('windows_audit')
  await dialog.getByLabel('Every', { exact: true }).fill('2')
  await dialog.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(dialog).toHaveCount(0)
  expect(writes.at(-1)).toEqual({ method: 'POST', path: '/api/auto-scan-rules', body: { name: 'Windows servers', device_class: null, credential_id: 2, scan_profile: 'windows_audit', interval_minutes: 120, enabled: true } })
})

test('credentials are tested as stored and deleting them names the affected rules', async ({ page }) => {
  const writes = await open(page, '/deep-scan-settings?tab=scans&view=credentials')
  await page.getByRole('button', { name: 'Edit: linux-dmz', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'linux-dmz' })
  await dialog.getByLabel('Test the sign-in on', { exact: true }).fill('192.0.2.1')
  await dialog.getByRole('button', { name: 'Test', exact: true }).click()
  await expect(dialog.getByRole('status')).toContainText('Authentication failed')
  await dialog.getByLabel('User', { exact: true }).fill('other')
  await expect(dialog.getByRole('button', { name: 'Test', exact: true })).toBeDisabled()
  await expect(dialog).toContainText('Save your changes first, then test.')
  // Switching to a key needs the key itself; the stored password cannot serve as one.
  await dialog.getByRole('combobox', { name: 'Sign in with', exact: true }).selectOption('key')
  await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toBeDisabled()

  let question = ''
  page.on('dialog', async event => { question = event.message(); await event.dismiss() })
  await dialog.getByRole('button', { name: 'Delete', exact: true }).click()
  await expect.poll(() => question).toContain('DMZ servers')
  expect(writes.filter(item => item.method === 'DELETE')).toHaveLength(0)
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
})

test('the sections stay usable on a phone', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await open(page, '/deep-scan-settings?tab=scans')
  await page.getByRole('combobox', { name: 'View', exact: true }).selectOption('profiles')
  await expect(page.getByTestId('scan-profiles')).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
  await page.screenshot({ path: testInfo.outputPath('deep-scan-phone.png') })
})
