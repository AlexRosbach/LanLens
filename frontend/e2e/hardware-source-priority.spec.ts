import { expect, test, type Page } from '@playwright/test'

const now = '2026-11-26T08:00:00Z'
const vmware = {
  name: 'Demo VM', external_id: 'vm-7', kind: 'vm', match_status: 'existing',
  observed_at: now, custom_fields: [],
  fields: { cpu_count: 8, memory_size_mib: 32768, disks: [{ disk_id: '2000', label: 'Virtual disk 1', capacity_bytes: 107374182400 }] },
}
const guestFindings = [
  { key: 'computer_system', value: { Name: 'demo-vm', Model: 'VMware Virtual Platform', NumberOfLogicalProcessors: 2, TotalPhysicalMemory: 4294967296 } },
  { key: 'processor', value: { Name: 'Guest CPU model', NumberOfCores: 2, MaxClockSpeed: 2400 } },
  { key: 'physical_memory', value: [{ Capacity: 4294967296, Speed: 3200, Manufacturer: 'Memory vendor' }] },
  { key: 'disk_drives', value: [{ Model: 'Guest disk model', Size: 42949672960, SerialNumber: 'demo-disk' }] },
].map((finding, index) => ({
  id: index + 1, device_id: 1, run_id: 1, finding_type: 'hardware', source: 'lanlens_windows_agent', collection_source: 'windows_agent', observed_at: '2026-11-26T09:00:00Z', ...finding,
}))

async function openDevice(page: Page, observations: unknown[] = [vmware], findings: unknown[] = guestFindings, agentRevoked = false, agentPlatform: 'windows' | 'linux' = 'windows', agentSchedule: Record<string, unknown> = {}, tab: 'sources' | 'hardware' = 'sources') {
  await page.addInitScript(() => localStorage.setItem('lanlens.language', 'en'))
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    if (!path.startsWith('/api/')) return route.fallback()
    let json: unknown = []
    if (path === '/api/auth/me') json = { username: 'admin', force_password_change: false }
    if (path === '/api/settings') json = { advanced_view_enabled: false, show_vsphere: true, show_cmdb_integrations: false, show_services_nav: false, show_ping_history: false, show_tls_checks: false }
    if (path === '/api/notifications/unread-count') json = { count: 0 }
    if (path === '/api/devices') json = { items: [], total: 0, online: 0, offline: 0, unregistered: 0, archived: 0 }
    if (path === '/api/dns-names/config') json = { dns_names_enabled: false, enabled: false, zones: [] }
    if (path === '/api/devices/1') json = {
      id: 1, mac_address: '02:00:00:00:00:07', ip_address: '192.0.2.7', hostname: 'demo-vm',
      label: 'Demo VM', device_class: 'Server', vendor: 'VMware', is_registered: true, is_new: false,
      is_online: true, first_seen: now, last_seen: now, latest_scan: null, services: [], manual_connect_entries: [], vsphere_inventory: observations,
    }
    if (path === '/api/devices/1/deep-scan/config') json = { device_id: 1, enabled: true, credential_id: 4, scan_profile: 'hardware_only', auto_scan_enabled: false, interval_minutes: 60, last_scan_at: null }
    if (path === '/api/credentials') json = [{ id: 4, name: 'Demo WinRM', credential_type: 'windows_winrm' }]
    if (path === '/api/devices/1/deep-scan/findings') json = findings
    if (path === '/api/devices/1/deep-scan/agent-status') json = { device_id: 1, agent_id: 'fixture-registration', platform: agentPlatform, revoked: agentRevoked, last_seen_at: now, last_sequence: 2, last_run_id: 1, summary: null, report_interval_minutes: 60, schedule_mode: 'interval', schedule_days: [], schedule_time: null, ...agentSchedule }
    return route.fulfill({ json })
  })
  await page.goto(`/devices/1?tab=${tab}`)
  if (tab === 'hardware') {
    await expect(page.getByRole('button', { name: 'All', exact: true }).or(page.getByText('No data yet', { exact: true })).first()).toBeVisible()
    return page.locator('#device-hardware')
  }
  const panel = page.locator('#device-deep-scan')
  await expect(panel.getByText('Device ID: 1 · POST /api/agents/report', { exact: true })).toBeVisible()
  return panel
}

const openHardware = (page: Page, observations?: unknown[], findings?: unknown[]) => openDevice(page, observations, findings, false, 'windows', {}, 'hardware')
async function showHardware(page: Page) {
  await page.getByRole('navigation', { name: 'Device sections' }).getByRole('link', { name: 'Hardware', exact: true }).click()
  return page.locator('#device-hardware')
}

for (const platform of ['windows', 'linux'] as const) {
  test(`${platform} locally managed schedule shows actual values and prevents ineffective central changes`, async ({ page }) => {
    const panel = await openDevice(page, [], [], false, platform, {
      schedule_owner: 'local', effective_report_interval_minutes: 25, effective_schedule_mode: 'weekly',
      effective_schedule_days: [0, 4], effective_schedule_time: '10:15', schedule_timezone: 'Europe/Berlin',
    })
    const source = panel.getByTestId('agent-schedule-source')
    await expect(source).toContainText('Managed locally')
    await expect(source).toContainText('Mon, Fri · 10:15 · Europe/Berlin')
    await expect(source).toContainText(platform === 'linux' ? 'sudo lanlens-agent settings' : 'Windows tray settings')
    const schedule = panel.getByRole('group', { name: 'Central agent schedule' })
    await expect(schedule.getByRole('combobox')).toBeDisabled()
    await expect(schedule.getByRole('button', { name: 'Save schedule' })).toBeDisabled()
  })
}

test('Linux central weekly schedule saves days and time without an interval edit', async ({ page }) => {
  const panel = await openDevice(page, [], [], false, 'linux', {
    schedule_owner: 'server', effective_report_interval_minutes: 60, effective_schedule_mode: 'interval',
    effective_schedule_days: [], effective_schedule_time: null, schedule_timezone: 'UTC',
  })
  let saved: Record<string, unknown> | undefined
  await page.route('**/api/devices/1/deep-scan/agent-report-interval', async route => {
    saved = route.request().postDataJSON()
    await route.fulfill({ json: saved })
  })
  await expect(panel.getByTestId('agent-schedule-source')).toContainText('Managed centrally')
  const schedule = panel.getByRole('group', { name: 'Central agent schedule' })
  await schedule.getByRole('combobox').selectOption('weekly')
  await schedule.getByRole('button', { name: 'Mon', exact: true }).click()
  await schedule.getByRole('button', { name: 'Fri', exact: true }).click()
  await schedule.getByLabel('Time', { exact: true }).fill('07:45')
  await schedule.getByRole('button', { name: 'Save schedule' }).click()
  await expect(page.getByText('Agent schedule saved', { exact: true })).toBeVisible()
  expect(saved).toEqual({ report_interval_minutes: 60, schedule_mode: 'weekly', schedule_days: [0, 4], schedule_time: '07:45' })
})

const agentUpdate = {
  capable: true, installed_version: '1.7.0', installed_build: 'previous-build', installed_release_id: 'a'.repeat(64),
  available_version: '1.7.0', available_build: 'next-build', available_release_id: 'b'.repeat(64), available: true,
  request_id: null, target_version: null, target_build: null, status: null, error_code: null, requested_at: null, updated_at: null,
}

test('agent update is requested explicitly and shows waiting instead of premature success', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 900 })
  const schedule = { update: { ...agentUpdate } as Record<string, unknown> }
  const panel = await openDevice(page, [], [], false, 'linux', schedule)
  const updates = panel.getByRole('region', { name: 'Agent updates' })
  await expect(updates).toContainText('Installed: 1.7.0 · Build previous-build')
  await expect(updates).toContainText('Available: 1.7.0 · Build next-build')
  let requests = 0
  await page.route('**/api/devices/1/deep-scan/agent-update', route => {
    requests++
    expect(route.request().method()).toBe('POST')
    schedule.update = { ...agentUpdate, request_id: 'c'.repeat(32), status: 'queued', target_version: '1.7.0', target_build: 'next-build' }
    return route.fulfill({ json: schedule.update })
  })
  await updates.getByRole('button', { name: 'Install update', exact: true }).click()
  await expect(updates).toContainText('Waiting for agent')
  await expect(updates.getByRole('button', { name: 'Install update', exact: true })).toBeDisabled()
  await expect(updates).not.toContainText('Up to date')
  expect(requests).toBe(1)
  await updates.screenshot({ path: testInfo.outputPath('agent-updates-mobile.png') })
})

test('legacy agent explains the one-time local upgrade without offering an ineffective action', async ({ page }) => {
  const panel = await openDevice(page, [], [], false, 'windows', { update: { ...agentUpdate, capable: false, available: false, installed_version: null, installed_build: null } })
  const updates = panel.getByRole('region', { name: 'Agent updates' })
  await expect(updates).toContainText('One local upgrade required')
  await expect(updates.getByRole('link', { name: 'Deep Scan settings' })).toHaveAttribute('href', '/deep-scan-settings?tab=agents&view=install')
  await expect(updates.getByRole('button')).toHaveCount(0)
})

test('rolled-back update keeps its result when requesting a retry fails', async ({ page }) => {
  const panel = await openDevice(page, [], [], false, 'windows', { update: { ...agentUpdate, status: 'rolled_back', error_code: 'restart_failed' } })
  const updates = panel.getByRole('region', { name: 'Agent updates' })
  await page.route('**/api/devices/1/deep-scan/agent-update', route => route.fulfill({ status: 503, json: { detail: 'Update queue temporarily unavailable' } }))
  await updates.getByRole('button', { name: 'Retry update' }).click()
  await expect(page.getByText('Update queue temporarily unavailable', { exact: true })).toBeVisible()
  await expect(updates).toContainText('Previous version restored')
  await expect(updates.getByRole('alert')).toContainText('The updated service could not start.')
  await expect(updates).not.toContainText('Waiting for agent')
})

test('VMware wins hardware despite a newer guest report; source filters retain raw values', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 1100 })
  const panel = await openHardware(page)
  await expect(panel.getByText(/hardware values take precedence/)).toBeVisible()
  await expect(panel.getByText('32.00 GiB', { exact: true })).toBeVisible()
  await expect(panel.getByText(/Virtual disk 1 · 100.00 GiB/)).toBeVisible()
  await expect(panel.getByText('Guest CPU model', { exact: true })).toBeVisible()
  await expect(panel).not.toContainText('2 threads')
  await expect(panel).not.toContainText('4.00 GB')
  await expect(panel).not.toContainText('40.0 GB')
  await expect(panel.getByRole('button', { name: 'VMware / vSphere · 1', exact: true }).locator('span').first()).toHaveClass(/bg-success-dim/)
  await expect(panel.getByRole('button', { name: 'WinRM · 0', exact: true })).toHaveAttribute('title', 'Active, no data yet')
  await expect(panel.getByRole('button', { name: 'WinRM · 0', exact: true }).locator('span').first()).toHaveClass(/bg-surface2/)

  await panel.scrollIntoViewIfNeeded()
  await panel.screenshot({ path: testInfo.outputPath('vmware-hardware-priority.png') })
  await panel.getByRole('button', { name: 'Windows Agent · 4', exact: true }).click()
  await expect(panel).toContainText('2 threads')
  await expect(panel).toContainText('4.00 GB')
  await expect(panel).toContainText('40.0 GB')
  await expect(panel.getByText('32.00 GiB', { exact: true })).toHaveCount(0)
  await panel.getByRole('button', { name: 'All', exact: true }).click()
  await expect(panel.getByText('32.00 GiB', { exact: true })).toBeVisible()
  await expect(panel).not.toContainText('4.00 GB')
})

test('missing VMware fields use guest hardware without replacing VMware CPU', async ({ page }) => {
  const panel = await openHardware(page, [{ ...vmware, fields: { cpu_count: 8 } }])
  await expect(panel.getByText('8', { exact: true })).toBeVisible()
  await expect(panel).toContainText('4.00 GB')
  await expect(panel).toContainText('40.0 GB')
  await expect(panel).not.toContainText('2 threads')
})

for (const [name, observations] of [
  ['stale', [{ ...vmware, match_status: 'stale' }]],
  ['ambiguous', [vmware, { ...vmware, external_id: 'vm-8' }]],
  ['invalid', [{ ...vmware, fields: { cpu_count: 0, memory_size_mib: -1, disks: [] } }]],
] as const) {
  test(`${name} VMware data leaves guest hardware authoritative`, async ({ page }) => {
    const panel = await openHardware(page, [...observations])
    await expect(panel).toContainText('2 threads')
    await expect(panel).toContainText('4.00 GB')
    await expect(panel).toContainText('40.0 GB')
    await expect(panel.getByText(/hardware values take precedence/)).toHaveCount(0)
  })
}

test('incomplete VMware disks keep guest disk sizes as fallback', async ({ page }) => {
  const panel = await openHardware(page, [{ ...vmware, fields: { cpu_count: 8, disks: [{ disk_id: '2000' }] } }])
  await expect(panel).toContainText('40.0 GB')
  await expect(panel).not.toContainText('2 threads')
})

test('revoked agent shows recovery action while retaining inventory', async ({ page }) => {
  const panel = await openDevice(page, [vmware], guestFindings, true)
  await expect(panel.getByRole('alert')).toContainText('The registration was revoked. The server rejects further reports.')
  await expect(panel.getByRole('alert')).toContainText('Create a new installation command')
  await expect(panel.getByRole('alert')).toContainText('as administrator in PowerShell')
  await expect(panel.getByRole('link', { name: 'Deep Scan settings' })).toHaveAttribute('href', '/deep-scan-settings?tab=agents&view=install&platform=windows')
  const hardware = await showHardware(page)
  await hardware.getByRole('button', { name: 'Windows Agent · 4 · History', exact: true }).click()
  await expect(hardware).toContainText('Guest CPU model')
  await expect(hardware).toContainText('4.00 GB')
})

for (const platform of ['windows', 'linux'] as const) {
  test(`${platform} agent can be centrally disabled without removing inventory`, async ({ page }) => {
    const agent: Record<string, unknown> = { agent_id: 'fixture-current-registration' }
    const findings = guestFindings.map(finding => ({ ...finding, source: `lanlens_${platform}_agent`, collection_source: `${platform}_agent` }))
    const panel = await openDevice(page, [], findings, false, platform, agent)
    let revocations = 0
    await page.route('**/api/devices/1/deep-scan/agent-revoke', async route => {
      expect(route.request().method()).toBe('POST')
      expect(route.request().postDataJSON()).toEqual({ agent_id: 'fixture-current-registration' })
      revocations++
      agent.revoked = true
      return route.fulfill({ json: { device_id: 1, agent_id: 'fixture-current-registration', revoked: true } })
    })
    const button = panel.getByRole('button', { name: 'Disable agent', exact: true })
    page.once('dialog', async dialog => {
      expect(dialog.message()).toContain('Inventory and other agents are retained')
      await dialog.dismiss()
    })
    await button.click()
    expect(revocations).toBe(0)
    await expect(button).toBeVisible()
    page.once('dialog', dialog => dialog.accept())
    await button.click()
    await expect.poll(() => revocations).toBe(1)
    await expect(page.getByText('Agent disabled; inventory retained', { exact: true })).toBeVisible()
    await expect(panel.getByRole('alert')).toContainText('Existing inventory is retained')
    await expect(button).toHaveCount(0)
    await expect(panel.getByRole('group', { name: 'Central agent schedule' })).toHaveCount(0)
    const hardware = await showHardware(page)
    await expect(hardware).toContainText('Guest CPU model')
    await expect(hardware.getByRole('button', { name: `${platform === 'linux' ? 'Linux' : 'Windows'} Agent · 4 · History`, exact: true })).toBeVisible()
  })
}

test('a failed agent revocation leaves the registration active and can be retried', async ({ page }) => {
  const panel = await openDevice(page)
  await page.route('**/api/devices/1/deep-scan/agent-revoke', route => route.fulfill({
    status: 409, json: { detail: 'The agent registration changed; refresh the device before revoking it' },
  }))
  page.once('dialog', dialog => dialog.accept())
  const button = panel.getByRole('button', { name: 'Disable agent', exact: true })
  await button.click()
  await expect(page.getByText('The agent registration changed; refresh the device before revoking it', { exact: true })).toBeVisible()
  await expect(button).toBeEnabled()
  await expect(panel.getByRole('group', { name: 'Central agent schedule' })).toBeVisible()
  await expect(page.getByText('Agent disabled; inventory retained', { exact: true })).toHaveCount(0)
})

test('a late active status poll cannot undo a confirmed revocation', async ({ page }) => {
  const panel = await openDevice(page)
  let releasePoll: (() => void) | undefined
  let announcePoll: (() => void) | undefined
  const pollStarted = new Promise<void>(resolve => { announcePoll = resolve })
  const oldStatus = { device_id: 1, agent_id: 'fixture-registration', platform: 'windows', revoked: false,
    last_seen_at: now, last_sequence: 2, report_interval_minutes: 60, schedule_mode: 'interval', schedule_days: [], schedule_time: null }
  await page.route('**/api/devices/1/deep-scan/agent-status', async route => {
    announcePoll?.()
    await new Promise<void>(resolve => { releasePoll = resolve })
    return route.fulfill({ json: oldStatus })
  })
  await page.route('**/api/devices/1/deep-scan/agent-revoke', route => route.fulfill({
    json: { device_id: 1, agent_id: 'fixture-registration', revoked: true },
  }))
  await page.evaluate(() => window.dispatchEvent(new Event('focus')))
  await pollStarted
  page.once('dialog', dialog => dialog.accept())
  await panel.getByRole('button', { name: 'Disable agent', exact: true }).click()
  await expect(panel.getByRole('alert')).toContainText('The registration was revoked')
  const completedPoll = page.waitForResponse('**/api/devices/1/deep-scan/agent-status')
  releasePoll?.()
  await completedPoll
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
  await expect(panel.getByRole('button', { name: 'Disable agent', exact: true })).toHaveCount(0)
  await expect(panel.getByRole('alert')).toContainText('The registration was revoked')
  // A genuinely new registration can become active after deliberate recovery.
  await page.unroute('**/api/devices/1/deep-scan/agent-status')
  await page.route('**/api/devices/1/deep-scan/agent-status', route => route.fulfill({
    json: { ...oldStatus, agent_id: 'replacement-registration' },
  }))
  await page.evaluate(() => window.dispatchEvent(new Event('focus')))
  await expect(panel.getByRole('button', { name: 'Disable agent', exact: true })).toBeVisible()
  await expect(panel.getByRole('alert')).toHaveCount(0)
})

test('revoked Linux agent directs a fresh command to root or sudo', async ({ page }) => {
  const findings = [{ ...guestFindings[0], key: 'cpu', value: 'Demo CPU', source: 'lanlens_linux_agent', collection_source: 'linux_agent' }]
  const panel = await openDevice(page, [], findings, true, 'linux')
  await expect(panel.getByRole('alert')).toContainText('Create a new installation command')
  await expect(panel.getByRole('alert')).toContainText('as root or with sudo')
  await expect(panel.getByRole('alert')).not.toContainText('PowerShell')
  await expect(await showHardware(page)).toContainText('Demo CPU')
})

test('Linux text findings retain hardware details without conflicting totals', async ({ page }) => {
  const findings = [
    { key: 'cpu', value: 'CPU(s): 2\nOn-line CPU(s) list: 0-1\nModel name: Demo CPU' },
    { key: 'memory', value: '               total        used        free\nMem:           4.0Gi       1.0Gi       3.0Gi' },
    { key: 'physical_memory', value: 'Memory Device\n  Size: 4096 MB\n  Speed: 3200 MT/s' },
    { key: 'disks', value: 'NAME  SIZE  TYPE  MODEL\nsda   40G   disk  Demo Drive' },
  ].map((finding, index) => ({ ...guestFindings[0], ...finding, id: index + 1, source: 'lanlens_linux_agent', collection_source: 'linux_agent' }))
  const panel = await openHardware(page, [vmware], findings)
  await expect(panel).toContainText('Demo CPU')
  await panel.getByRole('button', { name: /Show all|Expand/ }).click()
  await expect(panel).toContainText('3200 MT/s')
  await expect(panel).toContainText('Demo Drive')
  await expect(panel).not.toContainText('CPU(s): 2')
  await expect(panel).not.toContainText('4096 MB')
  await expect(panel).not.toContainText('40G')
  await panel.getByRole('button', { name: 'Linux Agent · 4 · History', exact: true }).click()
  await expect(panel).toContainText('CPU(s): 2')
  await expect(panel).toContainText('4096 MB')
  await expect(panel).toContainText('40G')
})
