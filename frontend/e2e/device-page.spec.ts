import { expect, test, type Page } from '@playwright/test'

// Only the API, not the source modules below /src/api/ of the dev server.
const API = /^https?:\/\/[^/]+\/api\//
const now = '2026-12-18T05:00:00Z'
const device = {
  id: 1, mac_address: '02:00:00:00:00:31', ip_address: '192.0.2.31', hostname: 'db-prod-01', label: 'db-prod-01', device_class: 'Linux VM', vendor: 'VMware',
  segment_name: 'Data center', is_dhcp: false, purpose: 'Orders database', os_info: 'Ubuntu 24.04', kernel_version: '6.8.0', is_registered: true, is_new: false, is_online: true,
  reachability_sources: ['network'], first_seen: now, last_seen: now, services: [], manual_connect_entries: [], ip_history: [],
  latest_scan: { id: 1, scanned_at: now, ssh_available: true, rdp_available: false, http_available: false, https_available: false, open_ports: [{ port: 5432, protocol: 'tcp', service: 'postgresql', state: 'open' }, { port: 22, protocol: 'tcp', service: 'ssh', state: 'open' }] },
  vsphere_inventory: [{ name: 'db-prod-01', external_id: 'vm-31', kind: 'vm', match_status: 'existing', observed_at: now, custom_fields: [], fields: { cpu_count: 8, memory_size_mib: 49152, disks: [{ disk_id: '2000', capacity_bytes: 107374182400 }] } }],
}
const finding = (id: number, finding_type: string, key: string, value: unknown) => ({ id, device_id: 1, run_id: 1, finding_type, key, value, source: 'lanlens_linux_agent', collection_source: 'linux_agent', observed_at: now })
const findings = [
  finding(1, 'hardware', 'cpu', 'Model name: Demo CPU\nCPU(s): 2'),
  finding(2, 'software', 'installed_software', Array.from({ length: 60 }, (_, index) => ({ name: `package-${index}`, version: `1.${index}`, publisher: 'Example', architecture: 'amd64' }))),
  finding(3, 'patch', 'patch_history', { reboot_required: true, entries: [
    { id: 'apt:1', installed_at: '2026-12-17T06:12:00', title: 'apt upgrade', category: 'upgrade', result: 'succeeded', source: 'apt', packages: ['openssl 3.0.1 → 3.0.2'], package_count: 4 },
    { id: 'wu:1', installed_at: '2026-12-16T03:00:00Z', title: 'Example update', kb: 'KB5000001', category: 'security_update', result: 'failed' },
  ] }),
]
const agent = {
  device_id: 1, agent_id: 'fixture', platform: 'linux', revoked: false, last_seen_at: now, last_sequence: 1, report_interval_minutes: 60, schedule_mode: 'interval', schedule_days: [], schedule_time: null,
  update: { capable: true, available: true, installed_version: '1.7.0', available_version: '1.8.0', installed_build: 'a', available_build: 'b', status: null, request_id: null },
}

async function open(page: Page, address = '/devices/1', shown: Record<string, unknown> = device, scanFindings = findings) {
  const writes: { method: string; path: string; body: unknown }[] = []
  await page.route(API, route => {
    const request = route.request(), path = new URL(request.url()).pathname
    if (request.method() !== 'GET') writes.push({ method: request.method(), path, body: request.postDataJSON() })
    const answers: Record<string, unknown> = {
      '/api/auth/me': { username: 'admin', force_password_change: false }, '/api/settings': { advanced_view_enabled: false, show_build_info: false, dhcp_ranges: [] },
      '/api/settings/update/check': { update_available: false }, '/api/devices': { items: [], total: 0 }, '/api/notifications/unread-count': { count: 0 }, '/api/dns-names/config': { dns_names_enabled: false },
      '/api/devices/1': request.method() === 'PUT' ? { ...shown, ...request.postDataJSON() } : shown, '/api/devices/1/deep-scan/config': { device_id: 1, enabled: false, credential_id: null },
      '/api/devices/1/deep-scan/findings': scanFindings, '/api/devices/1/deep-scan/agent-status': agent,
      '/api/devices/1/timeline': [
        { id: 1, device_id: 1, event_type: 'inventory_changed', field_name: 'memory', old_value: '32 GB', new_value: '48 GB', source: 'lanlens_linux_agent', created_at: now },
        { id: 2, device_id: 1, event_type: 'documentation_changed', field_name: 'responsible', old_value: 'Team A', new_value: 'Team B', source: 'manual', created_at: now },
      ],
    }
    return route.fulfill({ json: answers[path] ?? [] })
  })
  await page.goto(address)
  return writes
}

test('the overview shows hints, system facts and who manages the device', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await open(page)
  await expect(page.getByRole('heading', { name: 'db-prod-01', exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Connect with SSH', exact: true })).toHaveAttribute('href', 'ssh://192.0.2.31')
  await expect(page.getByText('Installed: 1.7.0, available: 1.8.0.', { exact: true })).toBeVisible()
  // VMware supplies CPU count and memory, the agent the processor model.
  await expect(page.getByText(/Demo CPU, 8 vCPU/)).toBeVisible()
  await expect(page.getByText('48 GB', { exact: true })).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('device-overview.png'), fullPage: true })
  await page.getByRole('link', { name: 'View patches', exact: true }).click()
  await expect(page).toHaveURL(/\/devices\/1\?tab=patches$/)
  const patches = page.locator('#device-patches')
  await expect(patches).toContainText('3.0.1 → 3.0.2')
  await expect(patches).toContainText('and 3 more')
  await expect(patches.getByText('Failed', { exact: true })).toHaveCount(2) // figure and entry
})

for (const [source, os, label] of [
  ['vmware', 'Debian GNU/Linux 12', 'VMware'],
  ['deep_scan', 'Debian GNU/Linux 13 (trixie)', 'Deep Scan'],
] as const) {
  test(`the VM overview and header use the OS selected from ${label}`, async ({ page }) => {
    const [vm] = device.vsphere_inventory
    const guest = 'Debian GNU/Linux 12 (64-bit)'
    const shown = {
      ...device, os_info: source === 'vmware' ? null : device.os_info, effective_os_info: os, os_info_source: source,
      vsphere_inventory: [{ ...vm, fields: { ...vm.fields, guest_os: guest } }],
    }
    const scan = source === 'deep_scan' ? [...findings, finding(4, 'os', 'release', `PRETTY_NAME="${os}"`)] : findings
    await open(page, '/devices/1', shown, scan)
    await expect(page.getByText('Installed: 1.7.0, available: 1.8.0.', { exact: true })).toBeVisible()
    const value = page.getByText('OS / Version', { exact: true }).locator('..').locator('dd')
    await expect(value).toHaveText(`${os} (${label})`)
    await expect(page.getByText(`Linux VM · ${os} · 192.0.2.31 · Data center`, { exact: true })).toBeVisible()
    await expect(page.getByText(/Demo CPU, 8 vCPU/)).toBeVisible()
    // The edit form must never write an observed OS back to the documentation.
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click()
    await expect(page.getByRole('textbox', { name: 'OS / Version', exact: true })).toHaveValue(shown.os_info ?? '')
  })
}

test('a rejected OS is not replaced with the kernel from a raw finding', async ({ page }) => {
  const kernel = finding(4, 'os', 'operating_system', { kernel: '6.8.0' })
  await open(page, '/devices/1', { ...device, os_info: null, effective_os_info: null, os_info_source: null }, [...findings, kernel])
  await expect(page.getByText('Installed: 1.7.0, available: 1.8.0.', { exact: true })).toBeVisible()
  await expect(page.getByText('OS / Version', { exact: true })).toHaveCount(0)
  await expect(page.getByText('6.8.0', { exact: true })).toHaveCount(1)
})

test('software can be searched and the history filtered', async ({ page }) => {
  await open(page, '/devices/1?tab=software')
  const table = page.getByTestId('device-software')
  await expect(table.locator('tbody tr')).toHaveCount(50)
  await page.getByRole('searchbox', { name: 'Search', exact: true }).fill('package-59')
  await expect(table.locator('tbody tr')).toHaveCount(1)
  await page.getByRole('navigation', { name: 'Device sections' }).getByRole('link', { name: 'History', exact: true }).click()
  const history = page.getByTestId('device-history')
  await expect(history).toContainText('32 GB → 48 GB')
  await page.getByRole('combobox', { name: 'Type', exact: true }).selectOption({ label: 'Documentation changed' })
  await expect(history).not.toContainText('32 GB → 48 GB')
  await expect(history).toContainText('Team A → Team B')
})

test('the network tab lists ports in order and starts a scan', async ({ page }) => {
  const writes = await open(page, '/devices/1?tab=network')
  await expect(page.getByTestId('device-ports').locator('tbody tr')).toHaveText([/^22 \/ TCP/, /^5432 \/ TCP/])
  await page.getByPlaceholder('443, 1-9999, 80,443').fill('5432')
  await page.getByRole('button', { name: 'Scan Ports' }).click()
  await expect.poll(() => writes.map(item => item.path)).toContain('/api/devices/1/scan-single-port')
})

test('editing saves only real changes and keeps an own device class', async ({ page }) => {
  const writes = await open(page)
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click()
  const dialog = page.getByRole('dialog', { name: 'Edit db-prod-01' })
  await dialog.getByRole('combobox', { name: 'Device class' }).selectOption({ label: 'Own class' })
  await dialog.getByRole('textbox', { name: /Custom/ }).fill('Cluster node')
  await dialog.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(dialog).toHaveCount(0)
  const saved = writes.find(item => item.method === 'PUT')?.body as Record<string, unknown>
  expect(saved).toMatchObject({ device_class: 'Cluster node', label: 'db-prod-01', purpose: 'Orders database', location: null })
  expect(saved).not.toHaveProperty('kernel_version')
  expect(saved).not.toHaveProperty('notifications_muted')
})

test('deleting a device asks first', async ({ page }) => {
  const writes = await open(page)
  page.on('dialog', dialog => dialog.dismiss())
  await page.getByRole('button', { name: 'More actions', exact: true }).click()
  await page.getByRole('button', { name: 'Delete Device', exact: true }).click()
  expect(writes.filter(item => item.method === 'DELETE')).toHaveLength(0)
})

test('hardware of an ESXi host and of a VM comes from VMware', async ({ page }) => {
  const host = { ...device, device_class: 'Hypervisor', os_info: null, vsphere_inventory: [{ name: 'esx-04', external_id: 'host-4', kind: 'host', match_status: 'existing', observed_at: now, custom_fields: [], fields: {
    cpu_count: 64, memory_size_mib: 524288, disks: [{ disk_id: 'naa.5000', label: 'SSD 960', capacity_bytes: 960197124096, media: 'SSD' }],
    hardware: { vendor: 'Example Inc.', model: 'Server 750', serial: 'SN-1', cpu_model: 'Example CPU 6338', cpu_sockets: 2, cpu_threads: 128, os_version: 'VMware ESXi 8.0.3', os_build: '1', nics: [{ label: 'vmnic0', speed_mbit: 25000 }] },
  } }] }
  await open(page, '/devices/1', host)
  await expect(page.getByText('2 × Example CPU 6338, 64 cores', { exact: true })).toBeVisible()
  await expect(page.getByText('Example Inc. Server 750', { exact: true })).toBeVisible()
  await expect(page.getByText('VMware ESXi 8.0.3', { exact: true })).toBeVisible()
  await page.goto('/devices/1?tab=hardware')
  const hardware = page.locator('#device-hardware')
  await expect(hardware.getByText('vmnic0 · 25 Gbit/s', { exact: true })).toBeVisible()
  await expect(hardware.getByText('Processor cores', { exact: true })).toBeVisible()
  await expect(hardware.getByText('vCPU count')).toHaveCount(0)

  const [observation] = device.vsphere_inventory
  await page.unrouteAll()
  await open(page, '/devices/1?tab=hardware', { ...device, vsphere_inventory: [{ ...observation, fields: { ...observation.fields, hardware: {
    cpu_sockets: 2, cores_per_socket: 4, firmware: 'EFI', hardware_version: 'vmx-19', nics: [{ label: 'Network adapter 1', type: 'VMXNET3', network: 'VLAN 31' }], controllers: ['SCSI controller 0 (VMware Paravirtual)'] } } }] })
  await expect(hardware.getByText('2 × 4', { exact: true })).toBeVisible()
  await expect(hardware.getByText('Network adapter 1 · VMXNET3 · VLAN 31', { exact: true })).toBeVisible()
  await expect(hardware.getByText('SCSI controller 0 (VMware Paravirtual)', { exact: true })).toBeVisible()
})
