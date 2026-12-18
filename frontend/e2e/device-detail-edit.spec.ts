import { expect, test } from '@playwright/test'

const now = '2026-06-16T05:51:00Z'

const settings = {
  advanced_view_enabled: false,
  show_cmdb_integrations: false,
  show_services_nav: false,
  show_dhcp_monitor_nav: false,
  show_network_topology_nav: false,
  show_plugin_api: false,
  show_passive_discovery: false,
  show_mdns_discovery: false,
  show_ssdp_discovery: false,
  show_tls_checks: false,
  show_ping_history: false,
  show_build_info: false,
  cmdb_id_prefix: 'LL',
  cmdb_id_digits: 5,
  app_version: '1.6.0',
  build_code: 'test',
  build_commit: 'test',
  build_branch: 'test',
  build_created: now,
  https_enabled: false,
  https_configured: false,
  https_port: 443,
  https_redirect_http: false,
}

const device = {
  id: 1,
  mac_address: 'AA:BB:CC:DD:EE:FF',
  ip_address: '192.0.2.40',
  hostname: 'asset-01',
  label: 'Asset Label',
  device_class: 'Workstation',
  vendor: 'Example Devices',
  segment_id: null,
  segment_name: null,
  segment_color: null,
  is_dhcp: true,
  purpose: '',
  description: '',
  location: '',
  responsible: '',
  password_location: '',
  os_info: '',
  kernel_version: '6.8.12-4-pve',
  asset_tag: 'ASSET-123',
  notes: '',
  cmdb_id: null,
  ignored: false,
  notifications_muted: false,
  maintenance_until: null,
  maintenance_note: null,
  is_archived: false,
  archived_at: null,
  idoit_enabled: false,
  idoit_sync_enabled: false,
  idoit_sync_status: null,
  idoit_object_id: null,
  idoit_sysid: null,
  idoit_object_url: null,
  idoit_last_sync_at: null,
  idoit_last_validation_at: null,
  idoit_last_error: null,
  is_registered: true,
  is_new: false,
  is_online: true,
  first_seen: now,
  last_seen: now,
  latest_scan: null,
  services: [],
  ip_history: [],
}

test('device detail saves cleared label and asset tag as null values', async ({ page }) => {
  let updatePayload: Record<string, unknown> | null = null

  await page.route('**/api/auth/me', async (route) => {
    await route.fulfill({ json: { username: 'admin', force_password_change: false } })
  })
  await page.route('**/api/settings', async (route) => {
    await route.fulfill({ json: settings })
  })
  await page.route('**/api/notifications/unread-count', async (route) => {
    await route.fulfill({ json: { count: 0 } })
  })
  await page.route('**/api/settings/update/check', async (route) => {
    await route.fulfill({ json: { current_version: '1.6.0', latest_version: '1.6.0', release_url: '', update_available: false } })
  })
  await page.route('**/api/client-errors', async (route) => {
    await route.fulfill({ json: { ok: true } })
  })
  await page.route('**/api/devices', async (route) => {
    await route.fulfill({ json: { items: [device], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })
  await page.route('**/api/devices/1/mark-viewed', async (route) => {
    await route.fulfill({ json: { message: 'ok' } })
  })
  await page.route('**/api/devices/1/ip-history', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/timeline', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/deep-scan/**', async (route) => {
    await route.fulfill({ json: route.request().url().includes('/config') ? {} : route.request().url().includes('/agent-status') ? null : [] })
  })
  await page.route('**/api/credentials', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1', async (route) => {
    if (route.request().method() === 'PUT') {
      updatePayload = route.request().postDataJSON() as Record<string, unknown>
      await route.fulfill({ json: { ...device, label: null, asset_tag: null } })
      return
    }
    await route.fulfill({ json: device })
  })

  await page.goto('/devices/1')
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click()
  for (const [placeholder, value] of [
    ['e.g. NAS Server, Living Room Pi', ''],
    ['e.g. SRV-001', ''],
    ['e.g. 6.8.12-4-pve', '6.8.13-1-pve'],
  ] as const) {
    await page.getByPlaceholder(placeholder).evaluate((input: HTMLInputElement, nextValue) => {
      const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      valueSetter?.call(input, nextValue)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    }, value)
  }
  await page.getByRole('button', { name: 'Save', exact: true }).evaluate((button: HTMLButtonElement) => button.click())

  await expect.poll(() => updatePayload).not.toBeNull()
  expect(updatePayload?.label).toBeNull()
  expect(updatePayload?.asset_tag).toBeNull()
  expect(updatePayload?.kernel_version).toBe('6.8.13-1-pve')
})

test('device detail omits an unchanged kernel value from unrelated edits', async ({ page }) => {
  let updatePayload: Record<string, unknown> | null = null
  const kernelDevice = { ...device, kernel_version: '6.8.12-4-pve' }

  await page.route('**/api/auth/me', (route) => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', (route) => route.fulfill({ json: settings }))
  await page.route('**/api/notifications/unread-count', (route) => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/settings/update/check', (route) => route.fulfill({ json: { current_version: '1.6.1', latest_version: '1.6.1', update_available: false } }))
  await page.route('**/api/client-errors', (route) => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/devices', (route) => route.fulfill({ json: { items: [kernelDevice], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } }))
  await page.route('**/api/devices/1/mark-viewed', (route) => route.fulfill({ json: { message: 'ok' } }))
  await page.route('**/api/devices/1/ip-history', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/timeline', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/deep-scan/**', (route) => route.fulfill({ json: route.request().url().includes('/config') ? {} : route.request().url().includes('/agent-status') ? null : [] }))
  await page.route('**/api/credentials', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1', async (route) => {
    if (route.request().method() === 'PUT') {
      updatePayload = route.request().postDataJSON() as Record<string, unknown>
      await route.fulfill({ json: { ...kernelDevice, purpose: 'Updated purpose' } })
      return
    }
    await route.fulfill({ json: kernelDevice })
  })

  await page.goto('/devices/1')
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click()
  await page.getByPlaceholder('e.g. Virtualisation host').fill('Updated purpose')
  await page.getByRole('button', { name: 'Save', exact: true }).evaluate((button: HTMLButtonElement) => button.click())

  await expect.poll(() => updatePayload).not.toBeNull()
  expect(updatePayload).not.toHaveProperty('kernel_version')
})

test('device detail labels a pre-deep-scan OS estimate and its evidence', async ({ page }, testInfo) => {
  const inferredDevice = {
    ...device,
    inferred_os_family: 'Windows',
    os_inference_confidence: 'high',
    os_inference_reasons: ['RDP port 3389 is open', 'SMB port 445 is open'],
  }

  await page.route(/^https?:\/\/[^/]+\/api\//, (route) => {
    const path = new URL(route.request().url()).pathname.replace(/\/$/, '')
    if (path === '/api/auth/me') return route.fulfill({ json: { username: 'admin', force_password_change: false } })
    if (path === '/api/settings') return route.fulfill({ json: { ...settings, show_os_inference: true } })
    if (path === '/api/settings/update/check') return route.fulfill({ json: { current_version: '1.6.1', latest_version: '1.6.1', update_available: false } })
    if (path === '/api/notifications/unread-count') return route.fulfill({ json: { count: 0 } })
    if (path === '/api/devices') return route.fulfill({ json: { items: [inferredDevice], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
    if (path === '/api/devices/1') return route.fulfill({ json: inferredDevice })
    if (path === '/api/devices/1/mark-viewed') return route.fulfill({ json: { message: 'ok' } })
    if (path === '/api/devices/1/deep-scan/config') return route.fulfill({ json: {} })
    if (path === '/api/client-errors') return route.fulfill({ json: { ok: true } })
    return route.fulfill({ json: [] })
  })

  await page.goto('/devices/1')

  await expect(page.getByText('Estimated OS family')).toBeVisible()
  await expect(page.getByText('Windows', { exact: true })).toBeVisible()
  await expect(page.getByText('RDP port 3389 is open')).toBeVisible()
  await expect(page.getByText(/not an authoritative operating-system identification/)).toBeVisible()
  await page.getByText('Estimated OS family').scrollIntoViewIfNeeded()
  await page.screenshot({ path: testInfo.outputPath('os-family-estimate.png'), fullPage: false })
})

test('device detail can test an i-doit sysid lookup and show debug details', async ({ page }) => {
  const cmdbSettings = {
    ...settings,
    advanced_view_enabled: true,
    show_cmdb_integrations: true,
  }
  const idoitDevice = {
    ...device,
    idoit_enabled: true,
    idoit_sync_enabled: true,
    idoit_sync_status: 'match_required',
    idoit_sysid: 'SYSID_1714817396',
    idoit_last_error: 'No confident existing i-doit match found; create policy is match-only',
  }

  await page.route('**/api/auth/me', async (route) => {
    await route.fulfill({ json: { username: 'admin', force_password_change: false } })
  })
  await page.route('**/api/settings', async (route) => {
    await route.fulfill({ json: cmdbSettings })
  })
  await page.route('**/api/notifications/unread-count', async (route) => {
    await route.fulfill({ json: { count: 0 } })
  })
  await page.route('**/api/settings/update/check', async (route) => {
    await route.fulfill({ json: { current_version: '1.6.0', latest_version: '1.6.0', release_url: '', update_available: false } })
  })
  await page.route('**/api/client-errors', async (route) => {
    await route.fulfill({ json: { ok: true } })
  })
  await page.route('**/api/devices', async (route) => {
    await route.fulfill({ json: { items: [idoitDevice], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })
  await page.route('**/api/devices/1/mark-viewed', async (route) => {
    await route.fulfill({ json: { message: 'ok' } })
  })
  await page.route('**/api/devices/1/ip-history', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/timeline', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/deep-scan/**', async (route) => {
    await route.fulfill({ json: route.request().url().includes('/config') ? {} : [] })
  })
  await page.route('**/api/credentials', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1', async (route) => {
    await route.fulfill({ json: idoitDevice })
  })
  await page.route('**/api/idoit/devices/1/test-sysid', async (route) => {
    await route.fulfill({
      json: {
        ok: false,
        sysid: 'SYSID_1714817396',
        object_id: null,
        object_url: null,
        message: 'i-doit SYSID lookup did not find a visible object',
        debug: {
          direct_candidate_count: 0,
          attempts: [
            {
              params: { filter: { sysid: 'SYSID_1714817396' } },
              candidate_count: 0,
            },
          ],
          fallback_scan_performed: true,
          fallback_pages: [{ offset: 0, limit: 500, entry_count: 0, new_entries: 0 }],
          result: null,
        },
      },
    })
  })

  await page.goto('/devices/1')
  await page.getByRole('button', { name: 'Test SYSID' }).click()

  await expect(page.getByText('i-doit SYSID lookup did not find a visible object')).toBeVisible()
  await page.locator('details').filter({ hasText: 'direct_candidate_count' }).locator('summary').click()
  await expect(page.getByText('direct_candidate_count')).toBeVisible()
  await expect(page.locator('pre').filter({ hasText: 'SYSID_1714817396' })).toBeVisible()
})

test('device detail renders Docker JSON lines as a readable container table', async ({ page }, testInfo) => {
  const imageReferences = [
    { container: 'tagged-image', image: 'registry.example.test:5000/team/app:1.2', application: 'registry.example.test:5000/team/app', version: '1.2' },
    { container: 'digest-image', image: `registry.example.test:5000/team/app@sha256:${'a'.repeat(64)}`, application: 'registry.example.test:5000/team/app', version: `sha256:${'a'.repeat(64)}` },
    { container: 'tagged-digest-image', image: `registry.example.test:5000/team/app:1.2@sha256:${'b'.repeat(64)}`, application: 'registry.example.test:5000/team/app', version: `sha256:${'b'.repeat(64)}` },
    { container: 'untagged-image', image: 'registry.example.test:5000/team/app', application: 'registry.example.test:5000/team/app', version: '—' },
  ]
  const singleContainer = { names: 'single-container', image: `registry.example.test:5000/team/worker:2.0@sha256:${'c'.repeat(64)}`, state: 'running' }
  await page.setViewportSize({ width: 1440, height: 980 })
  await page.route('**/api/auth/me', async (route) => {
    await route.fulfill({ json: { username: 'admin', force_password_change: false } })
  })
  await page.route('**/api/settings', async (route) => {
    await route.fulfill({ json: { ...settings, advanced_view_enabled: true } })
  })
  await page.route('**/api/notifications/unread-count', async (route) => {
    await route.fulfill({ json: { count: 2 } })
  })
  await page.route('**/api/settings/update/check', async (route) => {
    await route.fulfill({ json: { current_version: '1.6.0', latest_version: '1.6.0', release_url: '', update_available: false } })
  })
  await page.route('**/api/client-errors', async (route) => {
    await route.fulfill({ json: { ok: true } })
  })
  await page.route('**/api/devices', async (route) => {
    await route.fulfill({ json: { items: [device], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } })
  })
  await page.route('**/api/devices/1/mark-viewed', async (route) => {
    await route.fulfill({ json: { message: 'ok' } })
  })
  await page.route('**/api/devices/1/ip-history', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/timeline', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/deep-scan/config', async (route) => {
    await route.fulfill({ json: { device_id: 1, enabled: true, credential_id: 1, scan_profile: 'linux_container_host', auto_scan_enabled: false, interval_minutes: 1440, last_scan_at: now } })
  })
  await page.route('**/api/devices/1/deep-scan/runs**', async (route) => {
    await route.fulfill({ json: [{ id: 9, device_id: 1, credential_id: 1, profile: 'linux_container_host', status: 'done', started_at: now, finished_at: now, summary: {}, error_message: null, triggered_by: 'manual' }] })
  })
  await page.route('**/api/devices/1/deep-scan/findings**', async (route) => {
    await route.fulfill({
      json: [
        {
          id: 20,
          device_id: 1,
          run_id: 9,
          finding_type: 'hardware',
          key: 'physical_memory',
          value: '32 GiB',
          source: 'synthetic test fixture',
          observed_at: now,
        },
        {
          id: 21,
          device_id: 1,
          run_id: 9,
          finding_type: 'container',
          key: 'docker_containers',
          value: [
            JSON.stringify({ Names: 'lanlens', Image: 'alexrosbach/lanlens:dev', State: 'running', Status: 'Up 3 hours', Ports: '7765/tcp', Networks: 'host' }),
            JSON.stringify({ Names: 'postgres', Image: 'postgres:16-alpine', State: 'running', Status: 'Up 2 days (healthy)', Ports: '5432/tcp', Networks: 'backend' }),
            JSON.stringify({ Names: 'homepage', Image: 'ghcr.io/gethomepage/homepage:latest', State: 'running', Status: 'Up 5 days', Ports: '3000/tcp', Networks: 'frontend' }),
            ...imageReferences.map(({ container, image }) => JSON.stringify({ Names: container, Image: image, State: 'running' })),
          ].join('\n'),
          source: 'synthetic test fixture',
          observed_at: now,
        },
        {
          id: 22,
          device_id: 1,
          run_id: 9,
          finding_type: 'container',
          key: 'podman_containers',
          value: JSON.stringify(singleContainer),
          source: 'synthetic test fixture',
          observed_at: now,
        },
      ],
    })
  })
  await page.route('**/api/devices/1/deep-scan/relationships', async (route) => {
    await route.fulfill({ json: [] })
  })
  await page.route('**/api/devices/1/deep-scan/agent-status', async (route) => {
    await route.fulfill({ json: null })
  })
  await page.route('**/api/credentials', async (route) => {
    await route.fulfill({ json: [{ id: 1, name: 'Docker host SSH', credential_type: 'linux_ssh' }] })
  })
  await page.route('**/api/devices/1', async (route) => {
    await route.fulfill({ json: { ...device, label: 'Docker Host 01', device_class: 'Server' } })
  })

  await page.goto('/devices/1')
  await page.getByRole('navigation', { name: 'Device sections' }).getByRole('link', { name: 'Hardware', exact: true }).click()
  await expect(page.getByText('Physical memory', { exact: true })).toBeVisible()
  await expect(page.getByText('Physischer Arbeitsspeicher', { exact: true })).not.toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('deep-scan-hardware-english.png'), fullPage: false })
  await page.getByRole('navigation', { name: 'Device sections' }).getByRole('link', { name: 'Software', exact: true }).click()
  await expect(page.getByText('1 Podman container: single-container', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: /Expand/ }).click()

  await expect(page.locator('th', { hasText: 'Application' }).first()).toBeVisible()
  await expect(page.locator('th', { hasText: 'Version' }).first()).toBeVisible()
  await expect(page.getByRole('cell', { name: 'lanlens', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'alexrosbach/lanlens', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'dev', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'postgres', exact: true }).first()).toBeVisible()
  await expect(page.getByRole('cell', { name: 'Up 2 days (healthy)', exact: true })).toBeVisible()
  for (const reference of imageReferences) {
    const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: reference.container, exact: true }) })
    await expect(row.getByRole('cell').nth(0)).toHaveText(reference.application)
    await expect(row.getByRole('cell').nth(1)).toHaveText(reference.version)
  }
  const singleRow = page.getByRole('row').filter({ has: page.getByRole('cell', { name: singleContainer.names, exact: true }) })
  await expect(singleRow.getByRole('cell').nth(0)).toHaveText('registry.example.test:5000/team/worker')
  await expect(singleRow.getByRole('cell').nth(1)).toHaveText(`sha256:${'c'.repeat(64)}`)
  await expect(page.locator('pre')).toHaveCount(0)

  await page.screenshot({ path: testInfo.outputPath('lanlens-readable-container-table.png'), fullPage: false })
})

test('device detail keeps an agent OS finding visible while its Deep Scan card is collapsed', async ({ page }) => {
  await page.route('**/api/auth/me', route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route('**/api/settings', route => route.fulfill({ json: settings }))
  await page.route('**/api/notifications/unread-count', route => route.fulfill({ json: { count: 0 } }))
  await page.route('**/api/settings/update/check', route => route.fulfill({ json: { current_version: '1.7.0', latest_version: '1.7.0', update_available: false } }))
  await page.route('**/api/client-errors', route => route.fulfill({ json: { ok: true } }))
  await page.route('**/api/devices', route => route.fulfill({ json: { items: [device], total: 1, online: 1, offline: 0, unregistered: 0, archived: 0 } }))
  await page.route('**/api/devices/1/mark-viewed', route => route.fulfill({ json: { message: 'ok' } }))
  await page.route('**/api/devices/1/ip-history', route => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/timeline', route => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/deep-scan/config', route => route.fulfill({ json: { device_id: 1, enabled: true, credential_id: null, scan_profile: 'windows_audit', auto_scan_enabled: false, interval_minutes: 60, last_scan_at: now } }))
  await page.route('**/api/devices/1/deep-scan/runs**', route => route.fulfill({ json: [{ id: 9, device_id: 1, credential_id: null, profile: 'windows_agent', status: 'done', started_at: now, finished_at: now, summary: {}, error_message: null, triggered_by: 'agent' }] }))
  await page.route('**/api/devices/1/deep-scan/findings**', route => route.fulfill({ json: [{ id: 20, device_id: 1, run_id: 9, finding_type: 'os', key: 'operating_system', value: { kernel: 'release-build', name: 'Windows Server Standard' }, source: 'lanlens_windows_agent', observed_at: now }] }))
  await page.route('**/api/devices/1/deep-scan/relationships', route => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1/deep-scan/agent-status', route => route.fulfill({ json: { device_id: 1, platform: 'windows', revoked: false, last_seen_at: now, last_sequence: 1, last_run_id: 9, summary: { finding_count: 1 } } }))
  await page.route('**/api/credentials', route => route.fulfill({ json: [] }))
  await page.route('**/api/devices/1', route => route.fulfill({ json: device }))

  await page.goto('/devices/1')
  await page.getByRole('navigation', { name: 'Device sections' }).getByRole('link', { name: 'Hardware', exact: true }).click()

  await expect(page.getByText('Windows Server Standard', { exact: true })).toBeVisible()
  await expect(page.getByText('No findings yet. Run a deep scan to collect data.')).not.toBeVisible()
})
