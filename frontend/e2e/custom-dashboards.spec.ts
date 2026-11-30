import { expect, test } from '@playwright/test'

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
