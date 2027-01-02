import { expect, test, type Page } from '@playwright/test'

const now = '2026-12-10T06:00:00Z'
const openssl = { id: 'a'.repeat(64), name: 'openssl', kb: '', platform: 'linux', category: 'upgrade', versions: ['3.0.2'], device_count: 1, installation_count: 1, failed_count: 0, succeeded_device_count: 1, last_installed_at: now }
const windows = { id: 'b'.repeat(64), name: 'Kumulatives Update für Windows Server 2022', kb: 'KB5031364', platform: 'windows', category: 'cumulative_update', versions: [], device_count: 2, installation_count: 3, failed_count: 1, succeeded_device_count: 1, last_installed_at: now }
const empty = { patches: [], devices: [], installations: [], total: 0, patch_count: 2, device_count: 3, installation_count: 4, omitted_packages: 0, summary: { devices: 4, patched: 3, failed: 1, reboot_required: 1 } }

async function setup(page: Page, enabled: boolean) {
  const requests: URL[] = []
  await page.route(/\/api\/auth\/me$/, route => route.fulfill({ json: { username: 'admin', force_password_change: false } }))
  await page.route(/\/api\/settings$/, route => route.fulfill({ json: { advanced_view_enabled: true, show_applications_nav: true, show_patches_nav: enabled, debug_log_level: 'warning', app_version: '1.8.0', build_code: 'test' } }))
  await page.route(/\/api\/notifications\/unread-count$/, route => route.fulfill({ json: { count: 0 } }))
  await page.route(/\/api\/client-errors$/, route => route.fulfill({ json: { ok: true } }))
  await page.route(/\/api\/inventory\/patches(\?|$)/, route => {
    const url = new URL(route.request().url()); requests.push(url)
    const installation = { device_id: 7, device_name: 'web-01', ip_address: '192.0.2.70', source: 'agent', patch_id: openssl.id, patch_name: 'openssl', kb: '', platform: 'linux', previous_version: '3.0.1', version: '3.0.2', installed_at: now, category: 'upgrade', result: 'succeeded', operation: 'install' }
    if (url.searchParams.get('patch_id') || url.searchParams.get('selected_device_id')) return route.fulfill({ json: { ...empty, total: 1, installations: [installation] } })
    if (url.searchParams.get('group_by') === 'device') return route.fulfill({ json: { ...empty, total: 1, devices: [{ id: 7, name: 'web-01', ip_address: '192.0.2.70', device_class: 'Server', patch_count: 1, installation_count: 1, failed_count: 0, unresolved_count: 0, segment_name: 'Data center', last_installed_at: now, reboot_required: true }] } })
    const rows = url.searchParams.get('result') === 'failed' ? [windows] : [windows, openssl]
    return route.fulfill({ json: { ...empty, total: rows.length, patches: rows, omitted_packages: 12 } })
  })
  return requests
}

test('patches show the state of the fleet, filters and both drilldowns', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 980 })
  const requests = await setup(page, true)
  await page.goto('/patches')
  await expect(page.getByRole('heading', { name: 'Patches', exact: true })).toBeVisible()
  const links = await page.getByRole('navigation').getByRole('link').allInnerTexts()
  expect(links.findIndex(text => text.includes('Patches'))).toBe(links.findIndex(text => text.includes('Applications')) + 1)
  await expect(page.getByTestId('patch-fact')).toHaveText([/^Devices with patch data4/, /^Patched in this period375 percent/, /^Devices with errors1/, /^Restart needed1/])
  const list = page.getByTestId('patch-list')
  await expect(list.getByRole('row', { name: /KB5031364/ })).toContainText('1 of 2')
  await expect(list.getByRole('row', { name: /KB5031364/ })).toContainText('1 failed')
  await expect(page.getByText(/12 more packages/)).toBeVisible()
  expect(requests[0].searchParams.get('days')).toBe('30')
  await page.screenshot({ path: testInfo.outputPath('patches.png'), fullPage: true })

  await list.getByRole('button', { name: /openssl/ }).click()
  const detail = page.getByRole('dialog', { name: 'openssl' })
  await expect(detail.getByText('3.0.1 → 3.0.2', { exact: true })).toBeVisible()
  await expect(detail.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', /\/devices\/7\?tab=patches$/)
  await page.keyboard.press('Escape')
  await expect(detail).toHaveCount(0)

  await page.getByRole('combobox', { name: 'Result', exact: true }).selectOption('failed')
  await expect(list.getByRole('button', { name: /openssl/ })).toHaveCount(0)
  await page.getByRole('combobox', { name: 'Period', exact: true }).selectOption('')
  await expect.poll(() => requests.some(url => url.searchParams.get('result') === 'failed' && !url.searchParams.has('days'))).toBe(true)

  await page.getByRole('link', { name: 'By device', exact: true }).click()
  const row = page.getByTestId('patch-devices').getByRole('row', { name: /web-01/ })
  await expect(row).toContainText('Restart needed')
  await expect(row).toContainText('Data center')
  await row.getByRole('button', { name: /web-01/ }).click()
  await expect(page.getByRole('dialog', { name: 'web-01' }).getByText('3.0.1 → 3.0.2', { exact: true })).toBeVisible()
  await expect.poll(() => requests.some(url => url.searchParams.get('selected_device_id') === '7')).toBe(true)
})

test('a click on a column header sorts all patches, not only the page shown', async ({ page }) => {
  const requests = await setup(page, true)
  await page.goto('/patches')
  const header = page.getByTestId('patch-list').getByRole('columnheader', { name: 'Platform', exact: true })
  const sent = () => { const { searchParams } = requests.at(-1)!; return [searchParams.get('sort'), searchParams.get('direction'), searchParams.get('offset')] }
  await expect(header).toHaveAttribute('aria-sort', 'none')
  await header.getByRole('button').click()
  await expect(header).toHaveAttribute('aria-sort', 'ascending')
  await expect.poll(sent).toEqual(['platform', 'asc', '0'])
  await header.getByRole('button').click()
  await expect.poll(sent).toEqual(['platform', 'desc', '0'])
  await header.getByRole('button').click()
  await expect(header).toHaveAttribute('aria-sort', 'none')
  await expect.poll(sent).toEqual([null, null, '0'])
})

test('patches stay hidden until the advanced feature is enabled', async ({ page }) => {
  const requests = await setup(page, false)
  await page.goto('/patches')
  await expect(page.getByText(/Enable Advanced View and Patches/)).toBeVisible()
  await expect(page.getByRole('link', { name: 'Patches', exact: true })).toHaveCount(0)
  expect(requests).toHaveLength(0)
})
