import { expect, test } from '@playwright/test'

for (const platform of ['Windows', 'Linux']) {
  test(`${platform} existing-install command enables the management upgrade without issuing or copying a token`, async ({ page }) => {
    let tokensCreated = 0
    await page.addInitScript(() => {
      localStorage.setItem('lanlens.language', 'en')
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
        writeText: async (value: string) => { (window as unknown as { clipboardFixture: string }).clipboardFixture = value },
      } })
    })
    await page.route('**/api/**', route => {
      const path = new URL(route.request().url()).pathname
      if (!path.startsWith('/api/')) return route.fallback()
      let json: unknown = []
      if (path === '/api/auth/me') json = { username: 'admin', force_password_change: false }
      if (path === '/api/settings') json = { advanced_view_enabled: true, show_vsphere: false, show_build_info: false }
      if (path === '/api/settings/update/check') json = { update_available: false }
      if (path === '/api/devices') json = { items: [], total: 0 }
      if (path === '/api/notifications/unread-count') json = { count: 0 }
      if (path === '/api/agents/overview') json = { items: [], item_total: 0 }
      if (path === '/api/agents/enrollment-tokens' && route.request().method() === 'POST') {
        tokensCreated++
        json = { id: 1, name: 'fixture', token: 'fixture-enrollment-token-not-a-secret', expires_at: null, reusable: false, usage_count: 0, revoked_at: null, created_at: '2026-11-30T00:00:00Z', last_used_at: null }
      }
      return route.fulfill({ json })
    })
    await page.goto(`/deep-scan-settings?tab=${platform.toLowerCase()}_agent`) // address of earlier versions
    await expect(page.getByRole('button', { name: new RegExp(`^${platform}`) })).toHaveAttribute('aria-pressed', 'true')
    const copy = page.getByRole('button', { name: 'Copy update command' })
    await expect(copy).toBeDisabled() // default test origin is HTTP
    await page.getByLabel('Public address of LanLens').fill('https://lanlens.example.test/base')
    await copy.click()
    const readClipboard = () => page.evaluate(() => (window as unknown as { clipboardFixture: string }).clipboardFixture)
    let command = await readClipboard()
    expect(command).toContain(platform === 'Linux' ? '--update-existing' : '-UpdateExisting')
    expect(command).toContain('https://lanlens.example.test/base/api/agents/')
    expect(command).not.toMatch(/enrollment.?token/i)
    expect(tokensCreated).toBe(0)
    await page.getByRole('button', { name: 'Create command' }).click()
    // The token is never on the screen unless asked for, but it is part of the copied command.
    const shown = page.getByTestId('agent-command')
    await expect(shown).toContainText('••••••••')
    await page.getByRole('button', { name: 'Copy command', exact: true }).click()
    expect(await readClipboard()).toContain('fixture-enrollment-token-not-a-secret')
    await expect(shown).not.toContainText('fixture-enrollment-token')
    await page.getByRole('button', { name: 'Show the full command', exact: true }).click()
    await expect(shown).toContainText('fixture-enrollment-token-not-a-secret')
    await copy.click()
    command = await readClipboard()
    expect(command).not.toContain('fixture-enrollment-token-not-a-secret')
    expect(command).not.toMatch(/enrollment.?token/i)
    expect(tokensCreated).toBe(1)
  })
}

test('a reusable installation token is available for a long-lived Windows and Linux rollout', async ({ page }) => {
  let payload: Record<string, unknown> | undefined
  await page.addInitScript(() => localStorage.setItem('lanlens.language', 'en'))
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname
    if (!path.startsWith('/api/')) return route.fallback()
    if (path === '/api/auth/me') return route.fulfill({ json: { username: 'admin', force_password_change: false } })
    if (path === '/api/settings') return route.fulfill({ json: { advanced_view_enabled: true, show_vsphere: false, show_build_info: false } })
    if (path === '/api/settings/update/check') return route.fulfill({ json: { update_available: false } })
    if (path === '/api/devices') return route.fulfill({ json: { items: [], total: 0 } })
    if (path === '/api/notifications/unread-count') return route.fulfill({ json: { count: 0 } })
    if (path === '/api/agents/overview') return route.fulfill({ json: { items: [], item_total: 0 } })
    if (path === '/api/agents/enrollment-tokens' && route.request().method() === 'POST') {
      payload = route.request().postDataJSON() as Record<string, unknown>
      return route.fulfill({ json: { id: 1, name: 'fleet rollout', token: 'fixture-reusable-token-not-a-secret', expires_at: '2027-12-01T00:00:00Z', reusable: true, usage_count: 0, revoked_at: null, created_at: '2026-12-01T00:00:00Z', last_used_at: null } })
    }
    return route.fulfill({ json: [] })
  })

  await page.goto('/deep-scan-settings?tab=agents&view=install&platform=linux')
  await page.getByLabel('Public address of LanLens').fill('https://lanlens.example.test')
  await page.getByLabel('Valid for').selectOption('525600')
  await page.getByRole('button', { name: /^Several servers/ }).click()
  await page.getByRole('button', { name: 'Create command' }).click()
  await expect.poll(() => payload).toEqual(expect.objectContaining({ expires_in_minutes: 525600, reusable: true }))
  await expect(page.getByTestId('agent-command')).toContainText("--schedule-mode weekly --schedule-days '0,1,2,3,4,5,6' --schedule-time '05:00'")
  await expect(page.getByText('Enrolled with this command', { exact: true })).toBeVisible()
})
