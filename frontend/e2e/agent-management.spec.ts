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
      if (path === '/api/agents/enrollment-tokens' && route.request().method() === 'POST') {
        tokensCreated++
        json = { id: 1, name: 'fixture', token: 'fixture-enrollment-token-not-a-secret', expires_at: null, revoked_at: null, created_at: '2026-11-30T00:00:00Z', last_used_at: null }
      }
      return route.fulfill({ json })
    })
    await page.goto('/deep-scan-settings')
    await page.getByRole('button', { name: `${platform} Agent`, exact: true }).click()
    const copy = page.getByRole('button', { name: 'Copy command for existing installation' })
    await expect(copy).toBeDisabled() // default test origin is HTTP
    await page.getByLabel('Public LanLens HTTPS URL').fill('https://lanlens.example.test/base')
    await copy.click()
    const readClipboard = () => page.evaluate(() => (window as unknown as { clipboardFixture: string }).clipboardFixture)
    let command = await readClipboard()
    expect(command).toContain(platform === 'Linux' ? '--update-existing' : '-UpdateExisting')
    expect(command).toContain('https://lanlens.example.test/base/api/agents/')
    expect(command).not.toMatch(/enrollment.?token/i)
    expect(tokensCreated).toBe(0)
    await page.getByRole('button', { name: 'Create new installation command' }).click()
    await expect(page.getByRole('button', { name: 'Copy installation command', exact: true })).toBeVisible()
    await copy.click()
    command = await readClipboard()
    expect(command).not.toContain('fixture-enrollment-token-not-a-secret')
    expect(command).not.toMatch(/enrollment.?token/i)
    expect(tokensCreated).toBe(1)
  })
}
