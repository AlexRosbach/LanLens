import { expect, test, type Page } from '@playwright/test'

const now = '2026-12-20T06:00:00Z'
const FLAGS = { show_certificates_nav: true, show_traffic_nav: true, show_ai_analysis_nav: true, show_device_type_estimates: true }
const certificate = (id: string, name: string, status: string, until: string, extra = {}) => ({
  id, sha256: id.repeat(64), thumbprint: 'AB'.repeat(20), common_name: name, subject: `CN=${name}`, issuer: 'CN=Example Issuing CA', serial: '4F', not_before: '2026-01-01T00:00:00Z',
  not_after: until, sans: [name], purposes: ['server_auth'], is_ca: false, self_signed: false, key_algorithm: 'RSA', key_size: 2048, curve: null, signature_algorithm: 'SHA256-RSA', status,
  days_left: 1, friendly_name: null, has_private_key: true, device_id: 7, device_name: 'srv-web01', ip_address: '192.0.2.21', segment_name: 'Data center', sources: ['device'], stores: ['My'], endpoints: ['192.0.2.21:443'], ...extra,
})
const host = (id: number, name: string) => ({ address: `192.0.2.${id}`, name, device_id: id, device_class: 'Server', segment_name: 'Data center', internet: false })
const outside = { address: null, name: 'Internet', device_id: null, device_class: null, segment_name: null, internet: true }

async function setup(page: Page, role = 'admin', flags: Partial<typeof FLAGS> = FLAGS) {
  const requests: { method: string; url: URL; body: unknown }[] = []
  const reply = (pattern: RegExp, json: unknown) => page.route(pattern, route => {
    const request = route.request()
    requests.push({ method: request.method(), url: new URL(request.url()), body: request.postDataJSON() })
    return route.fulfill({ json })
  })
  await page.route(/\/api\/auth\/me$/, route => route.fulfill({ json: { username: role, role, force_password_change: false } }))
  await page.route(/\/api\/settings$/, route => route.fulfill({ json: { advanced_view_enabled: true, ...flags, debug_log_level: 'warning', app_version: '1.8.1', build_code: 'test' } }))
  await page.route(/\/api\/notifications\/unread-count$/, route => route.fulfill({ json: { count: 0 } }))
  await page.route(/\/api\/client-errors$/, route => route.fulfill({ json: { ok: true } }))
  await reply(/\/api\/certificates(\?|$)/, { total: 2, devices: 1, summary: { total: 2, expired: 1, critical: 0, expiring: 0, valid: 1, not_yet_valid: 0 }, items: [
    certificate('a', 'old.example.test', 'expired', '2026-12-01T00:00:00Z', { unavailable_endpoints: ['192.0.2.21:443'], retained_at: now }), certificate('b', 'new.example.test', 'valid', '2027-12-01T00:00:00Z')] })
  await reply(/\/api\/certificates\/config$/, { endpoint_scan_enabled: false, expiry_notifications_enabled: false, idoit_sync_enabled: false, last_endpoint_scan_at: null })
  await reply(/\/api\/certificates\/cbom(\?|$)/, { total: 1, summary: { assets: 1, devices: 2, complete: 1, not_scanned: 1, weak: 1, weak_devices: 1, quantum_vulnerable: 1, quantum_vulnerable_devices: 1 },
    items: [{ kind: 'key', name: 'RSA-1024', issues: ['weak_key'], quantum_safe: false, device_count: 1, occurrences: 1, devices: [{ id: 7, name: 'srv-web01' }] }] })
  await reply(/\/api\/device-types(\?|$)/, { total: 1, counts: { pending: 1 }, items: [{ device_id: 9, name: 'npi3fa2c1', ip_address: '192.0.2.71', vendor: 'Hewlett Packard', device_class: 'Unknown', predicted_class: 'Printer', confidence: 0.94,
    review_status: 'pending', alternatives: [{ device_class: 'Unknown', probability: 0.06 }], evidence: [{ code: 'port', value: '9100', text: 'Port 9100', supports: true }], provider: 'rules', model_version: 'weighted-evidence-1', evaluated_at: now, reviewed_by: null }] })
  await reply(/\/api\/device-types\/review$/, { changed: 1 })
  const relation = { id: 1, client: host(11, 'srv-app01'), server: host(12, 'srv-db01'), service: 'PostgreSQL', port: 5432, protocol: 'TCP', bytes: 94_000_000, packets: 1, flows: 1, first_seen: now, last_seen: now, is_new: true }
  await reply(/\/api\/traffic\/relations\?/, { total: 2, summary: { relations: 2, hosts: 3, bytes: 95_000_000, new: 1 }, items: [relation, { ...relation, id: 2, server: outside, service: 'HTTPS', port: 443, bytes: 1_000_000, is_new: false }] })
  await reply(/\/api\/traffic\/timeline\?/, { points: [{ time: '2026-12-20T05:00:00Z', bytes: 5, flows: 1 }, { time: now, bytes: 10, flows: 1 }] })
  await reply(/\/api\/traffic\/map\?/, { omitted: 0, nodes: [{ id: 'device:11', ...host(11, 'srv-app01'), bytes: 95, serves: [] }, { id: 'device:12', ...host(12, 'srv-db01'), bytes: 94, serves: ['PostgreSQL'] }, { id: 'internet', ...outside, bytes: 1, serves: ['HTTPS'] }],
    edges: [{ source: 'device:11', target: 'device:12', bytes: 94, services: ['PostgreSQL'], is_new: true }, { source: 'device:11', target: 'internet', bytes: 1, services: ['HTTPS'], is_new: false }] })
  await reply(/\/api\/traffic\/status$/, { running: false, enabled: false, ports: [], error: null, overflow: 0, missing_templates: 0, rejected: [], exporters: [] })
  await reply(/\/api\/traffic\/config$/, { enabled: false, netflow_port: 2055, sflow_port: 6343, retention_days: 30, keep_external: false, notify_new_relations: false })
  await reply(/\/api\/traffic\/exporters$/, { id: 1 })
  const analysis = { id: 1, kind: 'anomalies', provider: 'ollama', model: 'llama3.1:8b', status: 'done', error: null, created_by: 'admin', created_at: now, finding_count: 1 }
  await reply(/\/api\/ai-analysis\/config$/, { provider: 'ollama', base_url: 'http://127.0.0.1:11434', model: 'llama3.1:8b', timeout_seconds: 120, allow_external: false, pseudonymize: true, has_api_key: false })
  await reply(/\/api\/ai-analysis(\?|$)/, { total: 1, items: [analysis] })
  await reply(/\/api\/ai-analysis\/1$/, { ...analysis, sent: { system: 'Instructions', data: { events: [] } }, evidence: { E1: { label: 'ports changed: 80 → 23, 80', device_id: 61, time: now } },
    result: { summary: 'One camera opened a port.', dropped: 0, findings: [{ title: 'cam-hof opened Telnet', explanation: 'Port 23 is new.', recommendation: 'Close it.', severity: 'high', confidence: 0.7, evidence: ['E1'] }] } })
  await reply(/\/api\/ai-analysis\/preview$/, { system: 'Instructions', data: { events: [{ ref: 'E1', device: 'D61' }] }, omitted: 0, characters: 512 })
  return requests
}

test('certificates list, details and encryption', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 980 })
  const requests = await setup(page)
  await page.goto('/certificates')
  const navigation = page.getByRole('complementary')
  for (const name of ['Certificates', 'Traffic', 'AI analysis', 'Device types']) await expect(navigation.getByRole('link', { name, exact: true })).toBeVisible()
  await expect(page.getByRole('row', { name: /old\.example\.test/ })).toContainText('Expired')
  await expect(page.getByRole('row', { name: /old\.example\.test/ })).toContainText('TLS check failed')
  await expect(page.getByRole('row', { name: /old\.example\.test/ })).toContainText('Last successful read')
  await page.screenshot({ path: testInfo.outputPath('certificates.png'), fullPage: true })
  await page.getByRole('button', { name: /old\.example\.test/ }).click()
  await expect(page.getByRole('dialog')).toContainText('Example Issuing CA')
  await expect(page.getByRole('dialog')).toContainText('TLS check failed')
  await expect(page.getByRole('dialog')).not.toContainText('Offered by')
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: /^Valid until/ }).click()
  await expect.poll(() => requests.some(item => item.url.searchParams.get('sort') === 'not_after')).toBe(true)
  await page.goto('/certificates?view=crypto')
  await expect(page.getByRole('row', { name: /RSA-1024/ })).toContainText('Key too short')
})

test('an estimate is confirmed for selected devices', async ({ page }, testInfo) => {
  const requests = await setup(page)
  await page.goto('/device-types')
  const row = page.getByRole('row', { name: /npi3fa2c1/ })
  await expect(row).toContainText('Printer')
  await row.getByRole('button', { name: /^Reasons/ }).click()
  await expect(page.getByRole('dialog')).toContainText('9100')
  await page.screenshot({ path: testInfo.outputPath('device-types.png') })
  await page.keyboard.press('Escape')
  await row.getByRole('checkbox').check()
  await page.getByRole('region').getByRole('button', { name: 'Confirm', exact: true }).click()
  await expect.poll(() => requests.find(item => item.url.pathname.endsWith('/device-types/review'))?.body).toEqual({ device_ids: [9], decision: 'accept' })
})

test('traffic shows connections, a map and its sources', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 980 })
  const requests = await setup(page)
  await page.goto('/traffic')
  await expect(page.getByRole('row', { name: /srv-db01/ })).toContainText('94 MB')
  await page.goto('/traffic?view=map')
  const map = page.getByTestId('traffic-map')
  await expect(map.getByRole('button')).toHaveCount(3)
  await page.screenshot({ path: testInfo.outputPath('traffic-map.png'), fullPage: true })
  await map.getByRole('button', { name: /srv-db01/ }).click()
  await expect(map.getByRole('button')).toHaveCount(2)
  await page.goto('/traffic?view=sources')
  await page.getByRole('button', { name: 'Add source' }).click()
  await page.getByRole('dialog').getByRole('textbox').first().fill('192.0.2.1')
  await page.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click()
  await expect.poll(() => requests.find(item => item.method === 'POST' && item.url.pathname.endsWith('/exporters'))?.body).toMatchObject({ address: '192.0.2.1', enabled: true })
})

test('AI analysis shows findings with evidence and what is sent', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 980 })
  await setup(page)
  await page.goto('/ai-analysis')
  const result = page.getByTestId('ai-result')
  await expect(result).toContainText('cam-hof opened Telnet')
  await expect(result.getByRole('link', { name: /ports changed/ })).toHaveAttribute('href', '/devices/61')
  await page.screenshot({ path: testInfo.outputPath('ai-analysis.png'), fullPage: true })
  await page.getByRole('button', { name: 'Show what is sent' }).click()
  await expect(page.getByRole('dialog')).toContainText('"ref": "E1"')
})

test('viewers see results without settings, and switched-off pages stay closed', async ({ page }) => {
  await setup(page, 'viewer', { show_ai_analysis_nav: true })
  await page.goto('/ai-analysis')
  await expect(page.getByTestId('ai-result')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Settings', exact: true })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Start analysis' })).toHaveCount(0)
  await expect(page.getByRole('complementary').getByRole('link', { name: 'Traffic', exact: true })).toHaveCount(0)
  await page.goto('/traffic')
  await expect(page.getByTestId('traffic-relations')).toHaveCount(0)
})
