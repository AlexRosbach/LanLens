import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { inventoryApi, type PatchDevice, type PatchFilters, type PatchInstallation, type PatchInventory, type PatchProduct } from '../api/inventory'
import { useI18n } from '../i18n'
import { useUiSettingsStore } from '../store/uiSettingsStore'

const PAGE_SIZE = 25
const EMPTY_FILTERS: PatchFilters = { search: '', device: '', patch: '', version: '', device_class: '', source: '', category: '', result: '', platform: '', days: '90' }
const TEXT_FILTERS = ['device', 'patch', 'version', 'device_class', 'source'] as const
const CATEGORIES = ['security_update', 'cumulative_update', 'servicing_stack_update', 'feature_update', 'driver_update', 'hotfix', 'update', 'upgrade'] as const
const RESULTS = ['succeeded', 'succeeded_with_errors', 'failed', 'aborted', 'in_progress', 'not_started', 'unknown'] as const
const PERIODS = ['30', '90', '365', ''] as const
const control = 'rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base disabled:opacity-40'

export default function Patches() {
  const { t } = useI18n()
  const enabled = useUiSettingsStore(s => s.advancedViewEnabled && s.showPatchesNav)
  const fetchSettings = useUiSettingsStore(s => s.fetchUiSettings)
  const [ready, setReady] = useState(false)
  const [filters, setFilters] = useState<PatchFilters>(EMPTY_FILTERS)
  const [applied, setApplied] = useState<PatchFilters>(EMPTY_FILTERS)
  const [groupBy, setGroupBy] = useState<'patch' | 'device'>('patch')
  const [page, setPage] = useState(0)
  const [refresh, setRefresh] = useState(0)
  const [data, setData] = useState<PatchInventory | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(false)
  const [selected, setSelected] = useState<PatchProduct | null>(null)
  const [selectedDevice, setSelectedDevice] = useState<PatchDevice | null>(null)
  const [detail, setDetail] = useState<PatchInventory | null>(null)
  const [detailPage, setDetailPage] = useState(0)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState(false)

  const filterLabels = {
    device: t('applications_filter_device'),
    patch: t('patches_filter_patch'),
    version: t('patches_version'),
    device_class: t('applications_filter_class'),
    source: t('applications_filter_source'),
  }
  const label = (key: string) => t(key as Parameters<typeof t>[0])
  const day = (value: string) => {
    if (!value) return '—'
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? value : value.length <= 10 ? new Date(`${value}T00:00:00`).toLocaleDateString() : date.toLocaleString()
  }

  function clearSelection() {
    setSelected(null); setSelectedDevice(null); setDetail(null); setDetailPage(0)
  }

  useEffect(() => {
    let active = true
    fetchSettings().catch(() => {}).finally(() => { if (active) setReady(true) })
    return () => { active = false }
  }, [fetchSettings])
  useEffect(() => {
    if (filters === applied) return
    const timer = window.setTimeout(() => {
      setApplied(filters)
      setPage(0)
      clearSelection()
    }, 300)
    return () => window.clearTimeout(timer)
  }, [filters, applied])
  useEffect(() => {
    if (!ready || !enabled) return
    let active = true
    setLoading(true); setError(false)
    inventoryApi.patches({ ...applied, group_by: groupBy, offset: page * PAGE_SIZE, limit: PAGE_SIZE })
      .then(r => { if (active) setData(r) })
      .catch(() => { if (active) { setError(true); setData(null) } })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [ready, enabled, applied, page, refresh, groupBy])
  useEffect(() => {
    if (!ready || !enabled || (!selected && !selectedDevice)) return
    let active = true
    setDetail(null); setDetailLoading(true); setDetailError(false)
    inventoryApi.patches({ ...applied, patch_id: selected?.id, selected_device_id: selectedDevice?.id, offset: detailPage * PAGE_SIZE, limit: PAGE_SIZE })
      .then(r => { if (active) setDetail(r) })
      .catch(() => { if (active) setDetailError(true) })
      .finally(() => { if (active) setDetailLoading(false) })
    return () => { active = false }
  }, [ready, enabled, selected, selectedDevice, detailPage, refresh, applied])

  if (!ready) return <p className="text-text-muted">{t('patches_loading')}</p>
  if (!enabled) return <p className="text-text-muted">{t('patches_disabled')} <Link className="text-primary" to="/settings">{t('nav_settings')}</Link></p>

  const failures = (count: number) => count > 0
    ? <span className="rounded bg-danger/10 px-2 py-0.5 text-danger">{t('patch_failed_count', { count })}</span>
    : <span className="text-text-muted">—</span>
  const versions = (row: PatchInstallation) => row.previous_version ? `${row.previous_version} → ${row.version}` : row.version || row.kb || '—'
  const outcome = (row: PatchInstallation) => <span className={row.result === 'failed' || row.result === 'aborted' ? 'text-danger' : 'text-text-muted'}>
    {label(`patch_result_${row.result}`)}{row.operation === 'uninstall' ? ` · ${t('patch_category_remove')}` : ''}</span>
  const detailPaging = detail && <div className="flex gap-3 items-center text-sm text-text-muted">
    <button className={control} disabled={detailPage === 0} onClick={() => setDetailPage(p => p - 1)}>{t('applications_previous')}</button>
    <span>{detailPage + 1} / {Math.max(1, Math.ceil(detail.total / PAGE_SIZE))}</span>
    <button className={control} disabled={(detailPage + 1) * PAGE_SIZE >= detail.total} onClick={() => setDetailPage(p => p + 1)}>{t('applications_next')}</button>
  </div>

  return <div className="space-y-5">
    <div><h1 className="text-xl font-bold text-text-base">{t('nav_patches')}</h1><p className="text-sm text-text-muted">{t('show_patches_nav_hint')}</p></div>
    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
      {[[t('patches_products'), data?.patch_count], [t('patches_devices'), data?.device_count], [t('applications_installations'), data?.installation_count]].map(([title, count]) =>
        <div key={title} className="rounded-xl border border-border bg-surface p-4"><p className="text-xs text-text-muted">{title}</p><p className="text-2xl font-semibold text-text-base">{count ?? '—'}</p></div>)}
    </div>
    <section className="rounded-xl border border-border bg-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="font-semibold text-text-base">{t('applications_filters')}</h2>
        <div className="ml-auto flex gap-2">
          <button className={control} disabled={JSON.stringify(filters) === JSON.stringify(EMPTY_FILTERS)} onClick={() => setFilters({ ...EMPTY_FILTERS })}>{t('applications_reset_filters')}</button>
          <button className={control} onClick={() => setRefresh(v => v + 1)}>{t('applications_refresh')}</button>
        </div>
      </div>
      <input className={control + ' w-full'} aria-label={t('patches_search')} placeholder={t('patches_search')} maxLength={200} value={filters.search} onChange={e => setFilters(prev => ({ ...prev, search: e.target.value }))} />
      <div className="grid gap-3 grid-cols-1 sm:grid-cols-2 xl:grid-cols-5">
        {TEXT_FILTERS.map(key => <label key={key} className="flex flex-col gap-1 text-xs text-text-muted">
          {filterLabels[key]}
          <input className={control + ' w-full'} value={filters[key]} maxLength={200} onChange={e => setFilters(prev => ({ ...prev, [key]: e.target.value }))} />
        </label>)}
        <label className="flex flex-col gap-1 text-xs text-text-muted">{t('patches_period')}
          <select className={control} value={filters.days} onChange={e => setFilters(prev => ({ ...prev, days: e.target.value }))}>
            {PERIODS.map(value => <option key={value} value={value}>{value ? t('patches_period_days', { count: value }) : t('patches_period_all')}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-text-muted">{t('patches_platform')}
          <select className={control} value={filters.platform} onChange={e => setFilters(prev => ({ ...prev, platform: e.target.value }))}>
            <option value="">{t('application_catalog_all')}</option><option value="windows">Windows</option><option value="linux">Linux</option>
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-text-muted">{t('patch_col_type')}
          <select className={control} value={filters.category} onChange={e => setFilters(prev => ({ ...prev, category: e.target.value }))}>
            <option value="">{t('application_catalog_all')}</option>{CATEGORIES.map(value => <option key={value} value={value}>{label(`patch_category_${value}`)}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-text-muted">{t('patch_col_result')}
          <select className={control} value={filters.result} onChange={e => setFilters(prev => ({ ...prev, result: e.target.value }))}>
            <option value="">{t('application_catalog_all')}</option>{RESULTS.map(value => <option key={value} value={value}>{label(`patch_result_${value}`)}</option>)}
          </select>
        </label>
      </div>
    </section>
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-sm text-text-muted">{t('applications_group_by')}</span>
      {(['patch', 'device'] as const).map(mode => <button key={mode} aria-pressed={groupBy === mode}
        className={control + (groupBy === mode ? ' border-primary text-primary' : '')}
        onClick={() => { setGroupBy(mode); setPage(0); setData(null); clearSelection() }}>
        {t(mode === 'patch' ? 'nav_patches' : 'applications_group_devices')}
      </button>)}
    </div>
    {error && <p role="alert" className="text-danger">{t('patches_load_failed')}</p>}
    {loading && <p className="text-text-muted">{t('patches_loading')}</p>}
    {!loading && !error && data?.total === 0 && <p className="text-text-muted">{t('patches_empty')}</p>}
    {!!data?.omitted_packages && <p className="text-sm text-text-muted">{t('patches_omitted', { count: data.omitted_packages })}</p>}
    {groupBy === 'device' && !!data?.devices.length && <div className="rounded-xl border border-border bg-surface overflow-x-auto">
      <table className="w-full text-left text-sm"><thead className="text-text-muted"><tr>
        {[t('col_device'), 'IP', t('applications_filter_class'), t('patches_products'), t('patches_last'), t('patch_result_failed'), t('patch_reboot_required')].map(h => <th className="p-3" key={h}>{h}</th>)}
      </tr></thead><tbody className="divide-y divide-border">{data.devices.map(d => <tr key={d.id}>
        <td className="p-3"><button className="text-primary font-medium text-left hover:underline" aria-expanded={selectedDevice?.id === d.id}
          onClick={() => { setSelectedDevice(selectedDevice?.id === d.id ? null : d); setSelected(null); setDetail(null); setDetailPage(0) }}>{selectedDevice?.id === d.id ? '▾ ' : '▸ '}{d.name}</button></td>
        <td className="p-3 text-text-muted">{d.ip_address || '—'}</td><td className="p-3 text-text-muted">{d.device_class || '—'}</td>
        <td className="p-3 text-text-base">{d.patch_count}</td><td className="p-3 text-text-muted">{day(d.last_installed_at)}</td>
        <td className="p-3">{failures(d.failed_count)}</td>
        <td className="p-3 text-text-muted">{d.reboot_required === null ? '—' : d.reboot_required ? t('patches_yes') : t('patches_no')}</td>
      </tr>)}</tbody></table></div>}
    {groupBy === 'patch' && !!data?.patches.length && <div className="rounded-xl border border-border bg-surface overflow-x-auto">
      <table className="w-full text-sm text-left"><thead className="text-text-muted"><tr>
        {[t('patches_filter_patch'), t('patch_col_type'), t('patches_platform'), t('patches_version'), t('applications_installations'), t('patches_last'), t('patch_result_failed')].map(h => <th className="p-3" key={h}>{h}</th>)}
      </tr></thead><tbody className="divide-y divide-border">{data.patches.flatMap(p => [<tr key={p.id}>
        <td className="p-3"><button className="text-primary font-medium text-left hover:underline" aria-expanded={selected?.id === p.id}
          onClick={() => { setSelected(selected?.id === p.id ? null : p); setSelectedDevice(null); setDetail(null); setDetailPage(0) }}>{selected?.id === p.id ? '▾ ' : '▸ '}{p.name}</button></td>
        <td className="p-3 text-text-muted">{label(`patch_category_${p.category}`)}</td>
        <td className="p-3 text-text-muted">{p.platform === 'windows' ? 'Windows' : 'Linux'}</td>
        <td className="p-3 text-text-muted">{p.kb || p.versions.slice(0, 3).join(', ') || '—'}{p.versions.length > 3 && ' …'}</td>
        <td className="p-3 text-text-base">{p.installation_count} / {p.device_count} {t('col_device')}</td>
        <td className="p-3 text-text-muted">{day(p.last_installed_at)}</td><td className="p-3">{failures(p.failed_count)}</td>
      </tr>, selected?.id === p.id && <tr key={p.id + '-details'} className="bg-surface2/50"><td colSpan={7} className="p-4">
        <div className="space-y-3" role="region" aria-label={`${p.name} – ${t('applications_installations')}`}>
          {detailError && <p role="alert" className="text-danger">{t('patches_load_failed')}</p>}
          {detailLoading && <p className="text-text-muted">{t('patches_loading')}</p>}
          {detail && <><div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-text-muted"><tr>
            {[t('col_device'), 'IP', t('patches_version'), t('patches_installed_at'), t('patch_col_result')].map(h => <th key={h} className="p-2">{h}</th>)}
          </tr></thead><tbody className="divide-y divide-border">{detail.installations.map((row, index) => <tr key={index}>
            <td className="p-2"><Link className="text-primary hover:underline" to={'/devices/' + row.device_id}>{row.device_name}</Link></td>
            <td className="p-2 text-text-muted">{row.ip_address || '—'}</td><td className="p-2 text-text-base">{versions(row)}</td>
            <td className="p-2 text-text-muted">{day(row.installed_at)}</td><td className="p-2">{outcome(row)}</td>
          </tr>)}</tbody></table></div>{detailPaging}</>}
        </div>
      </td></tr>].filter(Boolean))}</tbody></table></div>}
    {data && <div className="flex items-center gap-3 text-sm text-text-muted">
      <button className={control} disabled={loading || page === 0} onClick={() => { setPage(p => p - 1); clearSelection() }}>{t('applications_previous')}</button>
      <span>{t('applications_page')} {page + 1} / {Math.max(1, Math.ceil(data.total / PAGE_SIZE))}</span>
      <button className={control} disabled={loading || (page + 1) * PAGE_SIZE >= data.total} onClick={() => { setPage(p => p + 1); clearSelection() }}>{t('applications_next')}</button>
    </div>}
    {selectedDevice && <section className="rounded-xl border border-border bg-surface p-4 space-y-3">
      <div className="flex items-center justify-between"><h2 className="font-semibold text-text-base"><Link className="text-primary hover:underline" to={'/devices/' + selectedDevice.id}>{selectedDevice.name}</Link> — {t('nav_patches')}</h2><button aria-label="Close" className={control} onClick={clearSelection}>×</button></div>
      {detailLoading && <p className="text-text-muted">{t('patches_loading')}</p>}
      {detailError && <p role="alert" className="text-danger">{t('patches_load_failed')}</p>}
      {detail && <><div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-text-muted"><tr>
        {[t('patches_filter_patch'), t('patch_col_type'), t('patches_version'), t('patches_installed_at'), t('patch_col_result')].map(h => <th key={h} className="p-2">{h}</th>)}
      </tr></thead><tbody className="divide-y divide-border">{detail.installations.map((row, index) => <tr key={index}>
        <td className="p-2 text-text-base">{row.patch_name}</td><td className="p-2 text-text-muted">{label(`patch_category_${row.category}`)}</td>
        <td className="p-2 text-text-muted">{versions(row)}</td><td className="p-2 text-text-muted">{day(row.installed_at)}</td><td className="p-2">{outcome(row)}</td>
      </tr>)}</tbody></table></div>{detailPaging}</>}
    </section>}
  </div>
}
