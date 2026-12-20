import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { inventoryApi, type PatchDevice, type PatchInstallation, type PatchInventory, type PatchProduct } from '../api/inventory'
import Badge from '../components/ui/Badge'
import Drawer from '../components/ui/Drawer'
import { buttonLink, Cell, Empty, Facts, LoadError, Pager, Panel, SearchField, SelectField, Table, Two } from '../components/ui/kit'
import { sortParams, useSort } from '../components/ui/sorting'
import { useI18n, type TranslationKey } from '../i18n'
import { useUiSettingsStore } from '../store/uiSettingsStore'
import { formatPatchTime } from '../utils/patches'

const PAGE_SIZE = 25
const CATEGORIES = ['security_update', 'cumulative_update', 'servicing_stack_update', 'feature_update', 'driver_update', 'hotfix', 'update', 'upgrade'] as const
const RESULTS = ['failed', 'succeeded', 'succeeded_with_errors', 'aborted', 'in_progress', 'not_started', 'unknown'] as const
const FAILED = ['failed', 'aborted']
const FILTERS = { search: '', days: '30', result: '', platform: '', category: '' }

const system = (platform: string) => platform === 'windows' ? 'Windows' : 'Linux'

export default function Patches() {
  const { t, lang } = useI18n()
  const navigate = useNavigate()
  const enabled = useUiSettingsStore((state) => state.advancedViewEnabled && state.showPatchesNav)
  const fetchSettings = useUiSettingsStore((state) => state.fetchUiSettings)
  const [params] = useSearchParams()
  const byDevice = params.get('view') === 'device'
  const [ready, setReady] = useState(false)
  const [filters, setFilters] = useState(FILTERS)
  const [page, setPage] = useState(1)
  const patchSort = useSort(() => setPage(1)), deviceSort = useSort(() => setPage(1))
  const sort = byDevice ? deviceSort.state : patchSort.state
  const [data, setData] = useState<PatchInventory | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  const [selected, setSelected] = useState<{ patch?: PatchProduct; device?: PatchDevice } | null>(null)

  useEffect(() => {
    let active = true
    fetchSettings().catch(() => {}).finally(() => { if (active) setReady(true) })
    return () => { active = false }
  }, [fetchSettings])
  useEffect(() => {
    if (!ready || !enabled) return
    let active = true
    inventoryApi.patches({ ...filters, group_by: byDevice ? 'device' : 'patch', ...sortParams(sort), offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE })
      .then((result) => { if (active) { setData(result); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [ready, enabled, filters, page, byDevice, retry, sort])

  if (!ready) return <p className="text-sm text-text-muted">{t('patches_loading')}</p>
  if (!enabled) return <p className="text-text-muted">{t('patches_disabled')} <Link className="text-accent underline" to="/settings">{t('nav_settings')}</Link></p>

  const number = (value: number) => value.toLocaleString(lang)
  const filter = (change: Partial<typeof FILTERS>) => { setFilters((current) => ({ ...current, ...change })); setPage(1) }
  const category = (value: string) => t(`patch_category_${value}` as TranslationKey)
  const summary = data?.summary
  // A list of the other view must not flash up before its own data arrives.
  const rows = !data ? null : byDevice ? data.devices : data.patches

  const facts = summary && [
    { label: t('pt_devices'), value: summary.devices, hint: t('pt_devices_hint') },
    { label: t('pt_patched'), value: summary.patched, hint: t('pt_percent', { value: summary.devices ? Math.round(summary.patched / summary.devices * 100) : 0 }) },
    { label: t('pt_failed'), value: summary.failed, hint: t('pt_failed_hint'), tone: 'text-danger' },
    { label: t('pt_reboot'), value: summary.reboot_required, hint: t('pt_reboot_hint'), tone: 'text-warning' },
  ]

  return (
    <div className="mx-auto max-w-[1280px] space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-text-base">{t('nav_patches')}</h1>
        <p className="mt-1 text-sm text-text-muted">{t('pt_intro')}</p>
      </div>
      {summary?.devices === 0 ? <Empty title={t('pt_no_data')} hint={t('pt_no_data_hint')} /> : <>
        {facts && (
          <Panel className="flex flex-wrap gap-x-6 gap-y-5">
            {facts.map((fact) => (
              <div key={fact.label} className="flex-1 basis-44" data-testid="patch-fact">
                <p className="text-[13px] text-text-muted">{fact.label}</p>
                <p className={`mt-1 text-[28px] font-bold leading-tight tabular-nums ${fact.value && fact.tone ? fact.tone : 'text-text-base'}`}>{number(fact.value)}</p>
                <p className="mt-1 text-[13px] text-text-muted">{fact.hint}</p>
              </div>
            ))}
          </Panel>
        )}
        <nav aria-label={t('ds_view')} className="flex gap-1">
          {([[false, t('pt_by_patch'), '/patches'], [true, t('pt_by_device'), '/patches?view=device']] as const).map(([device, text, to]) => (
            <Link key={to} to={to} aria-current={byDevice === device ? 'page' : undefined} onClick={() => setPage(1)}
              className={`rounded-lg px-3.5 py-2 text-sm ${byDevice === device ? 'bg-surface2 font-semibold text-text-base' : 'font-medium text-text-muted hover:text-text-base'}`}>{text}</Link>
          ))}
        </nav>
        <div className="flex flex-wrap items-end gap-3">
          <SearchField value={filters.search} placeholder={t('pt_search')} wrapper="flex-[2_1_240px]" onSearch={(search) => filter({ search })} />
          <SelectField label={t('pt_period')} value={filters.days} wrapper="flex-[1_1_150px]" onChange={(event) => filter({ days: event.target.value })}
            options={[['30', t('pt_days', { count: 30 })], ['90', t('pt_days', { count: 90 })], ['365', t('pt_year')], ['', t('pt_everything')]]} />
          <SelectField label={t('patch_col_result')} value={filters.result} wrapper="flex-[1_1_140px]" onChange={(event) => filter({ result: event.target.value })}
            options={[['', t('ds_all')], ...RESULTS.map((value) => [value, t(`patch_result_${value}` as TranslationKey)] as const)]} />
          <SelectField label={t('patches_platform')} value={filters.platform} wrapper="flex-[1_1_120px]" onChange={(event) => filter({ platform: event.target.value })} options={[['', t('ds_all')], ['windows', 'Windows'], ['linux', 'Linux']]} />
          <SelectField label={t('patch_col_type')} value={filters.category} wrapper="flex-[1_1_160px]" onChange={(event) => filter({ category: event.target.value })}
            options={[['', t('ds_all')], ...CATEGORIES.map((value) => [value, category(value)] as const)]} />
        </div>
        {failed ? <LoadError onRetry={() => setRetry((value) => value + 1)} /> : !data || !rows ? <p className="text-sm text-text-muted">{t('patches_loading')}</p> : <>
          {data.total === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('pt_none')}</p> : byDevice ? (
            <Table sort={deviceSort} testId="patch-devices" minWidth={860} columns={[{ sortKey: 'name', label: t('col_device') }, { sortKey: 'segment_name', label: t('agent_col_location') }, { sortKey: 'last_installed_at', label: t('pt_last_patch') }, { sortKey: 'patch_count', label: t('pt_count'), align: 'right' }, { sortKey: 'state', label: t('ds_state') }]}>
              {data.devices.map((device) => (
                <tr key={device.id}>
                  <Cell><button type="button" className="text-left" onClick={() => setSelected({ device })}><Two title={<span className="hover:text-accent hover:underline">{device.name}</span>} sub={[device.device_class, device.ip_address !== device.name && device.ip_address].filter(Boolean).join(' · ')} /></button></Cell>
                  <Cell>{device.segment_name ?? t('agent_unassigned')}</Cell>
                  <Cell>{formatPatchTime(device.last_installed_at, lang)}</Cell>
                  <Cell align="right">{number(device.patch_count)}</Cell>
                  <Cell><div className="flex flex-wrap gap-1.5">
                    {device.unresolved_count > 0 && <Badge variant="danger">{t('pt_missing_on', { count: number(device.unresolved_count) })}</Badge>}
                    {device.reboot_required && <Badge variant="warning">{t('pt_reboot')}</Badge>}
                    {!device.unresolved_count && !device.reboot_required && <Badge variant="success">{t('pt_current')}</Badge>}
                  </div></Cell>
                </tr>
              ))}
            </Table>
          ) : (
            <Table sort={patchSort} testId="patch-list" minWidth={920} columns={[{ sortKey: 'name', label: t('pt_patch'), className: 'w-[36%]' }, { sortKey: 'platform', label: t('patches_platform') }, { sortKey: 'category', label: t('patch_col_type') }, { sortKey: 'installed_on', label: t('pt_success_on'), align: 'right' }, { sortKey: 'last_installed_at', label: t('pt_latest') }, { sortKey: 'state', label: t('patch_col_result') }]}>
              {data.patches.map((patch) => {
                const missing = patch.device_count - patch.succeeded_device_count
                return (
                  <tr key={patch.id}>
                    <Cell><button type="button" className="text-left" onClick={() => setSelected({ patch })}><Two title={<span className="hover:text-accent hover:underline">{patch.name}</span>} sub={patch.kb || [...patch.versions].slice(-3).join(', ') + (patch.versions.length > 3 ? ' …' : '')} /></button></Cell>
                    <Cell>{system(patch.platform)}</Cell>
                    <Cell>{category(patch.category)}</Cell>
                    <Cell align="right">{t('pt_of', { count: number(patch.succeeded_device_count), total: number(patch.device_count) })}</Cell>
                    <Cell>{formatPatchTime(patch.last_installed_at, lang)}</Cell>
                    <Cell>{missing === 0 ? <Badge variant="success">{t('pt_installed')}</Badge> : patch.failed_count > 0 ? <Badge variant="danger">{t('pt_missing_on', { count: number(missing) })}</Badge> : <Badge>{t('patch_result_in_progress')}</Badge>}</Cell>
                  </tr>
                )
              })}
            </Table>
          )}
          <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t(byDevice ? 'pt_shown_devices' : 'pt_shown_patches', { shown: rows.length, total: number(data.total) })} />
          {data.omitted_packages > 0 && <p className="text-[13px] text-text-muted">{t('patches_omitted', { count: data.omitted_packages })}</p>}
        </>}
      </>}
      {selected && <PatchDrawer key={selected.patch?.id ?? selected.device?.id} {...selected} days={filters.days} onClose={() => setSelected(null)} onOpenDevice={(id) => navigate(`/devices/${id}?tab=patches`)} />}
    </div>
  )
}

/** Every attempt of one patch, or every patch of one device, failures first. */
function PatchDrawer({ patch, device, days, onClose, onOpenDevice }: { patch?: PatchProduct; device?: PatchDevice; days: string; onClose: () => void; onOpenDevice: (id: number) => void }) {
  const { t, lang } = useI18n()
  const [page, setPage] = useState(1)
  const [data, setData] = useState<PatchInventory | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let active = true
    inventoryApi.patches({ days, patch_id: patch?.id, selected_device_id: device?.id, offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE })
      .then((result) => { if (active) { setData(result); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [patch?.id, device?.id, days, page, retry])

  const category = (value: string) => t(`patch_category_${value}` as TranslationKey)
  const entry = (row: PatchInstallation, index: number) => {
    const bad = FAILED.includes(row.result)
    const version = row.previous_version ? `${row.previous_version} → ${row.version}` : row.version
    return (
      <li key={`${row.device_id}-${row.patch_id}-${row.installed_at}-${index}`} className="flex items-center justify-between gap-3 py-2.5">
        <Two title={patch ? row.device_name : row.patch_name} to={patch ? `/devices/${row.device_id}?tab=patches` : undefined} sub={<>{version && <span className="block break-words">{version}</span>}{[!patch && row.kb, formatPatchTime(row.installed_at, lang)].filter(Boolean).join(' · ')}</>} />
        <Badge variant={bad ? 'danger' : row.result.startsWith('succeeded') ? 'success' : 'muted'}>{row.operation === 'uninstall' ? category('remove') : t(`patch_result_${row.result}` as TranslationKey)}</Badge>
      </li>
    )
  }
  const rows = data?.installations ?? []
  const groups = patch ? [[t('pt_failed_group'), rows.filter((row) => FAILED.includes(row.result))], [t('pt_ok_group'), rows.filter((row) => !FAILED.includes(row.result))]] as const : [[t('nav_patches'), rows]] as const

  return (
    <Drawer onClose={onClose} title={patch?.name ?? device?.name ?? ''} subtitle={patch ? patch.kb || system(patch.platform) : [device?.device_class, device?.ip_address].filter(Boolean).join(' · ')}
      footer={device && <button type="button" className={buttonLink.primary} onClick={() => onOpenDevice(device.id)}>{t('pt_open_device')}</button>}>
      {patch ? <Facts items={[
        [t('patch_col_type'), category(patch.category)],
        [t('pt_success_on'), t('pt_of', { count: patch.succeeded_device_count.toLocaleString(lang), total: patch.device_count.toLocaleString(lang) })],
        [t('pt_latest'), formatPatchTime(patch.last_installed_at, lang)],
        ...(patch.versions.length ? [[t('pt_versions'), patch.versions.join(', ')] as [string, string]] : []),
      ]} /> : device && <Facts items={[
        [t('pt_last_patch'), formatPatchTime(device.last_installed_at, lang)],
        [t('pt_reboot'), device.reboot_required === null ? '–' : t(device.reboot_required ? 'patches_yes' : 'patches_no')],
      ]} />}
      {failed ? <LoadError onRetry={() => setRetry((value) => value + 1)} /> : !data ? <p className="text-sm text-text-muted">{t('patches_loading')}</p>
        : groups.map(([title, items]) => items.length > 0 && (
          <section key={title}>
            <h3 className="text-[15px] font-semibold text-text-base">{title}</h3>
            <ul className="divide-y divide-border">{items.map(entry)}</ul>
          </section>
        ))}
      {data && <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t('pt_shown_installs', { shown: rows.length, total: data.total.toLocaleString(lang) })} />}
    </Drawer>
  )
}
