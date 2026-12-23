import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { deviceTypesApi, type EstimateConfig, type EstimateRow } from '../api/insights'
import EstimateDetails, { EstimateDecision, percent } from '../components/insights/EstimateDetails'
import { FeatureGate, Note, PageTitle, useIsAdmin } from '../components/insights/shared'
import Button from '../components/ui/Button'
import Drawer from '../components/ui/Drawer'
import { Cell, CheckField, Empty, errorDetail, Icon, LoadError, Pager, SearchField, SelectField, Table, TextField, Two } from '../components/ui/kit'
import { sortParams, useSort } from '../components/ui/sorting'
import { useI18n } from '../i18n'

const PAGE_SIZE = 25
const STATES = ['pending', 'differs', 'unknown', 'documented', 'accepted', 'applied', 'rejected'] as const

export default function DeviceTypes() {
  return <FeatureGate feature="show_device_type_estimates"><Review /></FeatureGate>
}

function Review() {
  const { t, lang } = useI18n()
  const admin = useIsAdmin()
  const [filters, setFilters] = useState<{ status: string; search: string }>({ status: 'pending', search: '' })
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [data, setData] = useState<{ items: EstimateRow[]; total: number; counts: Record<string, number> } | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [open, setOpen] = useState<EstimateRow | null>(null)
  const [settings, setSettings] = useState(false)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    let active = true
    deviceTypesApi.list({ ...filters, ...sortParams(sort.state), offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE }).then((result) => {
      if (!active) return
      setData(result); setFailed(false)
      // Decisions can empty the last page.
      if (result.items.length === 0 && page > 1) setPage(1)
    }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [filters, page, sort.state, retry])

  const reload = () => { setSelected(new Set()); setOpen(null); setRetry((value) => value + 1) }
  async function run(action: () => Promise<string>) {
    setBusy(true)
    try { toast.success(await action()); reload() } catch (error) { toast.error(errorDetail(error) ?? t('in_failed')) } finally { setBusy(false) }
  }
  const decide = (decision: 'accept' | 'reject') => run(async () => t('dt_changed', { count: (await deviceTypesApi.review([...selected], decision)).changed }))
  const filter = (change: Partial<typeof filters>) => { setFilters((current) => ({ ...current, ...change })); setPage(1); setSelected(new Set()) }
  const toggle = (ids: number[], on: boolean) => setSelected((current) => { const next = new Set(current); ids.forEach((id) => { if (on) next.add(id); else next.delete(id) }); return next })
  const pageIds = data?.items.filter((row) => row.predicted_class !== 'Unknown').map((row) => row.device_id) ?? []
  const checkbox = (label: string, ids: number[]) => <input type="checkbox" className="h-4 w-4 accent-primary" aria-label={label} disabled={ids.length === 0} checked={ids.length > 0 && ids.every((id) => selected.has(id))} onChange={(event) => toggle(ids, event.target.checked)} />

  return (
    <div className="mx-auto max-w-[1280px] space-y-5">
      <PageTitle title={t('nav_device_types')} intro={t('dt_intro')}>
        {admin && <Button variant="outline" onClick={() => setSettings(true)}>{t('in_settings')}</Button>}
        <Button loading={busy} onClick={() => void run(async () => t('dt_recalculated', { count: (await deviceTypesApi.recalculate()).evaluated }))}><Icon name="refresh" />{t('dt_recalculate')}</Button>
      </PageTitle>
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={filters.search} placeholder={t('ds_ag_search')} wrapper="flex-[2_1_240px]" onSearch={(search) => filter({ search })} />
        <SelectField label={t('ds_state')} value={filters.status} wrapper="flex-[1_1_220px]" onChange={(event) => filter({ status: event.target.value })}
          options={[...STATES.map((state) => [state, `${t(`dt_${state}`)} (${(data?.counts[state] ?? 0).toLocaleString(lang)})`] as const), ['', t('ds_all')]]} />
      </div>
      {selected.size > 0 && (
        <div role="region" aria-label={t('agent_bulk_actions')} className="flex flex-wrap items-center gap-3 rounded-xl border border-primary/40 bg-surface2 px-4 py-2.5 text-sm">
          <span className="font-semibold text-text-base">{t('dt_selected', { count: selected.size })}</span>
          <div className="ml-auto flex gap-2">
            <Button size="sm" disabled={busy} onClick={() => void decide('accept')}>{t('dt_accept')}</Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void decide('reject')}>{t('dt_reject')}</Button>
          </div>
        </div>
      )}
      {failed ? <LoadError onRetry={() => setRetry((value) => value + 1)} /> : !data ? <p className="text-sm text-text-muted">{t('loading')}</p> : data.total === 0
        ? filters.status === 'pending' && !filters.search ? <Empty title={t('dt_none_pending')} hint={t('dt_none_pending_hint')} /> : <Note>{t('in_none')}</Note> : <>
          <Table sort={sort} testId="device-types" minWidth={860} columns={[<span key="select">{checkbox(t('dt_select_page'), pageIds)}</span>, { sortKey: 'name', label: t('col_device') }, { label: t('col_vendor') }, { sortKey: 'device_class', label: t('dt_documented_type') }, { sortKey: 'predicted_class', label: t('dt_estimate') }, { sortKey: 'confidence', label: t('dt_probability'), align: 'right' }, { label: t('dt_reasons'), hidden: true }]}>
            {data.items.map((row) => (
              <tr key={row.device_id} className={selected.has(row.device_id) ? 'bg-surface2' : ''}>
                <Cell className="w-10">{row.predicted_class !== 'Unknown' && checkbox(t('dt_select', { name: row.name }), [row.device_id])}</Cell>
                <Cell><Two title={row.name} to={`/devices/${row.device_id}`} sub={row.ip_address !== row.name ? row.ip_address : undefined} /></Cell>
                <Cell>{row.vendor ?? '–'}</Cell>
                <Cell>{row.device_class}</Cell>
                <Cell className="font-semibold">{row.predicted_class}</Cell>
                <Cell align="right">{percent(row.confidence, lang)}</Cell>
                <Cell align="right"><button type="button" className="text-sm font-medium text-accent hover:underline" aria-label={`${t('dt_reasons')}: ${row.name}`} onClick={() => setOpen(row)}>{t('dt_reasons')}</button></Cell>
              </tr>
            ))}
          </Table>
          <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t('in_shown', { shown: data.items.length, total: data.total.toLocaleString(lang) })} />
        </>}
      {open && (
        <Drawer title={open.name} subtitle={`${t('dt_estimate')}: ${open.predicted_class}`} onClose={() => setOpen(null)} footer={<EstimateDecision deviceId={open.device_id} estimate={open} onDone={reload} />}>
          <EstimateDetails estimate={open} />
        </Drawer>
      )}
      {settings && <EstimateSettings onClose={() => setSettings(false)} />}
    </div>
  )
}

function EstimateSettings({ onClose }: { onClose: () => void }) {
  const { t, lang } = useI18n()
  const [config, setConfig] = useState<EstimateConfig | null>(null)
  const [medium, setMedium] = useState(''), [high, setHigh] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    deviceTypesApi.config().then((value) => { setConfig(value); setMedium(String(Math.round(value.medium_threshold * 100))); setHigh(String(Math.round(value.high_threshold * 100))) }).catch(() => toast.error(t('in_failed')))
  }, [])
  const inRange = (value: string) => Number.isInteger(Number(value)) && Number(value) >= 50 && Number(value) <= 100
  const valid = inRange(medium) && inRange(high) && Number(medium) <= Number(high)
  async function save() {
    if (!config) return
    setBusy(true)
    try {
      await deviceTypesApi.save({ medium_threshold: Number(medium) / 100, high_threshold: Number(high) / 100, auto_apply: config.auto_apply })
      toast.success(t('in_saved'))
      onClose()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('save_failed'))
    } finally {
      setBusy(false)
    }
  }
  const quality = config?.quality
  return (
    <Drawer title={t('nav_device_types')} subtitle={t('in_settings')} onClose={onClose} footer={<Button loading={busy} disabled={!config || !valid} onClick={() => void save()}>{t('save_changes')}</Button>}>
      {!config || !quality ? <p className="text-sm text-text-muted">{t('loading')}</p> : (
        <div className="space-y-5">
          <TextField label={`${t('dt_medium')} (%)`} hint={t('dt_medium_hint')} type="number" min={50} max={100} value={medium} aria-invalid={!valid} onChange={(event) => setMedium(event.target.value)} />
          <TextField label={`${t('dt_high')} (%)`} type="number" min={50} max={100} value={high} aria-invalid={!valid} error={valid ? undefined : t('agent_range_error', { min: 50, max: 100 })} onChange={(event) => setHigh(event.target.value)} />
          <CheckField label={t('dt_auto')} hint={t('dt_auto_hint')} checked={config.auto_apply} onChange={(auto_apply) => setConfig({ ...config, auto_apply })} />
          <section className="border-t border-border pt-4 text-sm">
            <h3 className="font-semibold text-text-base">{t('dt_quality')}</h3>
            <p className="mt-1 text-text-muted">{quality.accuracy_decided === null ? t('dt_quality_none') : t('dt_quality_text', { accuracy: (quality.accuracy_decided * 100).toLocaleString(lang, { maximumFractionDigits: 0 }), count: (quality.examples - quality.undecided).toLocaleString(lang), undecided: quality.undecided.toLocaleString(lang) })}</p>
          </section>
        </div>
      )}
    </Drawer>
  )
}
