import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { trafficApi, type TrafficConfig, type TrafficExporter, type TrafficHost, type TrafficList, type TrafficMap, type TrafficRelation, type TrafficStatus } from '../api/insights'
import DependencyMap from '../components/insights/DependencyMap'
import { FeatureGate, Figures, formatBytes, Note, PageTitle, Tabs, useIsAdmin } from '../components/insights/shared'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import Drawer from '../components/ui/Drawer'
import { buttonLink, Cell, CheckField, Empty, errorDetail, Heading, Icon, LoadError, Pager, Panel, SearchField, SelectField, Table, TextField, Two } from '../components/ui/kit'
import { sortParams, useSort } from '../components/ui/sorting'
import { useI18n } from '../i18n'
import { formatDayTime, parseDateStr } from '../utils/formatters'

const PAGE_SIZE = 25
const PERIODS = [1, 24, 168, 720] as const

export default function Traffic() {
  const { t } = useI18n()
  const [params] = useSearchParams()
  const view = params.get('view') === 'map' ? 'map' : params.get('view') === 'sources' ? 'sources' : 'relations'
  return (
    <FeatureGate feature="show_traffic_nav">
      <div className="mx-auto max-w-[1280px] space-y-5">
        <PageTitle title={t('nav_traffic')} intro={t('tr_intro')} />
        <Tabs base="/traffic" current={view} tabs={[['relations', t('tr_tab_relations')], ['map', t('tr_tab_map')], ['sources', t('tr_tab_sources')]]} />
        {view === 'sources' ? <Sources /> : <Analysis view={view} />}
      </div>
    </FeatureGate>
  )
}

function Analysis({ view }: { view: 'relations' | 'map' }) {
  const { t, lang } = useI18n()
  const [filters, setFilters] = useState({ hours: 24, search: '', scope: '', only_new: false })
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [list, setList] = useState<TrafficList | null>(null)
  const [map, setMap] = useState<TrafficMap | null>(null)
  const [points, setPoints] = useState<{ time: string; bytes: number }[]>([])
  const [focus, setFocus] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let active = true
    const requests: Promise<unknown>[] = [
      trafficApi.relations({ ...filters, ...sortParams(sort.state), offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE }).then((result) => { if (active) setList(result) }),
    ]
    if (view === 'map') requests.push(trafficApi.map(filters).then((result) => { if (active) { setMap(result); setFocus((current) => result.nodes.some((node) => node.id === current) ? current : null) } }))
    Promise.all(requests).then(() => { if (active) setFailed(false) }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [filters, page, sort.state, view, retry])
  useEffect(() => {
    let active = true
    trafficApi.timeline(filters).then((result) => { if (active) setPoints(result) }).catch(() => {})
    return () => { active = false }
  }, [filters, retry])
  if (failed) return <LoadError onRetry={() => setRetry((value) => value + 1)} />
  if (!list) return <p className="text-sm text-text-muted">{t('loading')}</p>
  const filter = (change: Partial<typeof filters>) => { setFilters((current) => ({ ...current, ...change })); setPage(1) }
  const number = (value: number) => value.toLocaleString(lang)
  if (list.total === 0 && filters.hours === 24 && !filters.search && !filters.scope && !filters.only_new) {
    return <Empty title={t('tr_empty')} hint={t('tr_empty_hint')}><Link className={buttonLink.primary} to="/traffic?view=sources">{t('tr_set_up')}</Link></Empty>
  }
  return (
    <>
      <Figures testId="traffic-figures" items={[
        { label: t('tr_volume'), value: formatBytes(list.summary.bytes, lang) }, { label: t('tr_relations'), value: number(list.summary.relations) },
        { label: t('tr_hosts'), value: number(list.summary.hosts) }, { label: t('tr_new'), value: number(list.summary.new), hint: t('tr_new_hint') },
      ]} />
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={filters.search} placeholder={t('tr_search')} wrapper="flex-[2_1_240px]" onSearch={(search) => filter({ search })} />
        <SelectField label={t('tr_period')} value={filters.hours} wrapper="flex-[1_1_160px]" onChange={(event) => filter({ hours: Number(event.target.value) })} options={PERIODS.map((hours) => [String(hours), t(`tr_hours_${hours}`)] as const)} />
        <SelectField label={t('tr_scope')} value={filters.scope} wrapper="flex-[1_1_190px]" onChange={(event) => filter({ scope: event.target.value })} options={[['', t('ds_all')], ['internal', t('tr_scope_internal')], ['internet', t('tr_scope_internet')]]} />
        <div className="pb-2.5"><CheckField label={t('tr_only_new')} checked={filters.only_new} onChange={(only_new) => filter({ only_new })} /></div>
      </div>
      {view === 'map' ? map ? <DependencyMap data={map} focus={focus} onFocus={setFocus} /> : <p className="text-sm text-text-muted">{t('loading')}</p> : <>
        {points.length > 1 && <Course points={points} daily={filters.hours > 72} />}
        {list.total === 0 ? <Note>{t('in_none')}</Note> : (
          <Table sort={sort} testId="traffic-relations" minWidth={860} columns={[{ sortKey: 'client', label: t('tr_client') }, { sortKey: 'server', label: t('tr_server') }, { sortKey: 'service', label: t('tr_service') }, { sortKey: 'bytes', label: t('tr_volume'), align: 'right' }, { sortKey: 'last_seen', label: t('tr_last_seen') }]}>
            {list.items.map((row) => (
              <tr key={row.id}>
                <Cell><Host host={row.client} /></Cell>
                <Cell><Host host={row.server} /></Cell>
                <Cell><Two title={<>{row.service || row.protocol}{row.is_new && <span className="ml-2"><Badge variant="warning">{t('tr_new')}</Badge></span>}</>} sub={portText(row, t('tr_dynamic'))} /></Cell>
                <Cell align="right">{formatBytes(row.bytes, lang)}</Cell>
                <Cell>{formatDayTime(row.last_seen, lang)}</Cell>
              </tr>
            ))}
          </Table>
        )}
        <Pager page={page} pages={Math.max(1, Math.ceil(list.total / PAGE_SIZE))} onPage={setPage} summary={t('in_shown', { shown: list.items.length, total: number(list.total) })} />
      </>}
    </>
  )
}

const portText = (row: TrafficRelation, dynamic: string) => row.port ? `${row.protocol} ${row.port}` : ['TCP', 'UDP', 'SCTP'].includes(row.protocol) ? `${row.protocol}, ${dynamic}` : undefined

function Host({ host }: { host: TrafficHost }) {
  const { t } = useI18n()
  if (host.internet) return <span className="text-text-muted">{t('tr_internet')}</span>
  return <Two title={host.name} to={host.device_id ? `/devices/${host.device_id}` : undefined} sub={[host.address !== host.name && host.address, host.segment_name].filter(Boolean).join(' · ') || undefined} />
}

function Course({ points, daily }: { points: { time: string; bytes: number }[]; daily: boolean }) {
  const { t, lang } = useI18n()
  const largest = Math.max(...points.map((point) => point.bytes), 1)
  const label = (time: string) => parseDateStr(time).toLocaleString(lang, daily ? { day: '2-digit', month: '2-digit' } : { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  return (
    <Panel>
      <div className="mb-3 flex items-baseline justify-between gap-3"><h2 className="text-sm font-semibold text-text-base">{t('tr_course')}</h2><span className="text-[13px] tabular-nums text-text-muted">max. {formatBytes(largest, lang)}</span></div>
      <div role="img" aria-label={t('tr_course')} className="flex h-24 items-end gap-px border-b border-border">
        {points.map((point) => <span key={point.time} title={`${label(point.time)}: ${formatBytes(point.bytes, lang)}`} className="h-full flex-1 hover:bg-surface2"><span className="block w-full rounded-t-sm bg-primary" style={{ height: `${(point.bytes / largest) * 100}%`, marginTop: `${(1 - point.bytes / largest) * 96}px` }} /></span>)}
      </div>
      <div className="mt-1.5 flex justify-between text-[12px] text-text-muted"><span>{label(points[0].time)}</span><span>{label(points[points.length - 1].time)}</span></div>
    </Panel>
  )
}

// ── Sources ───────────────────────────────────────────────────────────────────

function Sources() {
  const { t, lang } = useI18n()
  const admin = useIsAdmin()
  const [status, setStatus] = useState<TrafficStatus | null>(null)
  const [config, setConfig] = useState<TrafficConfig | null>(null)
  const [failed, setFailed] = useState(false)
  const [editing, setEditing] = useState<Partial<TrafficExporter> | null>(null)
  const [busy, setBusy] = useState(false)
  const load = () => trafficApi.status().then((result) => { setStatus(result); setFailed(false) }).catch(() => setFailed(true))
  useEffect(() => {
    void load()
    trafficApi.config().then(setConfig).catch(() => setFailed(true))
    const timer = window.setInterval(() => void load(), 15_000)
    return () => window.clearInterval(timer)
  }, [])
  if (failed && !status) return <LoadError onRetry={() => void load()} />
  if (!status || !config) return <p className="text-sm text-text-muted">{t('loading')}</p>

  async function save() {
    if (!config) return
    setBusy(true)
    try {
      const { error, ...saved } = await trafficApi.save(config)
      setConfig(saved)
      if (error) toast.error(error); else toast.success(t('in_saved'))
      await load()
    } catch (failure) {
      toast.error(errorDetail(failure) ?? t('save_failed'))
    } finally {
      setBusy(false)
    }
  }
  async function remove(source: TrafficExporter) {
    if (!window.confirm(t('tr_remove_confirm', { name: source.name || source.address }))) return
    try { await trafficApi.removeExporter(source.id); await load() } catch (error) { toast.error(errorDetail(error) ?? t('in_failed')) }
  }
  const numeric = (name: 'netflow_port' | 'sflow_port' | 'retention_days', min: number, max: number, label: string) => (
    <TextField label={label} type="number" min={min} max={max} value={config[name] || ''} disabled={!admin} wrapper="flex-[1_1_180px]" onChange={(event) => setConfig({ ...config, [name]: Number(event.target.value) })}
      error={Number.isInteger(config[name]) && config[name] >= min && config[name] <= max ? undefined : t('agent_range_error', { min, max })} />
  )
  const valid = [config.netflow_port, config.sflow_port].every((port) => port >= 1024 && port <= 65535) && config.retention_days >= 1 && config.retention_days <= 365
  return (
    <>
      <Panel className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-sm">
          <p className="flex items-center gap-2 font-semibold text-text-base"><Icon name={status.running ? 'check' : 'warning'} className={`h-5 w-5 ${status.running ? 'text-success' : 'text-warning'}`} />{status.running ? t('tr_running', { ports: status.ports.join(', ') }) : t('tr_stopped')}</p>
          {status.error ? <p role="alert" className="mt-1 text-danger">{status.error}</p> : !status.running && <p className="mt-1 text-text-muted">{t('tr_stopped_hint')}</p>}
          {status.rejected.length > 0 && <p className="mt-1 text-text-muted">{t('tr_rejected')}: {status.rejected.map((item) => item.address).join(', ')}</p>}
        </div>
        {admin && <Button onClick={() => setEditing({ enabled: true })}><Icon name="plus" />{t('tr_add_source')}</Button>}
      </Panel>
      {status.exporters.length > 0 && (
        <Table testId="traffic-sources" minWidth={820} columns={[{ label: t('tr_source') }, { label: t('ds_state') }, { label: t('tr_last_seen') }, { label: t('tr_flows'), align: 'right' }, { label: t('tr_errors'), align: 'right' }, { label: t('edit'), hidden: true }]}>
          {status.exporters.map((source) => (
            <tr key={source.id}>
              <Cell><Two title={source.name || source.address} sub={[source.name && source.address, source.protocol].filter(Boolean).join(' · ') || undefined} /></Cell>
              <Cell>{!source.enabled ? <Badge>{t('tr_paused')}</Badge> : source.last_seen_at ? <Badge variant="success">{t('tr_active')}</Badge> : <Badge variant="warning">{t('tr_waiting')}</Badge>}</Cell>
              <Cell>{source.last_seen_at ? formatDayTime(source.last_seen_at, lang) : '–'}</Cell>
              <Cell align="right">{source.flows.toLocaleString(lang)}</Cell><Cell align="right">{source.errors.toLocaleString(lang)}</Cell>
              <Cell align="right">{admin && <span className="flex justify-end gap-4"><button type="button" className="text-sm font-medium text-accent hover:underline" aria-label={`${t('edit')}: ${source.name || source.address}`} onClick={() => setEditing(source)}>{t('edit')}</button><button type="button" className="text-sm font-medium text-danger hover:underline" aria-label={`${t('ds_tk_remove')}: ${source.name || source.address}`} onClick={() => void remove(source)}>{t('ds_tk_remove')}</button></span>}</Cell>
            </tr>
          ))}
        </Table>
      )}
      <section>
        <Heading title={t('in_settings')} />
        <Panel className="space-y-5">
          <CheckField label={t('tr_receive')} hint={t('tr_receive_hint')} checked={config.enabled} disabled={!admin} onChange={(enabled) => setConfig({ ...config, enabled })} />
          <div className="flex flex-wrap gap-3">{numeric('netflow_port', 1024, 65535, t('tr_port_netflow'))}{numeric('sflow_port', 1024, 65535, t('tr_port_sflow'))}{numeric('retention_days', 1, 365, t('tr_retention'))}</div>
          <CheckField label={t('tr_notify')} hint={t('tr_notify_hint')} checked={config.notify_new_relations} disabled={!admin} onChange={(notify_new_relations) => setConfig({ ...config, notify_new_relations })} />
          <CheckField label={t('tr_external')} hint={t('tr_external_hint')} checked={config.keep_external} disabled={!admin} onChange={(keep_external) => setConfig({ ...config, keep_external })} />
          {admin && <Button loading={busy} disabled={!valid} onClick={() => void save()}>{t('save_changes')}</Button>}
        </Panel>
      </section>
      {editing && <SourceDrawer source={editing} onClose={() => setEditing(null)} onSaved={async () => { setEditing(null); await load() }} />}
    </>
  )
}

function SourceDrawer({ source, onClose, onSaved }: { source: Partial<TrafficExporter>; onClose: () => void; onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const [form, setForm] = useState({ address: source.address ?? '', name: source.name ?? '', sampling: source.sampling_rate ? String(source.sampling_rate) : '', enabled: source.enabled ?? true })
  const [busy, setBusy] = useState(false)
  async function save() {
    setBusy(true)
    try {
      await trafficApi.saveExporter({ address: form.address.trim(), name: form.name.trim() || null, enabled: form.enabled, sampling_rate: form.sampling ? Number(form.sampling) : null }, source.id)
      toast.success(t('in_saved'))
      await onSaved()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('save_failed'))
      setBusy(false)
    }
  }
  return (
    <Drawer title={t(source.id ? 'tr_edit_source' : 'tr_add_source')} onClose={onClose} footer={<Button loading={busy} disabled={!/^[0-9a-f.:]{2,45}$/i.test(form.address.trim())} onClick={() => void save()}>{t('save')}</Button>}>
      <div className="space-y-4">
        <TextField label={t('tr_address')} hint={t('tr_address_hint')} value={form.address} maxLength={45} placeholder="192.0.2.1" onChange={(event) => setForm({ ...form, address: event.target.value })} />
        <TextField label={t('tr_name')} value={form.name} maxLength={128} onChange={(event) => setForm({ ...form, name: event.target.value })} />
        <TextField label={t('tr_sampling')} hint={t('tr_sampling_hint')} type="number" min={1} max={1000000} value={form.sampling} onChange={(event) => setForm({ ...form, sampling: event.target.value })} />
        <CheckField label={t('tr_active')} checked={form.enabled} onChange={(enabled) => setForm({ ...form, enabled })} />
      </div>
    </Drawer>
  )
}
