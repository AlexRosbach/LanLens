import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { certificatesApi, type AssetKind, type CertificateConfig, type CertificateList, type CertificateRow, type CoverageRow, type CryptoInventory } from '../api/insights'
import CertificateDetails, { CertificateBadge, keyText } from '../components/insights/CertificateFacts'
import { FeatureGate, Figures, formatDay, Note, PageTitle, Tabs, useIsAdmin } from '../components/insights/shared'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import Drawer from '../components/ui/Drawer'
import { buttonLink, Cell, CheckField, Empty, errorDetail, Heading, Icon, linkClass, LoadError, Pager, SearchField, SelectField, Table, Two } from '../components/ui/kit'
import { sortParams, useSort } from '../components/ui/sorting'
import { useI18n } from '../i18n'
import { formatDayTime } from '../utils/formatters'

const PAGE_SIZE = 25
const KINDS: AssetKind[] = ['key', 'signature', 'protocol', 'cipher', 'library']

export default function Certificates() {
  const { t } = useI18n()
  const [params] = useSearchParams()
  const view = params.get('view') === 'crypto' ? 'crypto' : params.get('view') === 'coverage' ? 'coverage' : 'list'
  const admin = useIsAdmin()
  const [settings, setSettings] = useState(false)
  const [revision, setRevision] = useState(0)
  const [busy, setBusy] = useState(false)

  async function scan() {
    setBusy(true)
    try {
      let job = await certificatesApi.scan()
      while (job.status === 'running') {
        await new Promise((resolve) => window.setTimeout(resolve, 1500))
        job = await certificatesApi.scanStatus()
      }
      if (job.status === 'failed' || !job.result) toast.error(job.error ?? t('in_failed'))
      else toast.success(t('ce_scan_done', { found: job.result.found, checked: job.result.checked }))
      setRevision((value) => value + 1)
    } catch (error) {
      toast.error(errorDetail(error) ?? t('in_failed'))
    } finally {
      setBusy(false)
    }
  }
  async function exportCbom() {
    try {
      const url = URL.createObjectURL(await certificatesApi.cbom())
      const link = document.createElement('a')
      link.href = url
      link.download = `lanlens-cbom-${new Date().toISOString().slice(0, 10)}.cdx.json`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000)
    } catch (error) {
      toast.error(errorDetail(error) ?? t('in_failed'))
    }
  }

  return (
    <FeatureGate feature="show_certificates_nav">
      <div className="mx-auto max-w-[1280px] space-y-5">
        <PageTitle title={t('nav_certificates')} intro={view === 'list' ? t('ce_intro') : view === 'crypto' ? t('ce_crypto_hint') : t('ce_coverage_hint')}>
          {admin && <Button variant="outline" onClick={() => setSettings(true)}>{t('in_settings')}</Button>}
          {view === 'crypto' ? <Button onClick={() => void exportCbom()}>{t('ce_export')}</Button> : <Button loading={busy} onClick={() => void scan()}><Icon name="refresh" />{t('ce_scan')}</Button>}
        </PageTitle>
        <Tabs base="/certificates" current={view} tabs={[['list', t('ce_tab_list')], ['crypto', t('ce_tab_crypto')], ['coverage', t('ce_tab_coverage')]]} />
        {view === 'list' ? <CertificateTable key={revision} /> : view === 'crypto' ? <CryptoTable key={revision} /> : <CoverageTable key={revision} />}
        {settings && <CertificateSettings onClose={() => setSettings(false)} />}
      </div>
    </FeatureGate>
  )
}

function CertificateTable() {
  const { t, lang } = useI18n()
  const [filters, setFilters] = useState({ search: '', status: '', source: '', include_ca: false })
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [data, setData] = useState<CertificateList | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  const [selected, setSelected] = useState<CertificateRow | null>(null)
  useEffect(() => {
    let active = true
    certificatesApi.list({ ...filters, ...sortParams(sort.state), offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE })
      .then((result) => { if (active) { setData(result); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [filters, page, sort.state, retry])
  if (failed) return <LoadError onRetry={() => setRetry((value) => value + 1)} />
  if (!data) return <p className="text-sm text-text-muted">{t('loading')}</p>
  const filter = (change: Partial<typeof filters>) => { setFilters((current) => ({ ...current, ...change })); setPage(1) }
  const number = (value: number) => value.toLocaleString(lang)
  const unfiltered = !filters.search && !filters.status && !filters.source
  if (data.total === 0 && unfiltered) return <Empty title={t('ce_empty')} hint={t('ce_empty_hint')} />
  return (
    <>
      <Figures testId="certificate-figures" items={[
        { label: t('ce_total'), value: number(data.summary.total), hint: t('ce_on_devices', { count: number(data.devices) }) },
        { label: t('ce_expired'), value: number(data.summary.expired), tone: data.summary.expired ? 'text-danger' : undefined },
        { label: t('ce_critical'), value: number(data.summary.critical), tone: data.summary.critical ? 'text-danger' : undefined },
        { label: t('ce_expiring'), value: number(data.summary.expiring), tone: data.summary.expiring ? 'text-warning' : undefined },
      ]} />
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={filters.search} placeholder={t('ce_search')} wrapper="flex-[2_1_240px]" onSearch={(search) => filter({ search })} />
        <SelectField label={t('ds_state')} value={filters.status} wrapper="flex-[1_1_200px]" onChange={(event) => filter({ status: event.target.value })}
          options={[['', t('ds_all')], ['attention', t('ce_attention')], ['expired', t('ce_expired')], ['critical', t('ce_critical')], ['expiring', t('ce_expiring')], ['valid', t('ce_valid')]]} />
        <SelectField label={t('ce_source')} value={filters.source} wrapper="flex-[1_1_160px]" onChange={(event) => filter({ source: event.target.value })}
          options={[['', t('ds_all')], ['device', t('ce_source_device')], ['endpoint', t('ce_source_endpoint')]]} />
        <div className="pb-2.5"><CheckField label={t('ce_hide_ca')} checked={!filters.include_ca} onChange={(hide) => filter({ include_ca: !hide })} /></div>
      </div>
      {data.total === 0 ? <Note>{t('in_none')}</Note> : (
        <Table sort={sort} testId="certificates" minWidth={920} columns={[{ sortKey: 'common_name', label: t('ce_name'), className: 'w-[30%]' }, { sortKey: 'device_name', label: t('col_device') }, { sortKey: 'issuer', label: t('ce_issuer') }, { sortKey: 'key', label: t('ce_key') }, { sortKey: 'not_after', label: t('ce_until') }, { sortKey: 'status', label: t('ds_state') }]}>
          {data.items.map((row) => (
            <tr key={row.id}>
              <Cell className="break-words"><button type="button" className="text-left" onClick={() => setSelected(row)}><Two title={<span className="hover:text-accent hover:underline">{row.common_name}</span>} sub={row.endpoints[0] ?? row.stores[0]} /></button></Cell>
              <Cell><Two title={row.device_name} to={`/devices/${row.device_id}?tab=certificates`} sub={row.segment_name ?? undefined} /></Cell>
              <Cell className="max-w-60 break-words">{row.self_signed ? t('ce_self_signed') : /(?:^|,)CN=([^,]+)/.exec(row.issuer)?.[1] ?? row.issuer}</Cell>
              <Cell>{keyText(row)}</Cell>
              <Cell className="whitespace-nowrap">{formatDay(row.not_after, lang)}</Cell>
              <Cell>
                <CertificateBadge status={row.status} notAfter={row.not_after} />
                {!!row.unavailable_endpoints?.length && <p className="mt-1 text-xs text-warning">{t('ce_unavailable_ports')}</p>}
                {row.retained_at && <p className="mt-1 text-xs text-warning">{t('ce_last_read', { date: formatDayTime(row.retained_at, lang) })}</p>}
              </Cell>
            </tr>
          ))}
        </Table>
      )}
      <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t('in_shown', { shown: data.items.length, total: number(data.total) })} />
      {selected && (
        <Drawer title={selected.common_name} subtitle={selected.device_name} onClose={() => setSelected(null)}
          footer={<Link className={buttonLink.primary} to={`/devices/${selected.device_id}?tab=certificates`}>{t('pt_open_device')}</Link>}>
          <CertificateDetails certificate={selected} endpoints={selected.endpoints} />
        </Drawer>
      )}
    </>
  )
}

function CryptoTable() {
  const { t, lang } = useI18n()
  const [filters, setFilters] = useState({ search: '', kind: '', only_issues: false })
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [data, setData] = useState<CryptoInventory | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let active = true
    certificatesApi.crypto({ ...filters, ...sortParams(sort.state), offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE })
      .then((result) => { if (active) { setData(result); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [filters, page, sort.state, retry])
  if (failed) return <LoadError onRetry={() => setRetry((value) => value + 1)} />
  if (!data) return <p className="text-sm text-text-muted">{t('loading')}</p>
  const filter = (change: Partial<typeof filters>) => { setFilters((current) => ({ ...current, ...change })); setPage(1) }
  const { summary } = data, number = (value: number) => value.toLocaleString(lang)
  return (
    <>
      <Figures testId="crypto-figures" items={[
        { label: t('ce_weak'), value: number(summary.weak), hint: t('ce_on_devices', { count: number(summary.weak_devices) }), tone: summary.weak ? 'text-danger' : undefined },
        { label: t('ce_quantum'), value: number(summary.quantum_vulnerable), hint: t('ce_on_devices', { count: number(summary.quantum_vulnerable_devices) }) },
        { label: t('ce_complete'), value: number(summary.complete), hint: t('ce_complete_hint', { count: number(summary.devices) }) },
        { label: t('ce_not_scanned'), value: number(summary.not_scanned), hint: t('ce_not_scanned_hint'), tone: summary.not_scanned ? 'text-warning' : undefined },
      ]} />
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={filters.search} placeholder={t('ce_search_asset')} wrapper="flex-[2_1_240px]" onSearch={(search) => filter({ search })} />
        <SelectField label={t('ce_kind')} value={filters.kind} wrapper="flex-[1_1_170px]" onChange={(event) => filter({ kind: event.target.value })}
          options={[['', t('ds_all')], ...KINDS.map((kind) => [kind, t(`ce_kind_${kind}`)] as const)]} />
        <div className="pb-2.5"><CheckField label={t('ce_only_issues')} checked={filters.only_issues} onChange={(only_issues) => filter({ only_issues })} /></div>
      </div>
      {data.total === 0 ? <Note>{t('in_none')}</Note> : (
        <Table sort={sort} testId="crypto-assets" minWidth={860} columns={[{ sortKey: 'name', label: t('ce_asset') }, { sortKey: 'kind', label: t('ce_kind') }, { sortKey: 'device_count', label: t('ce_devices'), className: 'w-[38%]' }, { sortKey: 'issues', label: t('ce_rating') }]}>
          {data.items.map((row) => (
            <tr key={`${row.kind}-${row.name}`}>
              <Cell className="break-all font-semibold">{row.name}</Cell>
              <Cell>{t(`ce_kind_${row.kind}`)}</Cell>
              <Cell>
                {row.devices.slice(0, 5).map((device, index) => <span key={device.id}>{index > 0 && ', '}<Link className={linkClass} to={`/devices/${device.id}`}>{device.name}</Link></span>)}
                {row.device_count > 5 && ` +${number(row.device_count - 5)}`}
              </Cell>
              <Cell><div className="flex flex-wrap gap-1.5">
                {row.issues.map((issue) => <Badge key={issue} variant="danger">{t(`ce_issue_${issue}`)}</Badge>)}
                {row.issues.length === 0 && <Badge variant="success">{t('ce_no_issue')}</Badge>}
                {row.quantum_safe === false && <Badge>{t('ce_quantum')}</Badge>}
              </div></Cell>
            </tr>
          ))}
        </Table>
      )}
      <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t('in_shown', { shown: data.items.length, total: number(data.total) })} />
    </>
  )
}

function CoverageTable() {
  const { t, lang } = useI18n()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<{ items: CoverageRow[]; total: number } | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let active = true
    certificatesApi.coverage({ search, offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE })
      .then((result) => { if (active) { setData(result); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [search, page, retry])
  if (failed) return <LoadError onRetry={() => setRetry((value) => value + 1)} />
  if (!data) return <p className="text-sm text-text-muted">{t('loading')}</p>
  return (
    <>
      <SearchField value={search} placeholder={t('ds_ag_search')} wrapper="max-w-md" onSearch={(value) => { setSearch(value); setPage(1) }} />
      {data.total === 0 ? <Note>{t(search ? 'in_none' : 'ce_all_covered')}</Note> : (
        <Table testId="crypto-coverage" minWidth={620} columns={[{ label: t('col_device') }, { label: t('applications_filter_class') }, { label: t('ce_missing') }]}>
          {data.items.map((row) => (
            <tr key={row.id}>
              <Cell><Two title={row.name} to={`/devices/${row.id}?tab=sources`} sub={row.ip_address !== row.name ? row.ip_address : undefined} /></Cell>
              <Cell>{row.device_class ?? '–'}</Cell>
              <Cell>{row.missing.map((item) => t(`ce_missing_${item}`)).join(', ')}</Cell>
            </tr>
          ))}
        </Table>
      )}
      <Pager page={page} pages={Math.max(1, Math.ceil(data.total / PAGE_SIZE))} onPage={setPage} summary={t('in_shown', { shown: data.items.length, total: data.total.toLocaleString(lang) })} />
    </>
  )
}

function CertificateSettings({ onClose }: { onClose: () => void }) {
  const { t } = useI18n()
  const [config, setConfig] = useState<CertificateConfig | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { certificatesApi.config().then(setConfig).catch(() => toast.error(t('in_failed'))) }, [])
  async function save() {
    if (!config) return
    setBusy(true)
    try {
      await certificatesApi.save({ endpoint_scan_enabled: config.endpoint_scan_enabled, expiry_notifications_enabled: config.expiry_notifications_enabled, idoit_sync_enabled: config.idoit_sync_enabled })
      toast.success(t('in_saved'))
      onClose()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('save_failed'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Drawer title={t('nav_certificates')} subtitle={t('in_settings')} onClose={onClose} footer={<Button loading={busy} disabled={!config} onClick={() => void save()}>{t('save_changes')}</Button>}>
      {!config ? <p className="text-sm text-text-muted">{t('loading')}</p> : (
        <section className="space-y-5">
          <Heading title={t('in_settings')} />
          <CheckField label={t('ce_set_scan')} hint={t('ce_set_scan_hint')} checked={config.endpoint_scan_enabled} onChange={(endpoint_scan_enabled) => setConfig({ ...config, endpoint_scan_enabled })} />
          <CheckField label={t('ce_set_notify')} hint={t('ce_set_notify_hint')} checked={config.expiry_notifications_enabled} onChange={(expiry_notifications_enabled) => setConfig({ ...config, expiry_notifications_enabled })} />
          <CheckField label={t('ce_set_idoit')} hint={t('ce_set_idoit_hint')} checked={config.idoit_sync_enabled} onChange={(idoit_sync_enabled) => setConfig({ ...config, idoit_sync_enabled })} />
        </section>
      )}
    </Drawer>
  )
}
