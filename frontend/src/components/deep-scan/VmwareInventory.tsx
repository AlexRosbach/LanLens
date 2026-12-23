import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { vsphereApi, type VsphereConfig, type VsphereInventory, type VsphereItem, type VsphereKind } from '../../api/vsphere'
import { useI18n, type TranslationKey } from '../../i18n'
import { systemName, vmwareHardware } from '../../utils/vmwareHardware'
import { formatDayTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import { buttonLink, Cell, deepScanLink, Empty, Icon, linkClass, LoadError, Pager, SearchField, SelectField, Table } from '../ui/kit'
import { sortParams, useSort } from '../ui/sorting'

const PAGE_SIZE = 25
const KINDS: VsphereKind[] = ['vm', 'host', 'cluster', 'datacenter', 'network']
const STATUS: Record<string, [TranslationKey, 'success' | 'primary' | 'warning' | 'muted']> = {
  existing: ['vsphere_existing', 'success'], created: ['vsphere_created', 'primary'], ambiguous: ['vsphere_ambiguous', 'warning'],
  unmatched: ['vsphere_unmatched', 'muted'], no_mac: ['vsphere_no_mac', 'muted'], ignored: ['vsphere_ignored', 'muted'], stale: ['vsphere_stale', 'muted'],
}
// The everyday columns first; CPU and memory share one column.
const COLUMNS: [string, TranslationKey][] = [
  ['host_id', 'vsphere_host'], ['cluster_id', 'vsphere_cluster'], ['power_state', 'ds_vm_power'], ['ips', 'vsphere_ips'], ['equipment', 'ds_vm_equipment'],
  ['guest_os', 'vsphere_guest_os'], ['datacenter_id', 'vsphere_datacenter'], ['macs', 'vsphere_macs'], ['tags', 'vsphere_tags'], ['disks', 'vsphere_disks'],
  ['instance_uuid', 'vsphere_instance_uuid'], ['bios_uuid', 'vsphere_bios_uuid'], ['hardware', 'vh_system'],
]
const VM_ONLY = ['macs', 'ips', 'guest_os', 'instance_uuid', 'bios_uuid', 'disks', 'tags', 'host_id']

export default function VmwareInventory({ config, revision }: { config: VsphereConfig; revision: number }) {
  const { t, lang } = useI18n()
  const [params] = useSearchParams()
  const [kind, setKind] = useState<VsphereKind>('vm')
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState(() => params.get('state') ?? '')
  const [cluster, setCluster] = useState('')
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [inventory, setInventory] = useState<VsphereInventory | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  const [names, setNames] = useState<Record<string, string>>({})
  const [clusters, setClusters] = useState<VsphereItem[]>([])

  useEffect(() => {
    let active = true
    vsphereApi.inventory({ kind, offset: (page - 1) * PAGE_SIZE, limit: PAGE_SIZE, search: search || undefined, match_status: status || undefined, cluster_id: cluster || undefined, ...sortParams(sort.state) })
      .then((data) => { if (active) { setInventory(data); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [kind, page, search, status, cluster, revision, retry, sort.state])
  useEffect(() => {
    let active = true
    Promise.all((['host', 'cluster', 'datacenter'] as const).map((item) => vsphereApi.inventory({ kind: item, limit: 100 })))
      .then((found) => {
        if (!active) return
        setNames(Object.fromEntries(found.flatMap((data) => data.items.map((item) => [item.external_id, item.name]))))
        setClusters(found[1].items)
      }).catch(() => {})
    return () => { active = false }
  }, [revision])

  if (!inventory) return failed ? <LoadError onRetry={() => setRetry((value) => value + 1)} /> : <p className="text-sm text-text-muted">{t('loading')}</p>
  if (!config.last_discovery_at && Object.keys(inventory.kinds ?? {}).length === 0) return <Empty title={t('ds_vm_not_yet')} hint={t('ds_vm_not_yet_hint')} />

  const kindNames: Record<VsphereKind, string> = { vm: t('ds_vm_kind_vm'), host: t('ds_vm_kind_host'), cluster: t('ds_vm_kind_cluster'), datacenter: t('ds_vm_kind_datacenter'), network: t('ds_vm_kind_network') }
  const filter = (apply: () => void) => { apply(); setPage(1) }
  const visible = (key: string) => key === 'equipment' ? ['cpu_count', 'memory_size_mib'].some((item) => config.visible_fields.includes(item)) : config.visible_fields.includes(key)
  const columns = COLUMNS.filter(([key]) => visible(key) && (kind === 'vm' ? key !== 'hardware' : !VM_ONLY.includes(key))
    && (kind === 'vm' || inventory.items.some((item) => text(item, key) !== '–')))
  const attributes = kind === 'vm' ? Object.entries(config.attribute_mappings) : []
  const statuses = Object.keys(inventory.statuses ?? {})

  function text(item: VsphereItem, key: string): string {
    const value = item.metadata[key]
    if (key === 'equipment') {
      const { cpu_count: cpu, memory_size_mib: memory } = item.metadata
      const parts = [
        config.visible_fields.includes('cpu_count') && typeof cpu === 'number' && `${kind === 'vm' ? `${cpu} vCPU` : t('vh_cores', { count: cpu })}`,
        config.visible_fields.includes('memory_size_mib') && typeof memory === 'number' && `${(memory / 1024).toLocaleString(lang, { maximumFractionDigits: 1 })} GB`,
      ].filter(Boolean)
      return parts.join(', ') || '–'
    }
    if (key === 'hardware') {
      const hardware = vmwareHardware(item.metadata)
      return [systemName(hardware), hardware.serial, hardware.os_version].filter(Boolean).join('\n') || '–'
    }
    if (value === null || value === undefined || value === '') return '–'
    if (key === 'power_state') {
      const state = String(value).toLowerCase()
      return state.includes('on') && !state.includes('off') ? t('ds_vm_on') : state.includes('off') ? t('ds_vm_off') : state.includes('suspend') ? t('ds_vm_suspended') : String(value)
    }
    if (key === 'tags' && Array.isArray(value)) return value.map((tag) => `${tag.category}: ${tag.name}`).join('\n') || '–'
    if (key === 'disks' && Array.isArray(value)) return value.map((disk) => [disk.label ?? disk.disk_id, typeof disk.capacity_bytes === 'number' && `${(disk.capacity_bytes / 1024 ** 3).toLocaleString(lang, { maximumFractionDigits: 1 })} GB`].filter(Boolean).join(', ')).join('\n') || '–'
    if (Array.isArray(value)) return value.join('\n') || '–'
    return names[String(value)] ?? String(value)
  }
  const attribute = (item: VsphereItem, key: string) => {
    const value = (item.metadata.attributes as Record<string, unknown> | undefined)?.[key]
    return value === null || value === undefined || value === '' ? '–' : String(value)
  }

  return (
    <div className="space-y-4">
      <p className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-text-muted">
        <span className="inline-flex items-center gap-2 font-semibold text-text-base">{config.last_discovery_at && <Icon name="check" className="h-[18px] w-[18px] text-success" />}{config.endpoint.replace(/^https:\/\//, '')}</span>
        {config.last_discovery_at && <span>{t('ds_vm_last', { time: formatDayTime(config.last_discovery_at, lang) })}</span>}
        {config.next_scan_at && <span>{t('ds_vm_next', { time: formatDayTime(config.next_scan_at, lang) })}</span>}
      </p>
      <div role="group" aria-label={t('ds_vm_kind')} className="flex flex-wrap gap-1.5">
        {KINDS.map((item) => (
          <button type="button" key={item} aria-pressed={kind === item} onClick={() => filter(() => { setKind(item); setStatus(''); setCluster('') })}
            className={`rounded-full border px-3.5 py-1.5 text-[13px] font-semibold ${kind === item ? 'border-primary bg-primary-dim text-text-base' : 'border-border text-text-muted hover:border-primary/50'}`}>
            {kindNames[item]}{inventory.kinds && <span className="ml-1.5 font-normal">{(inventory.kinds[item] ?? 0).toLocaleString(lang)}</span>}
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={search} placeholder={t('ds_vm_search')} wrapper="flex-[2_1_220px]" onSearch={(value) => filter(() => setSearch(value))} />
        {kind === 'vm' && <>
          <SelectField label={t('ds_vm_match')} value={status} wrapper="flex-[1_1_180px]" onChange={(event) => filter(() => setStatus(event.target.value))}
            options={[['', t('ds_all')], ...[...new Set([...statuses, ...(status ? [status] : [])])].map((item) => [item, `${STATUS[item] ? t(STATUS[item][0]) : item} (${(inventory.statuses?.[item] ?? 0).toLocaleString(lang)})`] as const)]} />
          {clusters.length > 1 && <SelectField label={t('ds_vm_kind_cluster')} value={cluster} wrapper="flex-[1_1_160px]" onChange={(event) => filter(() => setCluster(event.target.value))}
            options={[['', t('ds_all')], ...clusters.map((item) => [item.external_id, item.name] as const)]} />}
          <Link to={deepScanLink({ tab: 'vmware', view: 'fields' })} className={`${buttonLink.outline} py-2`}>{t('ds_vm_columns')}</Link>
        </>}
      </div>
      {inventory.items.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('ds_vm_no_match')}</p> : (
        <Table sort={sort} testId="vmware-inventory" minWidth={Math.max(720, 280 + (columns.length + attributes.length) * 130)} columns={[
          { sortKey: 'name', label: t('credential_name') }, ...columns.map(([key, label]) => ({ sortKey: key, label: t(label) })), ...attributes.map(([key, label]) => ({ sortKey: `attribute:${key}`, label })), { sortKey: 'match_status', label: t('ds_vm_match') },
        ]}>
          {inventory.items.map((item) => (
            <tr key={item.id}>
              <Cell className="font-semibold">{item.device_id ? <Link className={linkClass} title={t('ds_vm_open_device')} to={`/devices/${item.device_id}`}>{item.name}</Link> : item.name}</Cell>
              {columns.map(([key]) => <Cell key={key} className={`whitespace-pre-line ${key.endsWith('uuid') ? 'break-all font-mono text-xs' : ''}`}>{text(item, key)}</Cell>)}
              {attributes.map(([key]) => <Cell key={key} className="whitespace-pre-line break-words">{attribute(item, key)}</Cell>)}
              <Cell>{STATUS[item.match_status] ? <Badge variant={STATUS[item.match_status][1]}>{t(STATUS[item.match_status][0])}</Badge> : item.match_status}</Cell>
            </tr>
          ))}
        </Table>
      )}
      <Pager summary={t('ds_vm_total', { shown: inventory.items.length, total: inventory.total.toLocaleString(lang) })} page={page} pages={Math.max(1, Math.ceil(inventory.total / PAGE_SIZE))} onPage={setPage} />
    </div>
  )
}
