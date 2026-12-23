import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import type { DeepScanFinding } from '../../../api/deepScan'
import type { Device } from '../../../api/devices'
import { useI18n, type TranslationKey } from '../../../i18n'
import FindingsGrid, { buildSoftwareTable } from '../../deep-scan/FindingsGrid'
import HostGuestPanel from '../../deep-scan/HostGuestPanel'
import VmHostSection from '../../deep-scan/VmHostSection'
import VsphereDeviceInventory from '../../deep-scan/VsphereDeviceInventory'
import Badge from '../../ui/Badge'
import { buttonLink, Cell, Empty, Heading, Pager, Panel, Table, TextField } from '../../ui/kit'
import { useSort } from '../../ui/sorting'
import { isVmClass } from '../DeviceClassIcon'
import { SOURCE_LABELS, sourceOf, type DeviceScan } from './useDeviceScan'

// Finding types per tab, each shown as its own block.
const GROUPS = {
  hardware: [['hardware', 'tab_hardware'], ['os', 'tab_os'], ['hypervisor', 'tab_hypervisor']],
  software: [['software', 'dv_applications'], ['container', 'tab_containers'], ['service', 'tab_services'], ['audit', 'tab_audit']],
} as const satisfies Record<string, readonly (readonly [string, TranslationKey])[]>

const HARDWARE_FIELDS = ['cpu_count', 'memory_size_mib', 'disks', 'hardware']

/** Hardware and system, or software, as reported by each source. */
export default function FindingsTab({ kind, scan, device }: { kind: keyof typeof GROUPS; scan: DeviceScan; device: Device }) {
  const { t } = useI18n()
  const [sourceFilter, setSourceFilter] = useState('all')
  const { deviceId, vmware, config, findings, combinedFindings, preferredHardware, relationships, load, sources, activeSources, sourceCount, german } = scan
  const hardware = kind === 'hardware'
  const all = sourceFilter === 'all'
  const rows = all ? combinedFindings : findings.filter((item) => sourceOf(item) === sourceFilter)
  const groups = GROUPS[kind].map(([type, label]) => ({ type, label, rows: rows.filter((item) => item.finding_type === type) }))
  const vmwareHardware = !hardware ? [] : all ? preferredHardware : sourceFilter !== 'vsphere' ? []
    : vmware.map((row) => ({ ...row, fields: Object.fromEntries(Object.entries(row.fields).filter(([key]) => HARDWARE_FIELDS.includes(key))), custom_fields: [] })).filter((row) => Object.keys(row.fields).length > 0)
  // Values already listed under Hardware are not repeated in the VMware block.
  const vmwareDetails = !hardware || !(all || sourceFilter === 'vsphere') ? [] : vmware.map((row) => vmwareHardware.length === 0 ? row
    : { ...row, fields: Object.fromEntries(Object.entries(row.fields).filter(([key]) => !HARDWARE_FIELDS.includes(key))) })
    .filter((row) => Object.keys(row.fields).length > 0 || row.custom_fields.length > 0)
  const showRelations = hardware && all && (relationships.length > 0 || Boolean(config?.enabled))
  const empty = vmwareDetails.length === 0 && vmwareHardware.length === 0 && groups.every((group) => group.rows.length === 0)

  const bySource = (items: DeepScanFinding[], render: (items: DeepScanFinding[]) => ReactNode) => [...new Set(items.map(sourceOf))].sort().map((source) => (
    <div key={source} className="space-y-1">
      <h3 className="text-[13px] font-medium text-text-muted">{SOURCE_LABELS[source] || source}</h3>
      {render(items.filter((item) => sourceOf(item) === source))}
    </div>
  ))

  return (
    <div className="space-y-6" id={`device-${kind}`}>
      {sources.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={()=>setSourceFilter('all')} aria-pressed={sourceFilter === 'all'} className={`inline-flex shrink-0 rounded-full ${sourceFilter === 'all' ? 'ring-2 ring-primary ring-offset-2 ring-offset-surface' : ''}`}><Badge variant="muted">{german ? 'Alle' : 'All'}</Badge></button>
          {sources.map(source => {
            const count = sourceCount(source)
            const active = activeSources.has(source)
            const state = count > 0 ? (active ? (german ? 'Daten vorhanden' : 'Data received') : (german ? 'Historische Daten' : 'Historical data')) : (german ? 'Aktiv, noch keine Daten' : 'Active, no data yet')
            return <button type="button" key={source} aria-pressed={sourceFilter === source} title={state} onClick={()=>setSourceFilter(sourceFilter === source ? 'all' : source)} className={`inline-flex shrink-0 rounded-full ${sourceFilter === source ? 'ring-2 ring-primary ring-offset-2 ring-offset-surface' : ''}`}>
              <Badge variant={count > 0 ? 'success' : 'muted'} dot>{SOURCE_LABELS[source] || source} · {count > 0 ? count : '0'}{!active ? (german ? ' · Historie' : ' · History') : ''}</Badge>
            </button>
          })}
        </div>
      )}
      {!all && sourceCount(sourceFilter) === 0 ? <p className="text-sm text-text-muted">{german ? 'Noch keine Daten aus dieser Quelle.' : 'No data from this source yet.'}</p> : empty && (
        <Empty title={t('dv_no_findings')} hint={t('dv_no_findings_hint')}><Link className={buttonLink.outline} to={`/devices/${deviceId}?tab=sources`}>{t('dv_set_up_source')}</Link></Empty>
      )}
      {groups.map((group) => {
        const software = group.type === 'software'
        const withVmware = group.type === 'hardware' && vmwareHardware.length > 0
        if (group.rows.length === 0 && !withVmware) return null
        if (software) return <section key={group.type}><Heading title={t(group.label)} /><div className="space-y-5">{bySource(group.rows, (items) => items.map((item) => <SoftwareList key={item.id} finding={item} />))}</div></section>
        return (
          <Panel key={group.type} className="space-y-4">
            <div>
              <h2 className="text-base font-semibold text-text-base">{t(group.label)}</h2>
              {withVmware && all && <p className="mt-0.5 text-sm text-text-muted">{german ? 'Hardwaredaten aus VMware / vSphere haben Vorrang. Andere Quellen ergänzen fehlende Angaben. Wähle oben eine Quelle, um ihre Originaldaten zu sehen.' : 'VMware / vSphere hardware values take precedence. Other sources supplement missing details. Select a source above to see its original data.'}</p>}
            </div>
            {withVmware && <VsphereDeviceInventory observations={vmwareHardware} />}
            {bySource(group.rows, (items) => <FindingsGrid findings={items} />)}
          </Panel>
        )
      })}
      {vmwareDetails.length > 0 && <Panel className="space-y-4"><h2 className="text-base font-semibold text-text-base">{t('vsphere_title')}</h2><VsphereDeviceInventory observations={vmwareDetails} /></Panel>}
      {hardware && all && isVmClass(device.device_class) && <VmHostSection deviceId={deviceId} title={t('vm_host_section_title')} />}
      {showRelations && <Panel className="space-y-3"><h2 className="text-base font-semibold text-text-base">{t('tab_host_guest')}</h2><HostGuestPanel deviceId={deviceId} relationships={relationships} onRelationshipDeleted={load} onSuggestionApplied={load} /></Panel>}
    </div>
  )
}

const PAGE_SIZE = 50

function SoftwareList({ finding }: { finding: DeepScanFinding }) {
  const { t, lang } = useI18n()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const software = useMemo(() => finding.key === 'installed_software' ? buildSoftwareTable(finding.value) : null, [finding])
  if (!software) return <FindingsGrid findings={[finding]} alwaysExpanded />
  const term = search.trim().toLowerCase()
  const rows = sort.apply(software.rows.filter((row) => !term || row.some((cell) => cell.toLowerCase().includes(term))),
    { name: (row) => row[0], version: (row) => row[1], publisher: (row) => row[2], architecture: (row) => row[3] })
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE)), current = Math.min(page, pages)
  return (
    <div className="space-y-3">
      <TextField label={t('ds_search')} type="search" placeholder={t('dv_app_search')} value={search} wrapper="max-w-md" onChange={(event) => { setSearch(event.target.value); setPage(1) }} />
      <Table sort={sort} minWidth={620} testId="device-software" columns={[{ sortKey: 'name', label: t('credential_name'), className: 'w-[42%]' }, { sortKey: 'version', label: t('dv_version') }, { sortKey: 'publisher', label: t('dv_publisher') }, { sortKey: 'architecture', label: t('dv_architecture') }]}>
        {rows.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE).map(([name, ...cells], index) => (
          <tr key={`${name}-${index}`}><Cell className="font-semibold">{name}</Cell>{cells.map((cell, column) => <Cell key={column} className="break-words">{cell}</Cell>)}</tr>
        ))}
      </Table>
      <Pager page={current} pages={pages} onPage={setPage} summary={t('dv_app_shown', { shown: rows.length.toLocaleString(lang), total: software.rows.length.toLocaleString(lang) })} />
    </div>
  )
}
