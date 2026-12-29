import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { devicesApi, type Device, type DevicePingSample } from '../../../api/devices'
import { useI18n } from '../../../i18n'
import { useUiSettingsStore } from '../../../store/uiSettingsStore'
import { hostProcessor, systemName, vmwareHardware } from '../../../utils/vmwareHardware'
import { formatDayTime, formatMac, formatRelativeTime } from '../../../utils/formatters'
import { extractCompact } from '../../deep-scan/FindingsGrid'
import EstimateDetails, { EstimateDecision } from '../../insights/EstimateDetails'
import Badge from '../../ui/Badge'
import { buttonLink, Facts, Heading, Icon, Panel } from '../../ui/kit'
import ConnectButtons from '../ConnectButtons'
import { IdoitSyncStatusBadge } from '../IdoitSyncStatus'
import ManualConnectEntries from '../ManualConnectEntries'
import ServicesList from '../ServicesList'
import IdoitPanel from './IdoitPanel'
import { patchHistories } from './PatchesTab'
import type { DeviceScan } from './useDeviceScan'

const REACHABILITY = { vmware: 'reachability_source_vmware', agent: 'reachability_source_agent', network: 'reachability_source_network' } as const

/** The most important facts, what needs attention, and who manages the device. */
export default function OverviewTab({ device, scan, onDevice, onEdit }: { device: Device; scan: DeviceScan; onDevice: (device: Device) => void; onEdit: () => void }) {
  const { t, lang } = useI18n()
  const advancedViewEnabled = useUiSettingsStore((state) => state.advancedViewEnabled)
  const showCmdbIntegrations = useUiSettingsStore((state) => state.showCmdbIntegrations)
  const showPingHistory = useUiSettingsStore((state) => state.showPingHistory)
  const [pings, setPings] = useState<DevicePingSample[]>([])
  useEffect(() => {
    if (!showPingHistory) return
    let active = true
    devicesApi.getPingHistory(device.id).then((rows) => { if (active) setPings(rows) }).catch(() => {})
    return () => { active = false }
  }, [device.id, device.last_seen, showPingHistory])

  const { agentStatus: agent, latestRun, config } = scan
  const link = (tab: string) => `/devices/${device.id}?tab=${tab}`
  const idoit = showCmdbIntegrations && device.idoit_enabled
  const update = agent && !agent.revoked && agent.update?.available ? agent.update : null

  const notices: { key: string; level: 'error' | 'warning'; title: string; hint?: string; action: string; tab: string }[] = []
  if (agent?.revoked) notices.push({ key: 'revoked', level: 'error', title: t('dv_note_revoked'), hint: t('dv_note_revoked_hint'), action: t('dv_note_update_open'), tab: 'sources' })
  if (latestRun?.status === 'error') notices.push({ key: 'scan', level: 'error', title: t('dv_note_scan'), hint: latestRun.error_message ?? undefined, action: t('dv_note_scan_open'), tab: 'sources' })
  if (patchHistories(scan.findings)[0]?.history.reboot_required) notices.push({ key: 'reboot', level: 'warning', title: t('dv_note_reboot'), hint: t('dv_note_reboot_hint'), action: t('dv_note_reboot_open'), tab: 'patches' })
  if (update) notices.push({ key: 'update', level: 'warning', title: t('dv_note_update'), hint: t('dv_note_update_hint', { installed: update.installed_version ?? '–', available: update.available_version ?? '–' }), action: t('dv_note_update_open'), tab: 'sources' })

  // For hardware, VMware first, then whatever an agent or scan reported.
  const observed = scan.preferredHardware[0]
  const hardware = observed?.fields ?? {}
  const facts = vmwareHardware(hardware)
  const host = observed?.kind === 'host'
  const cores = typeof hardware.cpu_count === 'number' ? hardware.cpu_count : null
  const vcpu = cores !== null && `${cores} vCPU${facts.cpu_sockets && facts.cores_per_socket ? ` (${facts.cpu_sockets} × ${t('vh_cores', { count: facts.cores_per_socket })})` : ''}`
  const finding = (...keys: string[]) => {
    const newest = scan.findings.filter((item) => keys.includes(item.key)).sort((first, second) => second.observed_at.localeCompare(first.observed_at))[0]
    return newest ? extractCompact(newest, t) : null
  }
  const size = (bytes: number) => `${(bytes / 1024 ** 3).toLocaleString(lang, { maximumFractionDigits: 1 })} GB`
  const disks = Array.isArray(hardware.disks) ? hardware.disks as { capacity_bytes: number }[] : []
  const total = disks.reduce((sum, disk) => sum + disk.capacity_bytes, 0)
  // A null effective OS is authoritative. Only older servers need the legacy fallback.
  const os = 'effective_os_info' in device
    ? device.effective_os_info
    : device.os_info || finding('release', 'operating_system') || facts.os_version
  const osSource = device.os_info_source && {
    vmware: 'VMware', deep_scan: t('deep_scan'), device: t('col_device'),
  }[device.os_info_source]
  const system = ([
    [t('os_info'), os && osSource ? <><span>{os}</span> <span className="text-xs text-text-muted">({osSource})</span></> : os],
    [t('kernel_version'), device.kernel_version],
    [t('vh_system'), host ? systemName(facts) : null], [t('vh_serial'), host ? facts.serial : null],
    [t('dv_processor'), [host && facts.cpu_model ? hostProcessor(facts) : finding('processor', 'cpu'), host ? cores !== null && t('vh_cores', { count: cores }) : vcpu].filter(Boolean).join(', ')],
    [t('dv_memory'), typeof hardware.memory_size_mib === 'number' ? size(hardware.memory_size_mib * 1024 ** 2) : finding('physical_memory', 'memory')],
    [t('dv_disks'), disks.length ? t(disks.length === 1 ? 'dv_one_disk' : 'dv_disks_total', { count: disks.length, size: size(total) }) : finding('disk_drives', 'disks')],
    [t('finding_uptime'), finding('uptime')],
    [t('hostname'), device.hostname], [t('mac_address'), formatMac(device.mac_address, t('ip_only_host'))],
    [t('vendor'), device.vendor], [t('manufacturer_detected'), device.vendor_override ? device.vendor_detected : null], [t('first_seen'), formatDayTime(device.first_seen, lang)],
  ] satisfies [string, ReactNode][]).filter(([, value]) => Boolean(value))
  const documentation = ([
    [t('purpose'), device.purpose], [t('responsible'), device.responsible], [t('location'), device.location], [t('asset_tag'), device.asset_tag], [t('cmdb_id'), device.cmdb_id],
    [t('password_location'), device.password_location], [t('description'), device.description], [t('notes'), device.notes],
  ] as [string, string | null | undefined][]).filter((item) => Boolean(item[1])).map(([label, value]): [string, ReactNode] => [label, <span className="whitespace-pre-wrap">{value}</span>])

  const answered = pings.filter((item) => item.success && item.latency_ms !== null)
  const average = answered.length ? answered.reduce((sum, item) => sum + (item.latency_ms ?? 0), 0) / answered.length : null
  const slowest = Math.max(1, ...answered.map((item) => item.latency_ms ?? 0))
  const manager = (name: string, text: string, badge: ReactNode) => (
    <li className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
      <div className="min-w-0"><p className="text-sm font-semibold text-text-base">{name}</p><p className="mt-0.5 break-words text-[13px] text-text-muted">{text}</p></div>{badge}
    </li>
  )
  const vm = device.vsphere_inventory?.[0]
  const managed = Boolean(agent || config?.enabled || vm || idoit)

  return (
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="min-w-0 space-y-5">
        {notices.length > 0 && (
          <section aria-label={t('ds_ov_attention')} className="divide-y divide-border rounded-xl border border-border bg-surface px-5">
            {notices.map((item) => (
              <div key={item.key} className="flex flex-wrap items-center gap-x-4 gap-y-3 py-3.5">
                <Icon name={item.level} className={`h-5 w-5 ${item.level === 'error' ? 'text-danger' : 'text-warning'}`} />
                <div className="min-w-0 flex-1 basis-56"><p className="font-semibold text-text-base">{item.title}</p>{item.hint && <p className="mt-0.5 break-words text-sm text-text-muted">{item.hint}</p>}</div>
                <Link className={buttonLink.outline} to={link(item.tab)}>{item.action}</Link>
              </div>
            ))}
          </section>
        )}
        <Panel><Heading title={t('dv_system')} /><Facts items={system} /></Panel>
        {device.device_type_estimate && (
          <Panel className="space-y-4" id="device-type-estimate">
            <Heading title={`${t('dt_estimate')}: ${device.device_type_estimate.predicted_class}`} hint={`${t('dt_documented_type')}: ${device.device_class}`}
              action={<Badge variant={device.device_type_estimate.review_status === 'pending' ? 'warning' : 'muted'}>{t(`dt_${device.device_type_estimate.review_status}`)}</Badge>} />
            <EstimateDetails estimate={device.device_type_estimate} />
            {device.device_type_estimate.review_status === 'pending' && <EstimateDecision deviceId={device.id} estimate={device.device_type_estimate} onDone={() => devicesApi.get(device.id).then(onDevice).catch(() => {})} />}
          </Panel>
        )}
        {device.inferred_os_family && (
          <div className="rounded-xl border border-border bg-surface p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-base font-semibold text-text-base">{t('os_family_estimate')}</p>
                <p className="mt-1 text-[13px] text-text-muted">{t('os_family_estimate_hint')}</p>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant={device.inferred_os_family === 'Unknown' ? 'muted' : 'primary'}>{device.inferred_os_family}</Badge>
                {device.os_inference_confidence && (
                  <span className="text-[13px] text-text-muted">
                    {t('os_inference_confidence')}: {device.os_inference_confidence}
                  </span>
                )}
              </div>
            </div>
            {device.os_inference_reasons && device.os_inference_reasons.length > 0 && (
              <div className="mt-3">
                <p className="text-[13px] font-medium text-text-muted">{t('os_inference_evidence')}</p>
                <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-text-base">
                  {device.os_inference_reasons.map((reason) => <li key={reason}>{reason}</li>)}
                </ul>
              </div>
            )}
          </div>
        )}


        <Panel id="device-documentation">
          <Heading title={t('documentation')} action={<button type="button" className="text-sm font-medium text-accent hover:underline" onClick={onEdit}>{t('edit')}</button>} />
          {documentation.length > 0 ? <Facts items={documentation} /> : <p className="text-sm text-text-muted">{t('dv_doc_none')}</p>}
        </Panel>
        {idoit && <IdoitPanel device={device} onDevice={onDevice} />}
      </div>
      <div className="min-w-0 space-y-5">
        <Panel id="device-ping-history">
          <Heading title={t('dv_reachability')} />
          {pings.length > 0 && <>
            <div className="mb-3 flex h-12 items-end gap-[3px]" role="img" aria-label={t('dv_ping_summary', { count: pings.length, ms: average === null ? '–' : average.toFixed(1), failed: pings.filter((item) => !item.success).length })}>
              {pings.slice(0, 48).reverse().map((item) => <span key={item.id} title={`${formatDayTime(item.checked_at, lang)} · ${item.success ? `${item.latency_ms ?? '–'} ms` : t('offline')}`}
                className={`min-w-[3px] flex-1 rounded-sm ${item.success ? 'bg-primary' : 'bg-danger'}`} style={{ height: item.success ? `${Math.max(16, (item.latency_ms ?? 0) / slowest * 80)}%` : '100%' }} />)}
            </div>
            <p className="mb-3 text-[13px] text-text-muted">{t('dv_ping_summary', { count: pings.length, ms: average === null ? '–' : average.toLocaleString(lang, { maximumFractionDigits: 1 }), failed: pings.filter((item) => !item.success).length })}</p>
          </>}
          <Facts items={[
            [t('last_seen'), formatRelativeTime(device.last_seen, lang)],
            [t('reachability'), device.reachability_sources?.length ? device.reachability_sources.map((source) => t(REACHABILITY[source])).join(' · ') : t('reachability_none')],
          ]} />
        </Panel>
        <Panel>
          <Heading title={t('dv_managed')} action={<Link className="text-sm font-medium text-accent hover:underline" to={link('sources')}>{t('dv_tab_sources')}</Link>} />
          {managed ? <ul className="divide-y divide-border">
            {agent && manager(t('dv_agent'), agent.last_seen_at ? t('dv_agent_last', { time: formatDayTime(agent.last_seen_at, lang) }) : t('dv_agent_never'),
              agent.revoked ? <Badge variant="danger">{t('agent_view_revoked')}</Badge> : update ? <Badge variant="warning">{t('dv_update')}</Badge> : <Badge variant={agent.last_seen_at ? 'success' : 'muted'}>{t(agent.last_seen_at ? 'dv_source_active' : 'dv_source_waiting')}</Badge>)}
            {config?.enabled && manager(t('ds_src_agentless'), latestRun && !agent ? t('dv_scan_last', { time: formatDayTime(latestRun.started_at, lang) }) : config.last_scan_at ? t('dv_scan_last', { time: formatDayTime(config.last_scan_at, lang) }) : t('deep_scan_never_scanned'),
              latestRun?.status === 'error' ? <Badge variant="danger">{t('deep_scan_status_error')}</Badge> : <Badge variant={config.last_scan_at ? 'success' : 'muted'}>{t(config.last_scan_at ? 'dv_source_active' : 'dv_source_waiting')}</Badge>)}
            {vm && manager('VMware', [vm.name, formatDayTime(vm.observed_at, lang)].join(' · '), <Badge variant={vm.match_status === 'stale' ? 'warning' : 'success'}>{t(vm.match_status === 'stale' ? 'vsphere_stale' : 'vsphere_existing')}</Badge>)}
            {idoit && manager('i-doit', device.idoit_sysid || t('idoit_object_id') + ': ' + (device.idoit_object_id || '–'), <Badge variant={device.idoit_sync_status === 'synced' ? 'success' : 'muted'}>{device.idoit_last_sync_at ? formatDayTime(device.idoit_last_sync_at, lang) : t('ds_never')}</Badge>)}
          </ul> : <p className="text-sm text-text-muted">{t('dv_managed_none')}</p>}
        </Panel>
        <Panel id="device-manual-connect" className="space-y-4">
          <h2 className="text-base font-semibold text-text-base">{t('dv_connections')}</h2>
          <ConnectButtons device={device} />
          <ManualConnectEntries device={device} onChange={(manual_connect_entries) => onDevice({ ...device, manual_connect_entries })} />
          {advancedViewEnabled && <div id="device-services" className="border-t border-border pt-4">
            <h3 className="mb-3 text-sm font-semibold text-text-base">{t('services')}</h3>
            <ServicesList deviceId={device.id} services={device.services} onChange={(services) => onDevice({ ...device, services })} />
          </div>}
        </Panel>
      </div>
    </div>
  )
}
