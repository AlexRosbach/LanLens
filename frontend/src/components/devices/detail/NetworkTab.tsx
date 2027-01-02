import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import toast from 'react-hot-toast'
import { devicesApi, type Device, type DeviceIpHistoryEntry, type PassiveDiscoveryObservation } from '../../../api/devices'
import { servicesApi } from '../../../api/services'
import { snmpApi, type SnmpSwitchPort, type SnmpSwitchPortsResponse } from '../../../api/snmp'
import { useI18n } from '../../../i18n'
import { useUiSettingsStore } from '../../../store/uiSettingsStore'
import { formatBitsPerSecond, formatCounter, formatDateTime, formatDayTime, formatRelativeTime, parseDateStr } from '../../../utils/formatters'
import { dedupePassiveObservations } from '../../../utils/passiveDiscovery'
import Badge from '../../ui/Badge'
import Button from '../../ui/Button'
import Modal from '../../ui/Modal'
import { Cell, Facts, Heading, Icon, Panel, Table, TextField } from '../../ui/kit'
import { SortTh, useSort } from '../../ui/sorting'
import DeviceDnsNamesCard from '../DeviceDnsNamesCard'
import { InfoRow, Metric } from './bits'

type TranslateFn = ReturnType<typeof useI18n>['t']

function portDisplayName(port: SnmpSwitchPort) {
  return port.alias || port.name || port.description || `ifIndex ${port.if_index}`
}

function formatRate(value?: number | null, unit = '/s') {
  if (value === null || value === undefined) return '—'
  return `${value.toLocaleString(undefined, { maximumFractionDigits: 2 })}${unit}`
}

function formatCompactRate(value?: number | null) {
  if (value === null || value === undefined) return '—'
  return Math.round(value).toLocaleString()
}

function portStatsTitleLines(port: SnmpSwitchPort, t: TranslateFn) {
  const lines = [
    portDisplayName(port),
    `${t('col_status')}: ${port.oper_status || '—'} / ${port.admin_status || '—'}`,
    `${t('snmp_port_speed')}: ${formatBitsPerSecond(port.speed_bps)}`,
    `${t('snmp_port_crc_errors')}: ${formatCounter(port.crc_errors)}`,
    `${t('snmp_port_collisions')}: ${formatCounter(port.collision_errors)}`,
    `${t('snmp_port_fragments')}: ${formatCounter(port.fragment_errors)}`,
    `${t('snmp_port_cast_packets')}: ${t('snmp_port_cast_packet_values', {
      inUcast: formatCounter(port.in_unicast_packets),
      inNucast: formatCounter(port.in_non_unicast_packets),
      outUcast: formatCounter(port.out_unicast_packets),
      outNucast: formatCounter(port.out_non_unicast_packets),
    })}`,
    `${t('snmp_port_discards_errors')}: ${t('snmp_port_discard_error_values', {
      inDiscards: formatCounter(port.in_discards),
      outDiscards: formatCounter(port.out_discards),
      inErrors: formatCounter(port.in_errors),
      outErrors: formatCounter(port.out_errors),
    })}`,
    `${t('snmp_port_counter_rates')}: ${t('snmp_port_counter_rate_values', {
      inbound: formatRate(port.in_packets_per_second),
      outbound: formatRate(port.out_packets_per_second),
      errors: formatRate(port.errors_per_minute, '/min'),
      discards: formatRate(port.discards_per_minute, '/min'),
      layer1: formatRate(port.layer1_errors_per_minute, '/min'),
    })}`,
  ]
  if (port.unknown_protocols !== null && port.unknown_protocols !== undefined) {
    lines.push(`${t('snmp_port_unknown_protocols')}: ${formatCounter(port.unknown_protocols)}`)
  }
  if (port.endpoints.length > 0) {
    lines.push(t('switch_port_known_endpoints'))
    for (const endpoint of port.endpoints) {
      const endpointLabel = endpoint.device_label || endpoint.mac_address
      const vlan = endpoint.vlan ? `VLAN ${endpoint.vlan}` : ''
      const endpointParts = [endpointLabel]
      if (endpoint.device_label && endpoint.device_label.toLowerCase() !== endpoint.mac_address.toLowerCase()) {
        endpointParts.push(endpoint.mac_address)
      }
      lines.push(`- ${[...endpointParts, vlan].filter(Boolean).join(' · ')}`)
    }
  } else {
    lines.push(t('switch_port_no_endpoint'))
  }
  return lines
}

function passiveMetadataEntries(row: PassiveDiscoveryObservation) {
  return Object.entries(row.metadata ?? {})
    .filter(([, value]) => value !== null && value !== undefined && value !== '')
    .map(([key, value]) => [key, typeof value === 'object' ? JSON.stringify(value) : String(value)] as const)
}

function passiveRawPayload(row: PassiveDiscoveryObservation) {
  return JSON.stringify(row, null, 2)
}

function passiveInferenceTone(confidence?: string | null) {
  if (confidence === 'high') return 'text-success border-success/30 bg-success/10'
  if (confidence === 'medium') return 'text-warning border-warning/30 bg-warning/10'
  return 'text-text-muted border-border bg-surface2/40'
}

function tlsStatusLabelKey(status?: string | null) {
  switch (status) {
    case 'valid':
      return 'tls_status_valid'
    case 'expiring_soon':
      return 'tls_status_expiring_soon'
    case 'expired':
      return 'tls_status_expired'
    default:
      return 'tls_status_unavailable'
  }
}

/** Ports, switch connection, names and addresses of one device. */
export default function NetworkTab({ device, onDevice }: { device: Device; onDevice: (device: Device) => void }) {
  const { t, lang } = useI18n()
  const navigate = useNavigate()
  const advancedViewEnabled = useUiSettingsStore((state) => state.advancedViewEnabled)
  const showPassiveDiscovery = useUiSettingsStore((state) => state.showPassiveDiscovery)
  const showTlsChecks = useUiSettingsStore((state) => state.showTlsChecks)
  const portSort = useSort(), ipSort = useSort(), passiveSort = useSort()
  const [ipHistory, setIpHistory] = useState<DeviceIpHistoryEntry[]>(device.ip_history ?? [])
  const [passiveObservations, setPassiveObservations] = useState<PassiveDiscoveryObservation[]>([])
  const [selectedPassiveObservation, setSelectedPassiveObservation] = useState<PassiveDiscoveryObservation | null>(null)
  const [switchPorts, setSwitchPorts] = useState<SnmpSwitchPortsResponse | null>(null)
  const [portScanInput, setPortScanInput] = useState('')
  const [portScanInputLoading, setPortScanInputLoading] = useState(false)
  const [portScanRequestedAt, setPortScanRequestedAt] = useState<number | null>(null)
  const [tlsCheckingIds, setTlsCheckingIds] = useState<number[]>([])
  const portScanRunning = portScanRequestedAt !== null

  useEffect(() => {
    let active = true
    devicesApi.getIpHistory(device.id).then((rows) => { if (active) setIpHistory(rows) }).catch(() => {})
    if (showPassiveDiscovery) devicesApi.getPassiveDiscovery(device.id).then((rows) => { if (active) setPassiveObservations(dedupePassiveObservations(rows)) }).catch(() => {})
    if (advancedViewEnabled) snmpApi.getDevicePorts(device.id).then((data) => { if (active) setSwitchPorts(data) }).catch(() => { if (active) setSwitchPorts(null) })
    return () => { active = false }
  }, [device.id, advancedViewEnabled, showPassiveDiscovery])

  useEffect(() => {
    if (portScanRequestedAt === null) return
    const timer = window.setInterval(async () => {
      try {
        const refreshed = await devicesApi.get(device.id)
        onDevice(refreshed)
        const latest = refreshed.latest_scan?.scanned_at ? parseDateStr(refreshed.latest_scan.scanned_at).getTime() : NaN
        if (!Number.isNaN(latest) && latest > portScanRequestedAt) setPortScanRequestedAt(null)
      } catch {
        // ignore transient polling errors while the scan is running
      }
    }, 3000)
    return () => window.clearInterval(timer)
  }, [device.id, portScanRequestedAt])

  async function scanPorts() {
    const value = portScanInput.trim()
    const isDefaultScan = value.length === 0
    const isSinglePort = /^\d+$/.test(value)
    const isPortRange = /^top:\d+$/.test(value) || /^\d+(-\d+)?(,\d+(-\d+)?)*$/.test(value)

    if (!isDefaultScan && !isSinglePort && !isPortRange) {
      toast.error(t('port_range_invalid'))
      return
    }

    setPortScanInputLoading(true)
    try {
      if (isDefaultScan) {
        await devicesApi.scanPorts(device.id)
        toast.success(t('port_scan_started'))
      } else if (isSinglePort) {
        const port = Number(value)
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          toast.error(t('single_port_invalid'))
          return
        }
        await devicesApi.scanSinglePort(device.id, port)
        toast.success(t('single_port_scan_started', { port }))
      } else {
        await devicesApi.scanPortRange(device.id, value)
        toast.success(t('port_range_scan_started', { range: value }))
      }
      setPortScanRequestedAt(Date.now())
      setPortScanInput('')
    } catch {
      toast.error(
        isDefaultScan
          ? t('port_scan_failed')
          : isSinglePort
            ? t('single_port_scan_failed')
            : t('port_range_scan_failed')
      )
    } finally {
      setPortScanInputLoading(false)
    }
  }
  async function handleCheckServiceTls(serviceId: number) {
    if (!device) return
    setTlsCheckingIds((ids) => [...ids, serviceId])
    try {
      const updatedService = await servicesApi.checkTls(device.id, serviceId)
      onDevice({
        ...device,
        services: device.services.map((service) => service.id === serviceId ? updatedService : service),
      })
      toast.success(t('tls_check_complete'))
    } catch {
      toast.error(t('tls_check_failed'))
    } finally {
      setTlsCheckingIds((ids) => ids.filter((id) => id !== serviceId))
    }
  }

  const ports = [...(device.latest_scan?.open_ports ?? [])].sort((first, second) => first.port - second.port)
  const visibleSwitchPorts = switchPorts?.has_visualization ? switchPorts.ports : []
  const tlsServices = device.services.filter((service) =>
    service.protocol === 'https' ||
    service.url?.toLowerCase().startsWith('https://') ||
    service.tls_checked_at ||
    service.tls_status ||
    service.tls_expires_at ||
    service.tls_error
  )
  const hasSnmpPortStats = Boolean(
    device.snmp_monitoring_enabled && (
      device.snmp_interface_speed_bps ||
      device.snmp_interface_crc_errors !== null && device.snmp_interface_crc_errors !== undefined ||
      device.snmp_interface_collision_errors !== null && device.snmp_interface_collision_errors !== undefined ||
      device.snmp_interface_fragment_errors !== null && device.snmp_interface_fragment_errors !== undefined
    )
  )

  const selectedPassiveMetadata = selectedPassiveObservation ? passiveMetadataEntries(selectedPassiveObservation) : []
  const connection = ([
    [t('idoit_export_snmp_switch'), device.snmp_switch], [t('idoit_export_snmp_port'), device.snmp_interface || device.snmp_interface_alias], [t('idoit_export_snmp_vlan'), device.snmp_vlan],
    [t('snmp_port_speed'), device.snmp_interface_speed_bps ? formatBitsPerSecond(device.snmp_interface_speed_bps) : null],
    [t('snmp_port_status'), [device.snmp_interface_oper_status, device.snmp_interface_admin_status].filter(Boolean).join(' / ')],
    [t('snmp_last_seen'), device.snmp_last_seen_at ? formatRelativeTime(device.snmp_last_seen_at, lang) : null],
  ] as [string, string | null | undefined][]).filter((item): item is [string, string] => Boolean(item[1]))

  return (
    <div className="space-y-7">
      <section id="device-open-ports">
        <Heading title={t('open_ports')} hint={device.latest_scan ? `${t('last_scanned')} ${formatDayTime(device.latest_scan.scanned_at, lang)}` : t('port_scan_not_scanned_yet')} action={
          <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => { event.preventDefault(); void scanPorts() }}>
            <TextField label={t('port_scan_input_help')} hideLabel value={portScanInput} placeholder={t('port_scan_input_placeholder')} title={t('port_scan_input_help')} wrapper="w-60" onChange={(event) => setPortScanInput(event.target.value)} />
            <Button type="submit" variant="outline" loading={portScanInputLoading} disabled={portScanRunning}><Icon name="refresh" />{portScanRunning ? t('port_scan_running') : t('scan_ports')}</Button>
          </form>
        } />
        {ports.length > 0 ? (
          <Table sort={portSort} minWidth={420} testId="device-ports" columns={[{ sortKey: 'port', label: t('dv_port') }, { sortKey: 'service', label: t('dv_service') }]}>
            {portSort.apply(ports, { port: (port) => [port.port, port.protocol] }).map((port) => <tr key={`${port.port}-${port.protocol}`}><Cell className="tabular-nums">{port.port} / {port.protocol.toUpperCase()}</Cell><Cell>{port.service || '–'}</Cell></tr>)}
          </Table>
        ) : device.latest_scan && <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('no_open_ports_found')}</p>}
      </section>

      {(connection.length > 0 || hasSnmpPortStats) && (
        <Panel className="space-y-4">
          <h2 className="text-base font-semibold text-text-base">{t('dv_connection')}</h2>
          {connection.length > 0 && <Facts items={connection} />}
          {hasSnmpPortStats && <div className="border-t border-border pt-4">
            <h3 className="mb-3 text-sm font-semibold text-text-base">{t('snmp_port_statistics')}</h3>
                <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                  <Metric label={t('snmp_port_crc_errors')} value={formatCounter(device.snmp_interface_crc_errors)} tone={(device.snmp_interface_crc_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <Metric label={t('snmp_port_collisions')} value={formatCounter(device.snmp_interface_collision_errors)} tone={(device.snmp_interface_collision_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <Metric label={t('snmp_port_fragments')} value={formatCounter(device.snmp_interface_fragment_errors)} tone={(device.snmp_interface_fragment_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <Metric label={t('snmp_port_unknown_protocols')} value={formatCounter(device.snmp_interface_unknown_protocols)} tone={(device.snmp_interface_unknown_protocols ?? 0) > 0 ? 'primary' : 'default'} />
                </div>
                <div className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                  <div className="rounded-lg border border-border bg-surface2/40 p-3">
                    <p className="font-semibold text-text-muted">{t('snmp_port_cast_packets')}</p>
                    <p className="mt-1 text-text-muted">
                      {t('snmp_port_cast_packet_values', {
                        inUcast: formatCounter(device.snmp_interface_in_unicast_packets),
                        inNucast: formatCounter(device.snmp_interface_in_non_unicast_packets),
                        outUcast: formatCounter(device.snmp_interface_out_unicast_packets),
                        outNucast: formatCounter(device.snmp_interface_out_non_unicast_packets),
                      })}
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface2/40 p-3">
                    <p className="font-semibold text-text-muted">{t('snmp_port_discards_errors')}</p>
                    <p className="mt-1 text-text-muted">
                      {t('snmp_port_discard_error_values', {
                        inDiscards: formatCounter(device.snmp_interface_in_discards),
                        outDiscards: formatCounter(device.snmp_interface_out_discards),
                        inErrors: formatCounter(device.snmp_interface_in_errors),
                        outErrors: formatCounter(device.snmp_interface_out_errors),
                      })}
                    </p>
                  </div>
                </div>
          </div>}
        </Panel>
      )}

      {visibleSwitchPorts.length > 0 && switchPorts?.switch && (
        <section id="device-switch-ports" className="rounded-xl border border-border bg-surface p-5">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-text-base">{t('switch_port_visualization')}</h2>
              <p className="mt-1 text-sm text-text-muted">
                {t('switch_port_visualization_hint', {
                  switch: switchPorts.switch.name,
                  count: visibleSwitchPorts.length,
                })}
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs text-text-muted">
              <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-success" />{t('active')}</span>
              <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-surface2" />{t('inactive')}</span>
            </div>
          </div>
          <div className="grid grid-cols-4 gap-2 sm:grid-cols-8 lg:grid-cols-12">
            {visibleSwitchPorts.map((port) => {
              const linkedEndpoint = port.endpoints.find((endpoint) => endpoint.device_id)
              const hasErrors = (port.crc_errors ?? 0) > 0 || (port.collision_errors ?? 0) > 0 || (port.fragment_errors ?? 0) > 0
              const titleLines = portStatsTitleLines(port, t)
              return (
                <button
                  key={port.if_index}
                  type="button"
                  title={titleLines.join('\n')}
                  disabled={!linkedEndpoint?.device_id}
                  onClick={() => linkedEndpoint?.device_id && navigate(`/devices/${linkedEndpoint.device_id}`)}
                  className={`min-h-24 rounded-lg border px-2 py-2 text-left transition-colors focus:outline-none focus:ring-2 focus:ring-primary/40 ${
                    port.is_active
                      ? 'border-success/40 bg-success/10 hover:border-success'
                      : 'border-border bg-surface2/40 hover:border-text-subtle'
                  } ${linkedEndpoint?.device_id ? 'cursor-pointer' : 'cursor-default'}`}
                >
                  <span className={`mb-1 block h-2 rounded-full ${port.is_active ? 'bg-success' : 'bg-surface2'}`} />
                  <span className="block truncate text-xs font-semibold text-text-base">{port.name || `#${port.if_index}`}</span>
                  <span className="mt-1 block truncate text-xs text-text-muted">{port.alias || port.description || `ifIndex ${port.if_index}`}</span>
                  <span className="mt-2 block truncate text-xs text-text-muted">{formatBitsPerSecond(port.speed_bps)}</span>
                  {(port.in_packets_per_second !== null && port.in_packets_per_second !== undefined) ||
                  (port.out_packets_per_second !== null && port.out_packets_per_second !== undefined) ? (
                    <span className="mt-1 block truncate text-xs text-primary" title={t('snmp_port_counter_rates')}>
                      {t('snmp_port_rate_short', {
                        inbound: formatCompactRate(port.in_packets_per_second),
                        outbound: formatCompactRate(port.out_packets_per_second),
                      })}
                    </span>
                  ) : null}
                  <span className={`mt-1 block truncate text-xs ${hasErrors ? 'text-danger' : 'text-text-muted'}`}>
                    {t('snmp_port_error_short', {
                      crc: formatCounter(port.crc_errors),
                      collisions: formatCounter(port.collision_errors),
                      fragments: formatCounter(port.fragment_errors),
                    })}
                  </span>
                  <span className="mt-1 block truncate text-xs text-text-muted">
                    {port.endpoints.length > 0 ? t('switch_port_endpoint_count', { count: port.endpoints.length }) : t('switch_port_empty')}
                  </span>
                </button>
              )
            })}
          </div>
        </section>
      )}

      <DeviceDnsNamesCard device={device} onChanged={() => devicesApi.get(device.id).then(onDevice).catch(() => {})} />

      <section id="device-ip-history">
        <Heading title={t('ip_history')} />
        {ipHistory.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('ip_history_empty')}</p> : (
          <Table sort={ipSort} minWidth={560} columns={[{ sortKey: 'ip_address', label: t('ip_address') }, { sortKey: 'first_seen', label: t('first_seen') }, { sortKey: 'last_seen', label: t('last_seen') }, { sortKey: 'seen_count', label: t('seen_count'), align: 'right' }]}>
            {ipSort.apply(ipHistory).map((entry) => <tr key={entry.id}><Cell className="font-mono">{entry.ip_address}</Cell><Cell>{formatDayTime(entry.first_seen, lang)}</Cell><Cell>{formatDayTime(entry.last_seen, lang)}</Cell><Cell align="right">{entry.seen_count.toLocaleString(lang)}</Cell></tr>)}
          </Table>
        )}
      </section>

      {showPassiveDiscovery && passiveObservations.length > 0 && (
        <section id="device-passive-discovery" className="rounded-xl border border-border bg-surface p-5">
          <Heading title={t('device_section_discovery')} hint={t('multicast_discovery_unique_observations', { count: passiveObservations.length })} />
        <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-text-muted ">
                  <SortTh sort={passiveSort} sortKey="protocol" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_protocol')}</SortTh>
                  <SortTh sort={passiveSort} sortKey="service_name" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_service')}</SortTh>
                  <SortTh sort={passiveSort} sortKey="service_type" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_type')}</SortTh>
                  <SortTh sort={passiveSort} sortKey="inferred_device_class" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_inferred_class')}</SortTh>
                  <SortTh sort={passiveSort} sortKey="summary" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_summary')}</SortTh>
                  <SortTh sort={passiveSort} sortKey="observed_at" className="py-2 pr-3 text-left font-medium">{t('last_seen')}</SortTh>
                  <th className="py-2 text-right font-medium">{t('details')}</th>
                </tr>
              </thead>
              <tbody>
                {passiveSort.apply(passiveObservations).map((row) => (
                  <tr
                    key={row.id}
                    className="border-b border-border transition-colors last:border-0 hover:bg-surface2/55"
                  >
                    <td className="py-2 pr-3 font-mono text-text-muted">{row.protocol}</td>
                    <td className="py-2 pr-3 text-text-muted">{row.service_name || '—'}</td>
                    <td className="py-2 pr-3 text-text-muted">{row.service_type || '—'}</td>
                    <td className="py-2 pr-3">
                      {row.inferred_device_class ? (
                        <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${passiveInferenceTone(row.inference_confidence)}`}>
                          {row.inferred_device_class}
                          {row.inference_confidence ? ` · ${row.inference_confidence}` : ''}
                        </span>
                      ) : (
                        <span className="text-text-muted">—</span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-text-muted">{row.summary || '—'}</td>
                    <td className="py-2 pr-3 text-text-muted">{formatRelativeTime(row.observed_at, lang)}</td>
                    <td className="py-2 text-right">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => setSelectedPassiveObservation(row)}
                        aria-label={t('multicast_discovery_show_details', { protocol: row.protocol })}
                      >
                        {t('details')}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
        </div>
        </section>
      )}

      {showTlsChecks && (
        <section id="device-tls" className="rounded-xl border border-border bg-surface p-5">
          <Heading title={t('tls_certificates')} hint={t('tls_service_count', { count: tlsServices.length })} />
          {tlsServices.length === 0 ? <p className="text-sm text-text-muted">{t('tls_certificates_empty')}</p> : (
          <div className="space-y-3">
            {tlsServices.map((service) => (
              <div key={service.id} className="rounded-lg border border-border bg-surface2/40 p-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-text-base">{service.name}</p>
                    <p className="text-xs text-text-muted">
                      {service.url || `${service.protocol}://${device.ip_address ?? t('no_ip')}${service.port ? `:${service.port}` : ''}`}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {service.tls_status && (
                      <Badge variant={
                        service.tls_status === 'valid'
                          ? 'success'
                          : service.tls_status === 'expired' || service.tls_status === 'unavailable'
                            ? 'danger'
                            : 'warning'
                      }>
                        {t(tlsStatusLabelKey(service.tls_status))}
                      </Badge>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      loading={tlsCheckingIds.includes(service.id)}
                      onClick={() => handleCheckServiceTls(service.id)}
                    >
                      {t('tls_check')}
                    </Button>
                  </div>
                </div>
                <div className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
                  <InfoRow label={t('tls_expires_at')} value={service.tls_expires_at ? formatDateTime(service.tls_expires_at) : null} />
                  <InfoRow label={t('tls_issuer')} value={service.tls_issuer} />
                  <InfoRow label={t('tls_subject')} value={service.tls_subject} />
                  <InfoRow label={t('tls_sans')} value={service.tls_sans} />
                  <InfoRow label={t('tls_checked_at')} value={service.tls_checked_at ? formatRelativeTime(service.tls_checked_at, lang) : null} />
                  {service.tls_self_signed !== null && service.tls_self_signed !== undefined && (
                    <InfoRow label={t('tls_self_signed')} value={service.tls_self_signed ? t('yes') : t('no')} />
                  )}
                  {service.tls_error && (
                    <div className="col-span-2">
                      <p className="text-text-muted text-xs mb-0.5">{t('tls_error')}</p>
                      <p className="text-danger text-xs whitespace-pre-wrap">{service.tls_error}</p>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
          )}
        </section>
      )}

      {selectedPassiveObservation && (
        <Modal open maxWidth="max-w-3xl" onClose={() => setSelectedPassiveObservation(null)} title={t('multicast_discovery_observation_title', { protocol: selectedPassiveObservation.protocol.toUpperCase() })}>
          <p className="mb-4 text-sm text-text-muted">{t('multicast_discovery_detail')}</p>
              <div className="grid gap-3 sm:grid-cols-2">
                <InfoRow label={t('multicast_discovery_protocol')} value={selectedPassiveObservation.protocol} mono />
                <InfoRow label={t('last_seen')} value={formatDateTime(selectedPassiveObservation.observed_at)} />
                <InfoRow label={t('multicast_discovery_source_ip')} value={selectedPassiveObservation.source_ip} mono />
                <InfoRow label={t('multicast_discovery_source_mac')} value={selectedPassiveObservation.source_mac} mono />
                <InfoRow label={t('multicast_discovery_destination_ip')} value={selectedPassiveObservation.destination_ip} mono />
                <InfoRow label={t('multicast_discovery_linked_device')} value={selectedPassiveObservation.linked_device_label} />
                <InfoRow label={t('multicast_discovery_service')} value={selectedPassiveObservation.service_name} />
                <InfoRow label={t('multicast_discovery_type')} value={selectedPassiveObservation.service_type} />
                <InfoRow
                  label={t('multicast_discovery_inferred_class')}
                  value={selectedPassiveObservation.inferred_device_class}
                  tone={selectedPassiveObservation.inference_confidence === 'high' ? 'success' : selectedPassiveObservation.inference_confidence === 'medium' ? 'warning' : 'default'}
                />
                <InfoRow label={t('multicast_discovery_inference_confidence')} value={selectedPassiveObservation.inference_confidence} />
                <div className="sm:col-span-2">
                  <InfoRow label={t('multicast_discovery_summary')} value={selectedPassiveObservation.summary} />
                </div>
                {selectedPassiveObservation.inference_reasons && selectedPassiveObservation.inference_reasons.length > 0 && (
                  <div className="sm:col-span-2">
                    <InfoRow label={t('multicast_discovery_inference_reason')} value={selectedPassiveObservation.inference_reasons.join(', ')} />
                  </div>
                )}
              </div>

              <div className="mt-5 border-t border-border pt-4">
                <h4 className="mb-3 text-sm font-semibold text-text-muted">{t('details')}</h4>
                {selectedPassiveMetadata.length === 0 ? (
                  <p className="text-sm text-text-muted">{t('multicast_discovery_no_metadata')}</p>
                ) : (
                  <div className="grid gap-2 sm:grid-cols-2">
                    {selectedPassiveMetadata.map(([key, value]) => (
                      <div key={key} className="rounded-lg border border-border bg-surface2/40 p-3">
                        <p className="text-xs  text-text-muted">{key.split('_').join(' ')}</p>
                        <p className="mt-1 break-words font-mono text-xs text-text-muted">{value}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="mt-5 border-t border-border pt-4">
                <h4 className="mb-3 text-sm font-semibold text-text-muted">{t('multicast_discovery_raw')}</h4>
                <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-background p-3 text-xs leading-5 text-text-muted">
                  {passiveRawPayload(selectedPassiveObservation)}
                </pre>
              </div>
        </Modal>
      )}
    </div>
  )
}
