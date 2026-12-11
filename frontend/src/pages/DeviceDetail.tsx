import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { Device, DeviceIpHistoryEntry, DevicePingSample, PassiveDiscoveryObservation, devicesApi } from '../api/devices'
import { idoitApi, type IdoitSysidLookupResult } from '../api/idoit'
import type { ChangeEvent } from '../api/inventory'
import { servicesApi } from '../api/services'
import { SnmpSwitchPort, SnmpSwitchPortsResponse, snmpApi } from '../api/snmp'
import ConnectButtons from '../components/devices/ConnectButtons'
import DeviceClassIcon, { DEVICE_CLASSES, isVmClass } from '../components/devices/DeviceClassIcon'
import ServicesList from '../components/devices/ServicesList'
import ManualConnectEntries from '../components/devices/ManualConnectEntries'
import DeviceDnsNamesCard from '../components/devices/DeviceDnsNamesCard'
import IdoitSyncStatus, { IdoitSyncStatusBadge } from '../components/devices/IdoitSyncStatus'
import DeepScanPanel from '../components/deep-scan/DeepScanPanel'
import VmHostSection from '../components/deep-scan/VmHostSection'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'
import Input from '../components/ui/Input'
import Spinner from '../components/ui/Spinner'
import { useI18n } from '../i18n'
import { useUiSettingsStore } from '../store/uiSettingsStore'
import { formatBitsPerSecond, formatCounter, formatDateTime, formatDeviceLabel, formatMac, formatRelativeTime } from '../utils/formatters'
import { dedupePassiveObservations } from '../utils/passiveDiscovery'

type TranslateFn = ReturnType<typeof useI18n>['t']

interface EditState {
  label: string
  deviceClass: string
  purpose: string
  description: string
  location: string
  responsible: string
  passwordLocation: string
  osInfo: string
  kernelVersion: string
  assetTag: string
  notes: string
  cmdbId: string
  idoitSysid: string
  vendorOverride: string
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

function toEditState(d: Device): EditState {
  return {
    label: d.label ?? '',
    deviceClass: d.device_class,
    purpose: d.purpose ?? '',
    description: d.description ?? '',
    location: d.location ?? '',
    responsible: d.responsible ?? '',
    passwordLocation: d.password_location ?? '',
    osInfo: d.os_info ?? '',
    kernelVersion: d.kernel_version ?? '',
    assetTag: d.asset_tag ?? '',
    notes: d.notes ?? '',
    cmdbId: d.cmdb_id ?? '',
    idoitSysid: d.idoit_sysid ?? '',
    vendorOverride: d.vendor_override ?? '',
  }
}

function InfoRow({ label, value, mono = false, tone = 'default' }: { label: string; value?: string | null; mono?: boolean; tone?: 'default' | 'success' | 'warning' }) {
  if (!value) return null
  const toneClass = tone === 'success' ? 'text-success' : tone === 'warning' ? 'text-warning' : 'text-text-muted'
  return (
    <div>
      <p className="text-text-subtle text-xs mb-0.5">{label}</p>
      <p className={`${toneClass} text-xs ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  )
}

function DetailMetric({ label, value, tone = 'default' }: { label: string; value: string | number; tone?: 'default' | 'success' | 'danger' | 'primary' }) {
  const toneClass = {
    default: 'text-text-base',
    success: 'text-success',
    danger: 'text-danger',
    primary: 'text-primary',
  }[tone]

  return (
    <div className="rounded-lg border border-border bg-surface2/45 px-3 py-2">
      <p className="text-[11px] uppercase tracking-wide text-text-subtle">{label}</p>
      <p className={`mt-1 truncate text-sm font-semibold ${toneClass}`}>{value}</p>
    </div>
  )
}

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

const REACHABILITY_SOURCE_KEYS = {
  vmware: 'reachability_source_vmware',
  agent: 'reachability_source_agent',
  network: 'reachability_source_network',
} as const

export default function DeviceDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { t, lang } = useI18n()
  const advancedViewEnabled = useUiSettingsStore((state) => state.advancedViewEnabled)
  const showCmdbIntegrations = useUiSettingsStore((state) => state.showCmdbIntegrations)
  const showPassiveDiscovery = useUiSettingsStore((state) => state.showPassiveDiscovery)
  const showTlsChecks = useUiSettingsStore((state) => state.showTlsChecks)
  const showPingHistory = useUiSettingsStore((state) => state.showPingHistory)
  const [device, setDevice] = useState<Device | null>(null)
  const [ipHistory, setIpHistory] = useState<DeviceIpHistoryEntry[]>([])
  const [pingHistory, setPingHistory] = useState<DevicePingSample[]>([])
  const [passiveObservations, setPassiveObservations] = useState<PassiveDiscoveryObservation[]>([])
  const [switchPorts, setSwitchPorts] = useState<SnmpSwitchPortsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [editing, setEditing] = useState(false)
  const [form, setForm] = useState<EditState | null>(null)
  const [saving, setSaving] = useState(false)
  const [archiving, setArchiving] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [refreshStatusLoading, setRefreshStatusLoading] = useState(false)
  const [portScanInput, setPortScanInput] = useState('')
  const [portScanInputLoading, setPortScanInputLoading] = useState(false)
  const [portScanRunning, setPortScanRunning] = useState(false)
  const [portScanRequestedAt, setPortScanRequestedAt] = useState<number | null>(null)
  const [timeline, setTimeline] = useState<ChangeEvent[]>([])
  const [timelineExpanded, setTimelineExpanded] = useState(false)
  const [timelineSource, setTimelineSource] = useState('all')
  const [idoitSyncing, setIdoitSyncing] = useState(false)
  const [idoitTestingSysid, setIdoitTestingSysid] = useState(false)
  const [idoitSysidLookup, setIdoitSysidLookup] = useState<IdoitSysidLookupResult | null>(null)
  const [tlsCheckingIds, setTlsCheckingIds] = useState<number[]>([])
  const [selectedPassiveObservation, setSelectedPassiveObservation] = useState<PassiveDiscoveryObservation | null>(null)
  const sectionNavRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!id) return
    devicesApi.get(Number(id)).then(async (d) => {
      let currentDevice = d
      try {
        await devicesApi.markViewed(d.id)
        if (!d.is_registered) {
          currentDevice = await devicesApi.update(d.id, { is_registered: true })
        }
      } catch {
        // best effort
      }
      setDevice(currentDevice)
      setIpHistory(currentDevice.ip_history ?? [])
      setForm(toEditState(currentDevice))
      devicesApi.getIpHistory(currentDevice.id).then(setIpHistory).catch(() => {})
      if (showPingHistory) {
        devicesApi.getPingHistory(currentDevice.id).then(setPingHistory).catch(() => {})
      }
      if (showPassiveDiscovery) {
        devicesApi.getPassiveDiscovery(currentDevice.id).then((rows) => setPassiveObservations(dedupePassiveObservations(rows))).catch(() => {})
      }
      if (advancedViewEnabled) {
        snmpApi.getDevicePorts(currentDevice.id).then(setSwitchPorts).catch(() => setSwitchPorts(null))
      } else {
        setSwitchPorts(null)
      }
      devicesApi.getTimeline(currentDevice.id).then(setTimeline).catch(() => {})
    }).finally(() => setLoading(false))
  }, [advancedViewEnabled, id, showPassiveDiscovery, showPingHistory])

  useEffect(() => {
    if (!id) return
    let active = true
    const refresh = () => devicesApi.getTimeline(Number(id)).then(rows => {if (active) setTimeline(rows)}).catch(() => {})
    const timer = window.setInterval(refresh, 15000)
    window.addEventListener("focus", refresh)
    return () => {active=false;window.clearInterval(timer);window.removeEventListener("focus", refresh)}
  }, [id])

  useEffect(() => {
    if (!portScanRunning || !device?.id) return

    const timer = window.setInterval(async () => {
      try {
        const refreshed = await devicesApi.get(device.id)
        setDevice(refreshed)

        if (!refreshed.latest_scan?.scanned_at || portScanRequestedAt == null) return
        const latestScanAt = new Date(refreshed.latest_scan.scanned_at).getTime()
        if (!Number.isNaN(latestScanAt) && latestScanAt > portScanRequestedAt) {
          setPortScanRunning(false)
          setPortScanRequestedAt(null)
        }
      } catch {
        // ignore transient polling errors while scan is running
      }
    }, 3000)

    return () => window.clearInterval(timer)
  }, [device?.id, portScanRequestedAt, portScanRunning])

  function field(key: keyof EditState) {
    return {
      value: form?.[key] ?? '',
      onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
        setForm((f) => f ? { ...f, [key]: e.target.value } : f),
    }
  }

  async function handleSave() {
    if (!device || !form) return
    const nullableText = (value: string) => {
      const trimmed = value.trim()
      return trimmed ? trimmed : null
    }
    setSaving(true)
    try {
      const payload = {
        label: nullableText(form.label),
        device_class: form.deviceClass.trim() || 'Unknown',
        vendor_override: nullableText(form.vendorOverride),
        purpose: nullableText(form.purpose),
        description: nullableText(form.description),
        location: nullableText(form.location),
        responsible: nullableText(form.responsible),
        password_location: nullableText(form.passwordLocation),
        os_info: nullableText(form.osInfo),
        asset_tag: nullableText(form.assetTag),
        notes: nullableText(form.notes),
        cmdb_id: nullableText(form.cmdbId),
        idoit_sysid: form.idoitSysid.trim() || null,
        is_registered: true,
      }
      const kernelVersion = nullableText(form.kernelVersion)
      if (kernelVersion !== device.kernel_version) {
        Object.assign(payload, { kernel_version: kernelVersion })
      }
      const updated = await devicesApi.update(device.id, payload)
      setDevice(updated)
      setForm(toEditState(updated))
      setEditing(false)
      toast.success(t('device_updated'))
    } catch {
      toast.error(t('save_failed'))
    } finally {
      setSaving(false)
    }
  }

  const handleDeepScanCompleted = useCallback(async () => {
    if (!device) return
    const previousKernelVersion = device.kernel_version ?? ''
    const refreshed = await devicesApi.get(device.id)
    setDevice(refreshed)
    setForm((current) => {
      if (!current || !editing) return toEditState(refreshed)
      if (current.kernelVersion === previousKernelVersion) {
        return { ...current, kernelVersion: refreshed.kernel_version ?? '' }
      }
      return current
    })
  }, [device, editing])

  function handleCancelEdit() {
    if (device) setForm(toEditState(device))
    setEditing(false)
  }

  async function handleDelete() {
    if (!device || !confirm(t('device_delete_confirm'))) return
    setDeleting(true)
    try {
      await devicesApi.delete(device.id)
      toast.success(t('device_removed'))
      navigate('/')
    } catch {
      toast.error(t('device_delete_failed'))
      setDeleting(false)
    }
  }

  async function handleArchive() {
    if (!device || device.is_archived || !confirm(t('device_archive_confirm'))) return
    setArchiving(true)
    try {
      const updated = await devicesApi.archive(device.id)
      setDevice(updated)
      setForm(toEditState(updated))
      setIpHistory(updated.ip_history ?? ipHistory)
      toast.success(t('device_archived'))
    } catch {
      toast.error(t('device_archive_failed'))
    } finally {
      setArchiving(false)
    }
  }

  async function handleRefreshStatus() {
    if (!device) return
    setRefreshStatusLoading(true)
    try {
      const updated = await devicesApi.refreshStatus(device.id)
      setDevice(updated)
      setForm(toEditState(updated))
      setIpHistory(updated.ip_history ?? ipHistory)
      devicesApi.getIpHistory(updated.id).then(setIpHistory).catch(() => {})
      if (showPingHistory) {
        devicesApi.getPingHistory(updated.id).then(setPingHistory).catch(() => {})
      }
      if (showPassiveDiscovery) {
        devicesApi.getPassiveDiscovery(updated.id).then((rows) => setPassiveObservations(dedupePassiveObservations(rows))).catch(() => {})
      }
      devicesApi.getTimeline(updated.id).then(setTimeline).catch(() => {})
      toast.success(updated.is_online ? t('device_status_online') : t('device_status_offline'))
    } catch {
      toast.error(t('device_status_refresh_failed'))
    } finally {
      setRefreshStatusLoading(false)
    }
  }

  async function handleIdoitSyncNow() {
    if (!device) return
    setIdoitSyncing(true)
    try {
      const result = await idoitApi.syncDevice(device.id)
      if (result.status === 'mapping_error' || result.status === 'error' || result.errors?.length) {
        toast.error(result.error?.message || result.errors?.join('; ') || t('idoit_sync_failed'))
      } else if (result.skipped || result.status === 'match_required' || result.status === 'skipped') {
        toast(t(result.skip_reason === 'match_required' || result.status === 'match_required'
          ? 'idoit_sync_match_required' : 'idoit_sync_skipped'), { icon: 'ℹ️' })
      } else if (result.status === 'synced_with_warnings' || result.warnings?.length) {
        toast(t('idoit_sync_warnings'), { icon: '⚠️' })
      } else if (result.status === 'synced' && result.upstream_write_performed) {
        toast.success(t('idoit_sync_started'))
      } else {
        toast.error(t('idoit_sync_failed'))
      }
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
      const message = typeof detail === 'object' && detail && 'message' in detail
        ? String((detail as { message?: unknown }).message)
        : t('idoit_sync_failed')
      toast.error(message)
    } finally {
      // Refresh failures and skipped outcomes as well; do not turn a successful
      // upstream sync into an error just because this display refresh fails.
      devicesApi.get(device.id).then(setDevice).catch(() => {})
      setIdoitSyncing(false)
    }
  }

  async function handleTestIdoitSysid() {
    if (!device) return
    const sysid = form?.idoitSysid.trim() || device.idoit_sysid || ''
    if (!sysid.trim()) {
      toast.error(t('idoit_sysid_lookup_missing'))
      return
    }
    setIdoitTestingSysid(true)
    try {
      const result = await idoitApi.testDeviceSysid(device.id, sysid.trim())
      setIdoitSysidLookup(result)
      if (result.ok) {
        toast.success(t('idoit_sysid_lookup_found', { objectId: result.object_id || '—' }))
      } else {
        toast.error(t('idoit_sysid_lookup_not_found'))
      }
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
      const message = typeof detail === 'object' && detail && 'message' in detail
        ? String((detail as { message?: unknown }).message)
        : t('idoit_sysid_lookup_failed')
      toast.error(message)
    } finally {
      setIdoitTestingSysid(false)
    }
  }

  async function handleIdoitSyncEnabledChange(enabled: boolean) {
    if (!device) return
    try {
      const updated = await devicesApi.update(device.id, { idoit_sync_enabled: enabled })
      setDevice(updated)
      setForm(toEditState(updated))
      toast.success(enabled ? t('idoit_device_sync_enabled') : t('idoit_device_sync_disabled'))
    } catch {
      toast.error(t('save_failed'))
    }
  }

  async function handleCheckServiceTls(serviceId: number) {
    if (!device) return
    setTlsCheckingIds((ids) => [...ids, serviceId])
    try {
      const updatedService = await servicesApi.checkTls(device.id, serviceId)
      setDevice({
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

  function scrollToDeviceSection(sectionId: string) {
    const target = document.getElementById(sectionId)
    if (!target) return

    const scroller = target.closest('main')
    const navHeight = sectionNavRef.current?.getBoundingClientRect().height ?? 0
    const gap = 18

    if (scroller) {
      const scrollerRect = scroller.getBoundingClientRect()
      const targetRect = target.getBoundingClientRect()
      const nextTop = scroller.scrollTop + targetRect.top - scrollerRect.top - navHeight - gap
      scroller.scrollTo({ top: Math.max(0, nextTop), behavior: 'smooth' })
      return
    }

    const targetTop = window.scrollY + target.getBoundingClientRect().top - navHeight - gap
    window.scrollTo({ top: Math.max(0, targetTop), behavior: 'smooth' })
  }

  if (loading) return <div className="flex justify-center py-16"><Spinner size="lg" /></div>
  if (!device || !form) return <p className="text-text-muted">{t('device_not_found')}</p>

  const hasDocumentation = device.purpose || device.description || device.location ||
    device.responsible || device.password_location || device.os_info || device.kernel_version || device.asset_tag || device.notes
  const tlsServices = device.services.filter((service) =>
    service.protocol === 'https' ||
    service.url?.toLowerCase().startsWith('https://') ||
    service.tls_checked_at ||
    service.tls_status ||
    service.tls_expires_at ||
    service.tls_error
  )
  const navSections = [
    { id: 'device-documentation', label: t('device_section_documentation'), visible: true },
    { id: 'device-switch-ports', label: t('device_section_switch_ports'), visible: !!switchPorts?.has_visualization },
    { id: 'device-passive-discovery', label: t('device_section_discovery'), visible: showPassiveDiscovery && passiveObservations.length > 0 },
    { id: 'device-ip-history', label: t('device_section_ip_history'), visible: true },
    { id: 'device-ping-history', label: t('device_section_ping_history'), visible: showPingHistory },
    { id: 'device-tls', label: t('device_section_tls'), visible: showTlsChecks },
    { id: 'device-services', label: t('device_section_services'), visible: advancedViewEnabled },
    { id: 'device-deep-scan', label: t('device_section_deep_scan'), visible: true },
    { id: 'device-open-ports', label: t('device_section_open_ports'), visible: true },
    { id: 'device-timeline', label: t('device_section_timeline'), visible: true },
  ].filter((section) => section.visible)
  const activeFeatureCount = [
    showPassiveDiscovery,
    showPingHistory,
    showTlsChecks,
    advancedViewEnabled,
    showCmdbIntegrations && device.idoit_enabled,
  ].filter(Boolean).length
  const showSectionNav = activeFeatureCount >= 2
  const sectionAnchorClass = showSectionNav ? 'scroll-mt-16' : undefined
  const openPortCount = device.latest_scan?.open_ports.length ?? 0
  const reachabilitySources = device.reachability_sources ?? []
  const reachabilityLabel = reachabilitySources.length > 0
    ? reachabilitySources.map((source) => t(REACHABILITY_SOURCE_KEYS[source])).join(' · ')
    : t('reachability_none')
  const onlineViaVmwareOnly = device.is_online && reachabilitySources.includes('vmware') && !reachabilitySources.includes('network')
  const visibleSwitchPorts = switchPorts?.has_visualization ? switchPorts.ports : []
  const hasPassiveDiscoveryObservations = passiveObservations.length > 0
  const selectedPassiveMetadata = selectedPassiveObservation ? passiveMetadataEntries(selectedPassiveObservation) : []
  const hasSnmpPortStats = Boolean(
    device.snmp_monitoring_enabled && (
      device.snmp_interface_speed_bps ||
      device.snmp_interface_crc_errors !== null && device.snmp_interface_crc_errors !== undefined ||
      device.snmp_interface_collision_errors !== null && device.snmp_interface_collision_errors !== undefined ||
      device.snmp_interface_fragment_errors !== null && device.snmp_interface_fragment_errors !== undefined
    )
  )

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-5">
      {/* Header */}
      <Card className="p-0 overflow-hidden">
        <div className="grid gap-0 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="flex min-w-0 flex-col gap-5 p-5">
            <div className="flex items-start justify-between gap-4">
              <div className="flex min-w-0 items-start gap-4">
                <button onClick={() => navigate('/')} className="mt-3 text-text-subtle hover:text-text-base transition-colors flex-shrink-0">
                  <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 19l-7-7 7-7" />
                  </svg>
                </button>
                <div className="flex h-14 w-14 flex-shrink-0 items-center justify-center rounded-xl border border-border bg-surface2">
                  <DeviceClassIcon deviceClass={device.device_class} className="w-7 h-7" />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="break-words text-2xl font-bold text-text-base">{formatDeviceLabel(device, t('ip_only_host'))}</h1>
                    {device.is_dhcp && (
                      <span className="text-xs bg-primary-dim text-primary border border-primary/20 px-1.5 py-0.5 rounded-full">
                        {t('badge_dhcp')}
                      </span>
                    )}
                    {device.segment_name && (
                      <span
                        className="text-xs px-1.5 py-0.5 rounded-full font-medium"
                        style={{
                          backgroundColor: (device.segment_color ?? '#6366f1') + '22',
                          color: device.segment_color ?? '#6366f1',
                          border: `1px solid ${(device.segment_color ?? '#6366f1')}44`,
                        }}
                      >
                        {device.segment_name}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-sm text-text-muted">{device.device_class} · {device.vendor ?? t('vendor_unknown')}</p>
                </div>
              </div>
              <div className="flex flex-shrink-0 flex-col items-end gap-2">
                <Badge variant={device.is_online ? 'success' : 'danger'} dot>
                  {device.is_online ? t('badge_online') : t('badge_offline')}
                </Badge>
                {onlineViaVmwareOnly && (
                  <span className="text-xs text-text-muted">{t('online_via_vmware')}</span>
                )}
                {!device.is_online && (
                  <Button variant="ghost" size="sm" loading={refreshStatusLoading} onClick={handleRefreshStatus}>
                    {t('refresh_status')}
                  </Button>
                )}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <DetailMetric label={t('ip_address')} value={device.ip_address || t('no_ip')} tone="primary" />
              <DetailMetric label={t('mac_address')} value={formatMac(device.mac_address, t('ip_only_host'))} />
              <DetailMetric label={t('last_seen')} value={formatRelativeTime(device.last_seen, lang)} tone={device.is_online ? 'success' : 'danger'} />
              <DetailMetric label={t('open_ports')} value={openPortCount} tone={openPortCount > 0 ? 'primary' : 'default'} />
            </div>
          </div>
          <div className="border-t border-border bg-surface2/25 p-5 lg:border-l lg:border-t-0">
            <h2 className="text-sm font-semibold text-text-muted mb-3">{t('connection_info')}</h2>
            <ConnectButtons device={device} />
            <div className="mt-4 grid grid-cols-2 gap-x-5 gap-y-3 text-sm">
              <InfoRow label={t('hostname')} value={device.hostname} mono />
              <InfoRow label={t('vendor')} value={device.vendor} />
              <InfoRow label={t('first_seen')} value={formatDateTime(device.first_seen)} />
              <InfoRow label={t('last_seen')} value={formatDateTime(device.last_seen)} />
              <InfoRow label={t('reachability')} value={reachabilityLabel} />
            </div>
          </div>
        </div>
      </Card>

      <DeviceDnsNamesCard
        device={device}
        onChanged={() => devicesApi.get(device.id).then(setDevice).catch(() => {})}
      />

      {showSectionNav && (
        <div
          ref={sectionNavRef}
          className="sticky top-0 z-20 -mx-1 rounded-xl border border-border bg-background/95 p-1.5 shadow-lg shadow-black/10 backdrop-blur"
        >
          <div className="flex gap-1.5 overflow-x-auto pb-0.5 sm:flex-wrap sm:overflow-visible sm:pb-0">
            {navSections.map((section) => (
              <button
                key={section.id}
                type="button"
                onClick={() => scrollToDeviceSection(section.id)}
                className="min-h-8 shrink-0 whitespace-nowrap rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium leading-5 text-text-muted transition-colors hover:border-primary hover:text-primary focus:outline-none focus:ring-2 focus:ring-primary/40"
              >
                {section.label}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Identity & Documentation */}
      <Card id="device-documentation" className={sectionAnchorClass}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-text-muted">{t('documentation')}</h2>
          {!editing ? (
            <Button variant="ghost" size="sm" onClick={() => setEditing(true)}>{t('edit')}</Button>
          ) : (
            <div className="flex gap-2">
              <Button variant="ghost" size="sm" onClick={handleCancelEdit}>{t('cancel')}</Button>
              <Button size="sm" onClick={handleSave} loading={saving}>{t('save')}</Button>
            </div>
          )}
        </div>

        {editing ? (
          <div className="flex flex-col gap-4">
            {/* Identity */}
            <div className="grid grid-cols-2 gap-3">
              <Input label={t('label')} placeholder={t('device_label_placeholder')} {...field('label')} />
              <Input label={t('asset_tag')} placeholder={t('asset_tag_placeholder')} {...field('assetTag')} />
              <Input label={t('manufacturer_override')} placeholder={device.vendor_detected ?? t('vendor_unknown')} hint={t('manufacturer_override_hint')} {...field('vendorOverride')} />
              {showCmdbIntegrations && device.idoit_enabled && (
                <Input label={t('idoit_sysid')} placeholder="SYSID_12345" {...field('idoitSysid')} />
              )}
              <div className="col-span-2 flex items-end gap-2">
                <div className="flex-1">
                  <label className="block text-sm font-medium text-text-muted mb-1">{t('cmdb_id')}</label>
                  <Input
                    value={form.cmdbId}
                    onChange={(e) => setForm((f) => f ? { ...f, cmdbId: e.target.value } : f)}
                    placeholder="DEV-0001"
                  />
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={async () => {
                    if (!device) return
                    try {
                      const updated = await devicesApi.generateCmdbId(device.id)
                      setDevice(updated)
                      setForm(toEditState(updated))
                      toast.success(t('cmdb_id_generated', { id: updated.cmdb_id ?? '' }))
                    } catch {
                      toast.error(t('failed_generate_cmdb_id'))
                    }
                  }}
                >
                  {t('generate')}
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-sm font-medium text-text-muted">{t('device_class')}</label>
              <div className="grid grid-cols-3 gap-2">
                {DEVICE_CLASSES.map((cls) => (
                  <button key={cls}
                    onClick={() => setForm((f) => f ? { ...f, deviceClass: cls } : f)}
                    className={`flex items-center gap-2 p-2 rounded-lg border text-xs font-medium transition-colors
                      ${form.deviceClass === cls
                        ? 'border-primary bg-primary-dim text-primary'
                        : 'border-border bg-surface2 text-text-muted hover:border-primary/50'}`}>
                    <DeviceClassIcon deviceClass={cls} className="w-4 h-4" />
                    {cls}
                  </button>
                ))}
              </div>
              <Input
                label={t('custom_device_class')}
                placeholder={t('custom_device_class_placeholder')}
                value={DEVICE_CLASSES.includes(form.deviceClass) ? '' : form.deviceClass}
                onChange={(e) => setForm((f) => f ? { ...f, deviceClass: e.target.value } : f)}
              />
            </div>

            {/* Documentation fields */}
            <div className="border-t border-border pt-4 grid grid-cols-2 gap-3">
              <Input label={t('purpose')} placeholder={t('purpose_placeholder')} {...field('purpose')} />
              <Input label={t('location')} placeholder={t('location_placeholder')} {...field('location')} />
              <Input label={t('responsible')} placeholder={t('responsible_placeholder')} {...field('responsible')} />
              <Input label={t('os_info')} placeholder={t('os_info_placeholder')} {...field('osInfo')} />
              <div className="col-span-2">
                <Input label={t('kernel_version')} placeholder={t('kernel_version_placeholder')} {...field('kernelVersion')} />
              </div>
              <div className="col-span-2">
                <Input label={t('password_location')} placeholder={t('password_location_placeholder')} {...field('passwordLocation')} />
              </div>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-sm font-medium text-text-muted">{t('description')}</label>
              <textarea
                rows={2}
                className="input-field resize-none"
                placeholder={t('description_placeholder')}
                {...field('description')}
              />
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-sm font-medium text-text-muted">{t('notes')}</label>
              <textarea
                rows={2}
                className="input-field resize-none"
                placeholder={t('notes_placeholder')}
                {...field('notes')}
              />
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-4">
            {/* Network identity */}
            <div className="grid grid-cols-2 gap-x-8 gap-y-3 text-sm">
              <InfoRow label={t('ip_address')} value={device.ip_address} mono />
              <InfoRow label={t('mac_address')} value={formatMac(device.mac_address, t('ip_only_host'))} mono />
              <InfoRow label={t('hostname')} value={device.hostname} mono />
              <InfoRow label={t('vendor')} value={device.vendor} />
              {device.vendor_override && <InfoRow label={t('manufacturer_detected')} value={device.vendor_detected} />}
              <InfoRow label={t('idoit_export_snmp_switch')} value={device.snmp_switch} />
              <InfoRow label={t('idoit_export_snmp_port')} value={device.snmp_interface || device.snmp_interface_alias} />
              <InfoRow label={t('idoit_export_snmp_vlan')} value={device.snmp_vlan} />
              <InfoRow label={t('snmp_port_speed')} value={device.snmp_interface_speed_bps ? formatBitsPerSecond(device.snmp_interface_speed_bps) : null} />
              <InfoRow label={t('snmp_port_status')} value={[device.snmp_interface_oper_status, device.snmp_interface_admin_status].filter(Boolean).join(' / ')} />
              <InfoRow label={t('snmp_last_seen')} value={device.snmp_last_seen_at ? formatRelativeTime(device.snmp_last_seen_at, lang) : null} />
              <InfoRow label={t('asset_tag')} value={device.asset_tag} />
              <InfoRow label={t('os_info')} value={device.os_info} />
              <InfoRow label={t('kernel_version')} value={device.kernel_version} mono />
              {device.cmdb_id && (
                <div>
                  <p className="text-text-subtle text-xs mb-0.5">{t('cmdb_id')}</p>
                  <p className="text-text-muted text-xs font-mono font-semibold text-primary">{device.cmdb_id}</p>
                </div>
              )}
              <div>
                <p className="text-text-subtle text-xs mb-0.5">{t('first_seen')}</p>
                <p className="text-text-muted text-xs">{formatDateTime(device.first_seen)}</p>
              </div>
              <div>
                <p className="text-text-subtle text-xs mb-0.5">{t('last_seen')}</p>
                <p className="text-text-muted text-xs">{formatRelativeTime(device.last_seen, lang)}</p>
              </div>
            </div>

            {device.inferred_os_family && (
              <div className="rounded-lg border border-border bg-surface2/40 p-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="text-xs font-semibold text-text-muted">{t('os_family_estimate')}</p>
                    <p className="mt-1 text-xs text-text-subtle">{t('os_family_estimate_hint')}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant={device.inferred_os_family === 'Unknown' ? 'muted' : 'primary'}>{device.inferred_os_family}</Badge>
                    {device.os_inference_confidence && (
                      <span className="text-xs text-text-subtle">
                        {t('os_inference_confidence')}: {device.os_inference_confidence}
                      </span>
                    )}
                  </div>
                </div>
                {device.os_inference_reasons && device.os_inference_reasons.length > 0 && (
                  <div className="mt-3">
                    <p className="text-[11px] font-medium uppercase tracking-wide text-text-subtle">{t('os_inference_evidence')}</p>
                    <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-text-muted">
                      {device.os_inference_reasons.map((reason) => <li key={reason}>{reason}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {showCmdbIntegrations && device.idoit_enabled && (
              <div className="border-t border-border pt-4">
                <div className="flex flex-wrap items-start justify-between gap-3 mb-3">
                  <h2 className="text-sm font-semibold text-text-muted">{t('idoit_sync')}</h2>
                  <div className="flex flex-wrap items-center gap-2">
                    <IdoitSyncStatusBadge status={device.idoit_sync_status} syncEnabled={device.idoit_sync_enabled} />
                    <Button size="sm" variant="outline" onClick={handleTestIdoitSysid} loading={idoitTestingSysid}>{t('idoit_test_sysid')}</Button>
                    <Button size="sm" variant="outline" onClick={handleIdoitSyncNow} loading={idoitSyncing}>{t('idoit_sync_now')}</Button>
                  </div>
                </div>
                <label className="mb-3 flex items-center gap-2 text-xs text-text-muted">
                  <input
                    type="checkbox"
                    checked={device.idoit_sync_enabled !== false}
                    onChange={(e) => handleIdoitSyncEnabledChange(e.target.checked)}
                  />
                  {t('idoit_device_sync_enabled_label')}
                </label>
                <IdoitSyncStatus status={device.idoit_sync_status} syncEnabled={device.idoit_sync_enabled} lastError={device.idoit_last_error} />
                <div className="grid grid-cols-2 gap-x-8 gap-y-3 text-sm">
                  <InfoRow label={t('idoit_object_id')} value={device.idoit_object_id} mono />
                  <InfoRow label={t('idoit_sysid')} value={device.idoit_sysid} mono />
                  <div>
                    <p className="text-text-subtle text-xs mb-0.5">{t('idoit_object')}</p>
                    {device.idoit_object_url ? (
                      <a className="text-xs text-primary hover:underline" href={device.idoit_object_url} target="_blank" rel="noreferrer">{t('open_in_idoit')}</a>
                    ) : (
                      <p className="text-text-muted text-xs">—</p>
                    )}
                  </div>
                  <InfoRow label={t('idoit_last_sync')} value={device.idoit_last_sync_at ? formatDateTime(device.idoit_last_sync_at) : null} />
                  <InfoRow label={t('idoit_last_validation')} value={device.idoit_last_validation_at ? formatDateTime(device.idoit_last_validation_at) : null} />
                  {idoitSysidLookup && (
                    <div className="col-span-2 rounded-lg border border-border bg-surface2/40 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <p className="text-text-subtle text-xs mb-0.5">{t('idoit_sysid_lookup_result')}</p>
                          <p className={`text-xs font-medium ${idoitSysidLookup.ok ? 'text-success' : 'text-warning'}`}>
                            {idoitSysidLookup.message || (idoitSysidLookup.ok ? t('idoit_sysid_lookup_found', { objectId: idoitSysidLookup.object_id || '—' }) : t('idoit_sysid_lookup_not_found'))}
                          </p>
                        </div>
                        {idoitSysidLookup.object_url && (
                          <a className="text-xs text-primary hover:underline" href={idoitSysidLookup.object_url} target="_blank" rel="noreferrer">{t('open_in_idoit')}</a>
                        )}
                      </div>
                      <details className="mt-2">
                        <summary className="cursor-pointer text-[11px] font-medium text-primary hover:underline">{t('debug_details')}</summary>
                        <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-surface p-2 font-mono text-[11px] text-text-muted border border-border">
                          {JSON.stringify(idoitSysidLookup.debug || {}, null, 2)}
                        </pre>
                      </details>
                    </div>
                  )}
                </div>
              </div>
            )}

            {hasSnmpPortStats && (
              <div className="border-t border-border pt-4">
                <h3 className="mb-3 text-sm font-semibold text-text-muted">{t('snmp_port_statistics')}</h3>
                <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                  <DetailMetric label={t('snmp_port_crc_errors')} value={formatCounter(device.snmp_interface_crc_errors)} tone={(device.snmp_interface_crc_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <DetailMetric label={t('snmp_port_collisions')} value={formatCounter(device.snmp_interface_collision_errors)} tone={(device.snmp_interface_collision_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <DetailMetric label={t('snmp_port_fragments')} value={formatCounter(device.snmp_interface_fragment_errors)} tone={(device.snmp_interface_fragment_errors ?? 0) > 0 ? 'danger' : 'default'} />
                  <DetailMetric label={t('snmp_port_unknown_protocols')} value={formatCounter(device.snmp_interface_unknown_protocols)} tone={(device.snmp_interface_unknown_protocols ?? 0) > 0 ? 'primary' : 'default'} />
                </div>
                <div className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                  <div className="rounded-lg border border-border bg-surface2/40 p-3">
                    <p className="font-semibold text-text-muted">{t('snmp_port_cast_packets')}</p>
                    <p className="mt-1 text-text-subtle">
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
                    <p className="mt-1 text-text-subtle">
                      {t('snmp_port_discard_error_values', {
                        inDiscards: formatCounter(device.snmp_interface_in_discards),
                        outDiscards: formatCounter(device.snmp_interface_out_discards),
                        inErrors: formatCounter(device.snmp_interface_in_errors),
                        outErrors: formatCounter(device.snmp_interface_out_errors),
                      })}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {/* Documentation fields */}
            {hasDocumentation && (
              <div className="border-t border-border pt-4 grid grid-cols-2 gap-x-8 gap-y-3 text-sm">
                <InfoRow label={t('purpose')} value={device.purpose} />
                <InfoRow label={t('location')} value={device.location} />
                <InfoRow label={t('responsible')} value={device.responsible} />
                <InfoRow label={t('password_location')} value={device.password_location} />
                {device.description && (
                  <div className="col-span-2">
                    <p className="text-text-subtle text-xs mb-0.5">{t('description')}</p>
                    <p className="text-text-muted text-xs whitespace-pre-wrap">{device.description}</p>
                  </div>
                )}
                {device.notes && (
                  <div className="col-span-2">
                    <p className="text-text-subtle text-xs mb-0.5">{t('notes')}</p>
                    <p className="text-text-muted text-xs whitespace-pre-wrap">{device.notes}</p>
                  </div>
                )}
              </div>
            )}

            {!hasDocumentation && (
              <p className="text-xs text-text-subtle border-t border-border pt-3">
                {t('no_device_documentation', { edit: t('edit') })}
              </p>
            )}
          </div>
        )}
      </Card>

      {visibleSwitchPorts.length > 0 && switchPorts?.switch && (
        <Card id="device-switch-ports" className={sectionAnchorClass}>
          <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-text-muted">{t('switch_port_visualization')}</h2>
              <p className="mt-1 text-xs text-text-subtle">
                {t('switch_port_visualization_hint', {
                  switch: switchPorts.switch.name,
                  count: visibleSwitchPorts.length,
                })}
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs text-text-subtle">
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
                  <span className="mt-1 block truncate text-[11px] text-text-subtle">{port.alias || port.description || `ifIndex ${port.if_index}`}</span>
                  <span className="mt-2 block truncate text-[11px] text-text-muted">{formatBitsPerSecond(port.speed_bps)}</span>
                  {(port.in_packets_per_second !== null && port.in_packets_per_second !== undefined) ||
                  (port.out_packets_per_second !== null && port.out_packets_per_second !== undefined) ? (
                    <span className="mt-1 block truncate text-[11px] text-primary" title={t('snmp_port_counter_rates')}>
                      {t('snmp_port_rate_short', {
                        inbound: formatCompactRate(port.in_packets_per_second),
                        outbound: formatCompactRate(port.out_packets_per_second),
                      })}
                    </span>
                  ) : null}
                  <span className={`mt-1 block truncate text-[11px] ${hasErrors ? 'text-danger' : 'text-text-muted'}`}>
                    {t('snmp_port_error_short', {
                      crc: formatCounter(port.crc_errors),
                      collisions: formatCounter(port.collision_errors),
                      fragments: formatCounter(port.fragment_errors),
                    })}
                  </span>
                  <span className="mt-1 block truncate text-[11px] text-text-muted">
                    {port.endpoints.length > 0 ? t('switch_port_endpoint_count', { count: port.endpoints.length }) : t('switch_port_empty')}
                  </span>
                </button>
              )
            })}
          </div>
        </Card>
      )}

      {/* IP History */}
      <Card id="device-ip-history" className={sectionAnchorClass}>
        <h2 className="text-sm font-semibold text-text-muted mb-3">{t('ip_history')}</h2>
        {ipHistory.length === 0 ? (
          <p className="text-sm text-text-subtle">{t('ip_history_empty')}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-border text-text-subtle uppercase tracking-wider">
                  <th className="py-2 pr-3 text-left font-medium">{t('ip_address')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('first_seen')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('last_seen')}</th>
                  <th className="py-2 text-left font-medium">{t('seen_count')}</th>
                </tr>
              </thead>
              <tbody>
                {ipHistory.map((entry) => (
                  <tr key={entry.id} className="border-b border-border last:border-0">
                    <td className="py-2 pr-3 font-mono text-text-muted">{entry.ip_address}</td>
                    <td className="py-2 pr-3 text-text-subtle">{formatDateTime(entry.first_seen)}</td>
                    <td className="py-2 pr-3 text-text-subtle">{formatRelativeTime(entry.last_seen, lang)}</td>
                    <td className="py-2 text-text-subtle">{entry.seen_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {showPassiveDiscovery && hasPassiveDiscoveryObservations && (
      <Card id="device-passive-discovery" className={sectionAnchorClass}>
        <div className="flex items-center justify-between gap-3 mb-3">
          <h2 className="text-sm font-semibold text-text-muted">{t('device_section_discovery')}</h2>
          <span className="text-xs text-text-subtle">
            {t('multicast_discovery_unique_observations', { count: passiveObservations.length })}
          </span>
        </div>
        <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-border text-text-subtle uppercase tracking-wider">
                  <th className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_protocol')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_service')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_type')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_inferred_class')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_summary')}</th>
                  <th className="py-2 pr-3 text-left font-medium">{t('last_seen')}</th>
                  <th className="py-2 text-right font-medium">{t('details')}</th>
                </tr>
              </thead>
              <tbody>
                {passiveObservations.map((row) => (
                  <tr
                    key={row.id}
                    className="border-b border-border transition-colors last:border-0 hover:bg-surface2/55"
                  >
                    <td className="py-2 pr-3 font-mono text-text-muted">{row.protocol}</td>
                    <td className="py-2 pr-3 text-text-muted">{row.service_name || '—'}</td>
                    <td className="py-2 pr-3 text-text-subtle">{row.service_type || '—'}</td>
                    <td className="py-2 pr-3">
                      {row.inferred_device_class ? (
                        <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${passiveInferenceTone(row.inference_confidence)}`}>
                          {row.inferred_device_class}
                          {row.inference_confidence ? ` · ${row.inference_confidence}` : ''}
                        </span>
                      ) : (
                        <span className="text-text-subtle">—</span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-text-subtle">{row.summary || '—'}</td>
                    <td className="py-2 pr-3 text-text-subtle">{formatRelativeTime(row.observed_at, lang)}</td>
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
      </Card>
      )}

      {selectedPassiveObservation && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="passive-discovery-detail-title"
          onClick={() => setSelectedPassiveObservation(null)}
        >
          <div
            className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-lg border border-border bg-surface shadow-2xl"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
              <div>
                <p className="text-xs uppercase tracking-wide text-text-subtle">{t('multicast_discovery_detail')}</p>
                <h3 id="passive-discovery-detail-title" className="mt-1 text-lg font-semibold text-text-base">
                  {t('multicast_discovery_observation_title', { protocol: selectedPassiveObservation.protocol.toUpperCase() })}
                </h3>
              </div>
              <button
                type="button"
                aria-label={t('multicast_discovery_close_details')}
                onClick={() => setSelectedPassiveObservation(null)}
                className="rounded-lg border border-border bg-surface2 px-2.5 py-1.5 text-sm text-text-muted transition-colors hover:border-primary hover:text-primary focus:outline-none focus:ring-2 focus:ring-primary/40"
              >
                ×
              </button>
            </div>
            <div className="overflow-y-auto p-5">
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
                  <p className="text-sm text-text-subtle">{t('multicast_discovery_no_metadata')}</p>
                ) : (
                  <div className="grid gap-2 sm:grid-cols-2">
                    {selectedPassiveMetadata.map(([key, value]) => (
                      <div key={key} className="rounded-lg border border-border bg-surface2/40 p-3">
                        <p className="text-[11px] uppercase tracking-wide text-text-subtle">{key.split('_').join(' ')}</p>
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
            </div>
          </div>
        </div>
      )}

      {/* Ping history */}
      {showPingHistory && (
      <Card id="device-ping-history" className={sectionAnchorClass}>
        <div className="flex items-center justify-between gap-3 mb-3">
          <h2 className="text-sm font-semibold text-text-muted">{t('ping_history')}</h2>
          {pingHistory.length > 0 && (
            <span className="text-xs text-text-subtle">
              {t('ping_history_samples', { count: pingHistory.length })}
            </span>
          )}
        </div>
        {pingHistory.length === 0 ? (
          <p className="text-sm text-text-subtle">{t('ping_history_empty')}</p>
        ) : (
          <div className="space-y-3">
            <div className="flex h-12 items-end gap-1 rounded-lg border border-border bg-surface2/30 p-2">
              {[...pingHistory].reverse().slice(-48).map((sample) => (
                <div
                  key={sample.id}
                  title={`${formatRelativeTime(sample.checked_at, lang)} · ${sample.success ? (sample.latency_ms == null ? '—' : `${sample.latency_ms} ms`) : t('offline')}`}
                  className={`flex-1 min-w-[3px] rounded-sm ${sample.success ? 'bg-success' : 'bg-danger'}`}
                  style={{ height: sample.success ? `${Math.max(18, Math.min(100, sample.latency_ms ?? 18))}%` : '22%' }}
                />
              ))}
            </div>
            <div className="grid grid-cols-3 gap-2 text-xs">
              {pingHistory.slice(0, 6).map((sample) => (
                <div key={sample.id} className="rounded-lg border border-border bg-surface2/40 p-2">
                  <p className={sample.success ? 'text-success' : 'text-danger'}>
                    {sample.success ? `${sample.latency_ms ?? '—'} ms` : t('offline')}
                  </p>
                  <p className="mt-1 text-text-subtle">{formatRelativeTime(sample.checked_at, lang)}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>
      )}

      {/* TLS certificates */}
      {showTlsChecks && (
      <Card id="device-tls" className={sectionAnchorClass}>
        <div className="flex items-center justify-between gap-3 mb-3">
          <h2 className="text-sm font-semibold text-text-muted">{t('tls_certificates')}</h2>
          <span className="text-xs text-text-subtle">{t('tls_service_count', { count: tlsServices.length })}</span>
        </div>
        {tlsServices.length === 0 ? (
          <p className="text-sm text-text-subtle">{t('tls_certificates_empty')}</p>
        ) : (
          <div className="space-y-3">
            {tlsServices.map((service) => (
              <div key={service.id} className="rounded-lg border border-border bg-surface2/40 p-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-text-base">{service.name}</p>
                    <p className="text-xs text-text-subtle">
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
                      <p className="text-text-subtle text-xs mb-0.5">{t('tls_error')}</p>
                      <p className="text-danger text-xs whitespace-pre-wrap">{service.tls_error}</p>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
      )}

      <Card id="device-manual-connect" className={sectionAnchorClass}>
        <h2 className="text-sm font-semibold text-text-muted mb-3">{t('manual_connect_title')}</h2>
        <ManualConnectEntries
          device={device}
          onChange={(manual_connect_entries) => setDevice({ ...device, manual_connect_entries })}
        />
      </Card>

      {/* Services */}
      {advancedViewEnabled && (
      <Card id="device-services" className={sectionAnchorClass}>
        <h2 className="text-sm font-semibold text-text-muted mb-3">{t('services')}</h2>
        <ServicesList
          deviceId={device.id}
          services={device.services}
          onChange={(services) => setDevice({ ...device, services })}
        />
      </Card>
      )}

      {/* Host assignment (only for VM device classes) */}
      {isVmClass(device.device_class) && (
        <VmHostSection deviceId={device.id} title={t('vm_host_section_title')} />
      )}

      {/* Deep Scan */}
      <Card id="device-deep-scan" className={sectionAnchorClass}>
        <h2 className="text-sm font-semibold text-text-muted mb-3">{t('deep_scan')}</h2>
        <DeepScanPanel deviceId={device.id} onScanCompleted={handleDeepScanCompleted} vmware={device.vsphere_inventory ?? []} />
      </Card>

      {/* Open Ports */}
      <Card id="device-open-ports" className={sectionAnchorClass}>
        <div className="flex items-center justify-between gap-3 mb-3 flex-wrap">
          <h2 className="text-sm font-semibold text-text-muted">
            {t('open_ports')}
            {device.latest_scan && (
              <span className="ml-2 text-xs font-normal text-text-subtle">
                ({t('last_scanned')} {formatRelativeTime(device.latest_scan.scanned_at, lang)})
              </span>
            )}
          </h2>
          <div className="flex flex-col gap-1 items-start">
            <div className="flex items-center gap-2 flex-wrap">
              <Input
                value={portScanInput}
                onChange={(e) => setPortScanInput(e.target.value)}
                placeholder={t('port_scan_input_placeholder')}
                className="w-52"
              />
              <Button
              size="sm"
              loading={portScanInputLoading}
              disabled={portScanRunning}
              onClick={async () => {
                if (!device) return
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
                  setPortScanRunning(true)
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
              }}
              >
                {portScanRunning ? t('port_scan_running') : t('scan_ports')}
              </Button>
            </div>
            <p className="text-xs text-text-subtle">{t('port_scan_input_help')}</p>
          </div>
        </div>
        {device.latest_scan ? (
          device.latest_scan.open_ports.length === 0 ? (
            <p className="text-sm text-text-subtle">{t('no_open_ports_found')}</p>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {device.latest_scan.open_ports.map((p) => (
                <div key={`${p.port}-${p.protocol}`}
                  className="flex items-center gap-2 bg-surface2 rounded-lg px-3 py-2 text-xs">
                  <span className="font-mono font-medium text-primary">{p.port}</span>
                  <span className="text-text-subtle">{p.protocol}</span>
                  <span className="text-text-muted ml-auto">{p.service}</span>
                </div>
              ))}
            </div>
          )
        ) : (
          <p className="text-sm text-text-subtle">{t('port_scan_not_scanned_yet')}</p>
        )}
      </Card>



      <Card id="device-timeline" className={sectionAnchorClass}>
        <h2 className="text-sm font-semibold text-text-muted mb-3">{t('change_timeline')}</h2>
        {timeline.length > 0 && <div className="flex flex-wrap gap-2 mb-3"><select className="input-field text-xs" value={timelineSource} onChange={e=>{setTimelineSource(e.target.value);setTimelineExpanded(false)}}>
          <option value="all">{lang === 'de' ? 'Alle Quellen' : 'All sources'}</option>
          {[...new Set(timeline.map(event=>event.source))].sort().map(source=><option key={source} value={source}>{({vsphere:'VMware / vSphere', lanlens_windows_agent:'Windows Agent', lanlens_linux_agent:'Linux Agent', ssh:'SSH', winrm:'WinRM'} as Record<string,string>)[source] || source}</option>)}
        </select></div>}
        {timeline.length === 0 ? (
          <p className="text-sm text-text-subtle">{t('no_changes_recorded')}</p>
        ) : (
          <div className="space-y-2">
            {timeline.filter(event=>timelineSource==='all'||event.source===timelineSource).slice(0, timelineExpanded ? 100 : 12).map((event) => (
              <div key={event.id} className="border border-border rounded-lg p-3 bg-surface2/40">
                <div className="flex items-center justify-between gap-3">
                  <p className="text-sm font-medium text-text-base">{event.event_type.replace(/_/g, ' ')}</p>
                  <span className="text-xs text-text-subtle">{event.source === "vsphere" ? "VMware / vSphere · " : event.source === "lanlens_windows_agent" ? "Windows Agent · " : event.source === "lanlens_linux_agent" ? "Linux Agent · " : event.source === "ssh" ? "SSH · " : event.source === "winrm" ? "WinRM · " : event.source + " · "}{formatRelativeTime(event.created_at, lang)}</span>
                </div>
                <p className="text-xs text-text-subtle mt-1">
                  {event.field_name ? `${event.field_name}: ${event.old_value ?? '—'} → ${event.new_value ?? '—'}` : event.message ?? event.source}
                </p>
                {event.field_name && event.message && <p className="text-xs text-text-muted mt-1 break-words">{event.message}</p>}
              </div>
            ))}
            {timeline.filter(event=>timelineSource==='all'||event.source===timelineSource).length > 12 && <button className="text-xs text-primary" onClick={()=>setTimelineExpanded(!timelineExpanded)}>{timelineExpanded ? (lang==='de'?'Weniger anzeigen':'Show less') : (lang==='de'?'Weitere Änderungen anzeigen':'Show more changes')}</button>}
          </div>
        )}
      </Card>

      {/* Danger zone */}
      <Card>
        <h2 className="text-sm font-semibold text-danger mb-2">{t('danger_zone')}</h2>
        <p className="text-xs text-text-subtle mb-3">
          {t('delete_device_warning')}
        </p>
        <p className="text-xs text-text-subtle mb-3">
          {t('archive_device_warning')}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            loading={archiving}
            disabled={Boolean(device?.is_archived)}
            onClick={handleArchive}
          >
            {device?.is_archived ? t('device_already_archived') : t('archive_device')}
          </Button>
          <Button variant="danger" size="sm" loading={deleting} onClick={handleDelete}>
            {t('delete_device')}
          </Button>
        </div>
      </Card>
    </div>
  )
}
