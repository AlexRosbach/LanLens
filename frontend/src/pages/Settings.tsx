import { useEffect, useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { Link, useSearchParams } from 'react-router-dom'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'
import Input from '../components/ui/Input'
import Modal from '../components/ui/Modal'
import Spinner from '../components/ui/Spinner'
import { settingsApi, type AllSettings } from '../api/settings'
import { idoitApi, type IdoitConfig, type IdoitExportRow, type IdoitSyncLogEntry, type IdoitSyncPolicy } from '../api/idoit'
import { debugApi, type DebugLogEntry } from '../api/debug'
import { scanNodesApi, type ScanNode, type ScanNodeProvisioning } from '../api/scanNodes'
import { snmpApi, type SnmpCustomQuery, type SnmpCustomQueryCreate, type SnmpCustomResult, type SnmpEndpoint, type SnmpProfile, type SnmpProfileCreate, type SnmpSwitch } from '../api/snmp'
import { passiveDiscoveryApi, type PassiveDiscoveryCaptureReport, type PassiveDiscoveryHaGroup, type PassiveDiscoveryObservation } from '../api/plugins'
import { adminApi } from '../api/admin'
import { DeviceMergeCard, DocumentationExportCard, IgnoreRulesCard, SelectiveBackupCard } from './InventoryTools'
import ToggleSwitch from '../components/ui/ToggleSwitch'
import DnsNamesSettingsCard from '../components/settings/DnsNamesSettingsCard'
import ApiTokensCard from '../components/settings/ApiTokensCard'
import CertificateCleanup from '../components/settings/CertificateCleanup'
import IdoitSyncPolicyFields from '../components/settings/IdoitSyncPolicyFields'
import AccessManagement from '../components/settings/AccessManagement'
import { SortTh, useSort } from '../components/ui/sorting'
import { useI18n } from '../i18n'
import { featureFlags, OPTIONAL_FEATURES, useUiSettingsStore } from '../store/uiSettingsStore'
import { formatDateTime } from '../utils/formatters'
import { dedupePassiveObservations } from '../utils/passiveDiscovery'

function idoitSyncPolicy(config: IdoitConfig): IdoitSyncPolicy {
  const { idoit_sync_scope, idoit_sync_match = 'all', idoit_sync_conditions = [] } = config
  return idoit_sync_scope === 'custom'
    ? { idoit_sync_scope, idoit_sync_match, idoit_sync_conditions: [...idoit_sync_conditions].sort() }
    : { idoit_sync_scope }
}

interface IdoitErrorDetails {
  message: string
  stage?: string
  endpoint?: string
  status_code?: number | null
  response_body?: string
  jsonrpc_error?: unknown
}

interface SnmpDiagnosticsSelection {
  title: string
  diagnostics: string
  isError: boolean
}

type SettingsSection = 'system' | 'features' | 'access' | 'network' | 'automation' | 'lifecycle' | 'notifications' | 'inventory' | 'backup' | 'database' | 'cmdb' | 'debug' | 'api'

interface IdoitMapping {
  name?: string
  version?: number
  objectType?: string
  objectTypeByDeviceClass?: Record<string, string>
  identity?: Record<string, unknown>
  fields?: Record<string, string>
}

type NotificationRuleKey =
  | 'notify_on_new_device'
  | 'notify_on_network_changes'
  | 'notify_on_ip_address_change'
  | 'notify_on_hostname_change'
  | 'notify_on_device_online'
  | 'notify_on_device_offline'
  | 'notify_on_device_archive_change'
  | 'notify_on_mac_drift'
  | 'notify_on_unknown_dhcp_server'
  | 'telegram_notify_new_device'
  | 'telegram_notify_network_changes'
  | 'telegram_notify_ip_address_change'
  | 'telegram_notify_hostname_change'
  | 'telegram_notify_device_online'
  | 'telegram_notify_device_offline'
  | 'telegram_notify_device_archive_change'
  | 'telegram_notify_mac_drift'
  | 'telegram_notify_unknown_dhcp_server'
  | 'webhook_notify_new_device'
  | 'webhook_notify_network_changes'
  | 'webhook_notify_ip_address_change'
  | 'webhook_notify_hostname_change'
  | 'webhook_notify_device_online'
  | 'webhook_notify_device_offline'
  | 'webhook_notify_device_archive_change'
  | 'webhook_notify_mac_drift'
  | 'webhook_notify_unknown_dhcp_server'
  | 'smtp_notify_new_device'
  | 'smtp_notify_network_changes'
  | 'smtp_notify_ip_address_change'
  | 'smtp_notify_hostname_change'
  | 'smtp_notify_device_online'
  | 'smtp_notify_device_offline'
  | 'smtp_notify_device_archive_change'
  | 'smtp_notify_mac_drift'
  | 'smtp_notify_unknown_dhcp_server'
  | 'notify_on_system_error'
  | 'telegram_notify_system_error'
  | 'webhook_notify_system_error'
  | 'smtp_notify_system_error'
  | 'notify_on_idoit_incomplete'
  | 'telegram_notify_idoit_incomplete'
  | 'webhook_notify_idoit_incomplete'
  | 'smtp_notify_idoit_incomplete'

const IDOIT_MAPPING_GROUPS = [
  { key: 'general', labelKey: 'idoit_mapping_group_general', fields: [
    { key: 'hostname', labelKey: 'idoit_field_hostname', placeholder: 'C__CATG__IP.hostname' },
    { key: 'asset_tag', labelKey: 'idoit_field_asset_tag', placeholder: 'C__CATG__ACCOUNTING.inventory_no' },
    { key: 'cmdb_id', labelKey: 'idoit_field_cmdb_id', placeholder: 'C__CATG__ACCOUNTING.inventory_no' },
    { key: 'purpose', labelKey: 'idoit_field_purpose', placeholder: '' },
    { key: 'notes', labelKey: 'idoit_field_notes', placeholder: '' },
  ] },
  { key: 'hardware', labelKey: 'idoit_mapping_group_hardware', fields: [
    { key: 'vendor', labelKey: 'idoit_field_vendor', placeholder: 'C__CATG__MODEL.manufacturer' },
    { key: 'model', labelKey: 'idoit_field_model', placeholder: 'C__CATG__MODEL.title' },
    { key: 'serial', labelKey: 'idoit_field_serial', placeholder: 'C__CATG__MODEL.serial' },
    { key: 'cpu', labelKey: 'idoit_field_cpu', placeholder: 'C__CATG__CPU.title' },
    { key: 'memory', labelKey: 'idoit_field_memory', placeholder: 'C__CATG__MEMORY.title' },
    { key: 'disks', labelKey: 'idoit_field_disks', placeholder: 'C__CATG__DRIVE.title' },
    { key: 'hardware_summary', labelKey: 'idoit_field_hardware_summary', placeholder: '' },
  ] },
  { key: 'software', labelKey: 'idoit_mapping_group_software', fields: [
    { key: 'os_info', labelKey: 'idoit_field_os_info', placeholder: '', automaticLabelKey: 'idoit_os_object_assignment' },
    { key: 'containers', labelKey: 'idoit_field_containers', placeholder: '' },
    { key: 'hypervisor', labelKey: 'idoit_field_hypervisor', placeholder: '' },
    { key: 'licenses', labelKey: 'idoit_field_licenses', placeholder: '' },
  ] },
  { key: 'patches', labelKey: 'idoit_mapping_group_patches', fields: [
    { key: 'last_patch_at', labelKey: 'idoit_field_last_patch_at', placeholder: '' },
    { key: 'patch_last_title', labelKey: 'idoit_field_patch_last_title', placeholder: '' },
    { key: 'patch_reboot_required', labelKey: 'idoit_field_patch_reboot_required', placeholder: '' },
    { key: 'patch_failed_count', labelKey: 'idoit_field_patch_failed_count', placeholder: '' },
    { key: 'patch_count_30d', labelKey: 'idoit_field_patch_count_30d', placeholder: '' },
    { key: 'patch_count_90d', labelKey: 'idoit_field_patch_count_90d', placeholder: '' },
    { key: 'patch_kb_numbers', labelKey: 'idoit_field_patch_kb_numbers', placeholder: '' },
    { key: 'patch_list', labelKey: 'idoit_field_patch_list', placeholder: '' },
    { key: 'patch_summary', labelKey: 'idoit_field_patch_summary', placeholder: '' },
  ] },
  { key: 'network', labelKey: 'idoit_mapping_group_network', fields: [
    { key: 'ip_address', labelKey: 'idoit_field_ip_address', placeholder: 'C__CATG__IP.ipv4_address' },
    { key: 'mac_address', labelKey: 'idoit_field_mac_address', placeholder: 'C__CATG__NETWORK_PORT.mac' },
    { key: 'open_ports', labelKey: 'idoit_field_open_ports', placeholder: '' },
    { key: 'services', labelKey: 'idoit_field_services', placeholder: '' },
    { key: 'tls_certificates', labelKey: 'idoit_field_tls_certificates', placeholder: '' },
    { key: 'mdns_discovery', labelKey: 'idoit_field_mdns_discovery', placeholder: '' },
    { key: 'upnp_discovery', labelKey: 'idoit_field_upnp_discovery', placeholder: '' },
    { key: 'passive_discovery', labelKey: 'idoit_field_passive_discovery', placeholder: '' },
    { key: 'relationships', labelKey: 'idoit_field_relationships', placeholder: '' },
    { key: 'lanlens_inventory', labelKey: 'idoit_field_lanlens_inventory', placeholder: '' },
  ] },
  { key: 'vmware', labelKey: 'idoit_mapping_group_vmware', fields: [
    { key: 'vsphere_instance_uuid', labelKey: 'vsphere_instance_uuid', placeholder: '' },
    { key: 'vsphere_bios_uuid', labelKey: 'vsphere_bios_uuid', placeholder: '' },
    { key: 'vsphere_vcenter_uuid', labelKey: 'vsphere_vcenter_uuid', placeholder: '' },
    { key: 'vsphere_host', labelKey: 'vsphere_host', placeholder: '' },
    { key: 'vsphere_cluster', labelKey: 'vsphere_cluster', placeholder: '' },
    { key: 'vsphere_datacenter', labelKey: 'vsphere_datacenter', placeholder: '' },
    { key: 'vsphere_power_state', labelKey: 'vsphere_state', placeholder: '' },
    { key: 'vsphere_disk_uuids', labelKey: 'vsphere_disk_uuids', placeholder: '' },
    { key: 'vsphere_disk_inventory', labelKey: 'vsphere_disks', placeholder: '' },
    { key: 'vsphere_tags', labelKey: 'vsphere_tags', placeholder: '' },
    { key: 'vsphere_guest_os', labelKey: 'vsphere_guest_os', placeholder: '' },
    { key: 'vsphere_cpu_topology', labelKey: 'vh_topology', placeholder: '' },
    { key: 'vsphere_network_adapters', labelKey: 'vh_nics', placeholder: '' },
    { key: 'vsphere_controllers', labelKey: 'vh_controllers', placeholder: '' },
    { key: 'vsphere_firmware', labelKey: 'vh_firmware', placeholder: '' },
    { key: 'vsphere_hardware_version', labelKey: 'vh_hardware_version', placeholder: '' },
    { key: 'vsphere_tools_version', labelKey: 'vh_tools', placeholder: '' },
  ] },
] as const

const IDOIT_EXPORT_EDIT_FIELDS = [
  { key: 'object_type', labelKey: 'idoit_export_object_type' },
  { key: 'title', labelKey: 'idoit_export_title' },
  { key: 'ip_address', labelKey: 'idoit_field_ip_address' },
  { key: 'mac_address', labelKey: 'idoit_field_mac_address' },
  { key: 'hostname', labelKey: 'idoit_field_hostname' },
  { key: 'manufacturer', labelKey: 'idoit_export_manufacturer' },
  { key: 'model', labelKey: 'idoit_field_model' },
  { key: 'serial', labelKey: 'idoit_field_serial' },
  { key: 'os_info', labelKey: 'idoit_field_os_info' },
  { key: 'inventory_no', labelKey: 'idoit_export_inventory_no' },
  { key: 'cmdb_id', labelKey: 'idoit_field_cmdb_id' },
  { key: 'location', labelKey: 'idoit_export_location' },
  { key: 'responsible', labelKey: 'idoit_export_responsible' },
  { key: 'notes', labelKey: 'idoit_field_notes', wide: true },
  { key: 'snmp_switch', labelKey: 'idoit_export_snmp_switch' },
  { key: 'snmp_port', labelKey: 'idoit_export_snmp_port' },
  { key: 'mdns_discovery', labelKey: 'idoit_field_mdns_discovery', wide: true },
  { key: 'upnp_discovery', labelKey: 'idoit_field_upnp_discovery', wide: true },
  { key: 'passive_discovery', labelKey: 'idoit_field_passive_discovery', wide: true },
  { key: 'tls_certificates', labelKey: 'idoit_field_tls_certificates', wide: true },
  { key: 'identity_confidence', labelKey: 'idoit_export_identity_confidence' },
] as const

function parseIdoitMapping(raw: string): { mapping: IdoitMapping | null; error: string | null } {
  try {
    const parsed = JSON.parse(raw || '{}')
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? { mapping: parsed as IdoitMapping, error: null }
      : { mapping: null, error: 'Mapping must be a JSON object' }
  } catch (error) {
    return { mapping: null, error: error instanceof Error ? error.message : 'Invalid JSON' }
  }
}

function stringifyIdoitMapping(mapping: IdoitMapping): string {
  return JSON.stringify(mapping, null, 2)
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  // Revoke after a tick so the browser has time to start the download
  setTimeout(() => { URL.revokeObjectURL(url); document.body.removeChild(a) }, 100)
}

function buildHttpsSettingsUrl(port: number) {
  const url = new URL(window.location.href)
  url.protocol = 'https:'
  url.port = port === 443 ? '' : String(port)
  return url.toString()
}

function extractIdoitErrorDetails(error: unknown): IdoitErrorDetails {
  const response = (error as { response?: { data?: { detail?: unknown } } })?.response
  const detail = response?.data?.detail
  if (detail && typeof detail === 'object') {
    const data = detail as Record<string, unknown>
    return {
      message: String(data.message || 'i-doit connection failed'),
      stage: typeof data.stage === 'string' ? data.stage : undefined,
      endpoint: typeof data.endpoint === 'string' ? data.endpoint : undefined,
      status_code: typeof data.status_code === 'number' ? data.status_code : null,
      response_body: typeof data.response_body === 'string' ? data.response_body : undefined,
      jsonrpc_error: data.jsonrpc_error,
    }
  }
  if (typeof detail === 'string') return { message: detail }
  return { message: (error as Error)?.message || 'i-doit connection failed' }
}

function extractApiErrorMessage(error: unknown, fallback: string): string {
  const response = (error as { response?: { data?: { detail?: unknown } } })?.response
  const detail = response?.data?.detail
  if (typeof detail === 'string' && detail.trim()) return detail
  if (detail && typeof detail === 'object') {
    const data = detail as Record<string, unknown>
    if (typeof data.message === 'string' && data.message.trim()) return data.message
  }
  return (error as Error)?.message || fallback
}

function CompactToggle({
  checked,
  disabled = false,
  onChange,
  label,
}: {
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
  label: string
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`inline-flex h-8 w-12 items-center justify-center rounded-lg border px-2 text-xs font-medium transition-colors ${
        checked ? 'border-primary/50 bg-primary-dim/30 text-primary' : 'border-border bg-surface2/50 text-text-subtle'
      } ${disabled ? 'cursor-not-allowed opacity-50' : 'hover:border-primary/60 hover:text-text-base'}`}
      aria-pressed={checked}
      aria-label={label}
      title={label}
    >
      <span className={`relative h-4 w-7 shrink-0 rounded-full transition-colors ${checked ? 'bg-primary' : 'bg-border'}`}>
        <span className={`absolute left-0 top-0.5 h-3 w-3 rounded-full bg-white transition-transform ${checked ? 'translate-x-3.5' : 'translate-x-0.5'}`} />
      </span>
    </button>
  )
}

function IdoitExportReviewPanel() {
  const { t } = useI18n()
  const [rows, setRows] = useState<IdoitExportRow[]>([])
  const [loading, setLoading] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [registeredOnly, setRegisteredOnly] = useState(true)
  const [includeOffline, setIncludeOffline] = useState(true)

  const includedCount = rows.filter((row) => row.include).length

  async function loadPreview() {
    setLoading(true)
    try {
      const preview = await idoitApi.previewExport({
        registered_only: registeredOnly,
        include_offline: includeOffline,
        limit: 500,
      })
      setRows(preview.rows)
      toast.success(t('idoit_export_preview_loaded', { count: preview.rows.length }))
    } catch {
      toast.error(t('idoit_export_preview_failed'))
    } finally {
      setLoading(false)
    }
  }

  function updateRow(index: number, patch: Partial<IdoitExportRow>) {
    setRows((currentRows) => currentRows.map((row, rowIndex) => (
      rowIndex === index ? { ...row, ...patch } : row
    )))
  }

  function setAllIncluded(include: boolean) {
    setRows((currentRows) => currentRows.map((row) => ({ ...row, include })))
  }

  async function downloadExport() {
    if (!rows.length || includedCount === 0) {
      toast.error(t('idoit_export_no_rows'))
      return
    }
    setExporting(true)
    try {
      const blob = await idoitApi.exportCsv(rows)
      downloadBlob(blob, `lanlens-idoit-export-${new Date().toISOString().slice(0, 10)}.csv`)
      toast.success(t('idoit_export_downloaded', { count: includedCount }))
    } catch {
      toast.error(t('idoit_export_failed'))
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="mt-4 rounded-xl border border-border bg-surface2/30 p-4">
      <div className="flex flex-col gap-1 mb-4">
        <h3 className="text-sm font-semibold text-text-muted">{t('idoit_export_review')}</h3>
        <p className="text-xs text-text-subtle">{t('idoit_export_review_hint')}</p>
      </div>

      <div className="flex flex-wrap items-center gap-3 text-sm text-text-muted">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={registeredOnly} onChange={(event) => setRegisteredOnly(event.target.checked)} />
          {t('idoit_export_registered_only')}
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={includeOffline} onChange={(event) => setIncludeOffline(event.target.checked)} />
          {t('idoit_export_include_offline')}
        </label>
        <Button onClick={loadPreview} loading={loading} variant="outline">{t('idoit_export_load_preview')}</Button>
        <Button onClick={downloadExport} loading={exporting} disabled={!rows.length || includedCount === 0}>
          {t('idoit_export_download')}
        </Button>
        {rows.length > 0 && (
          <span className="text-xs text-text-subtle">
            {t('idoit_export_selected_count', { selected: includedCount, total: rows.length })}
          </span>
        )}
      </div>

      {rows.length > 0 && (
        <div className="mt-4">
          <div className="mb-2 flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => setAllIncluded(true)}>{t('select_all')}</Button>
            <Button size="sm" variant="outline" onClick={() => setAllIncluded(false)}>{t('select_none')}</Button>
          </div>
          <div className="max-h-[32rem] overflow-auto rounded-lg border border-border bg-background">
            <table className="min-w-[1400px] text-left text-xs">
              <thead className="sticky top-0 bg-surface text-text-subtle">
                <tr>
                  <th className="px-3 py-2 font-medium">{t('include')}</th>
                  {IDOIT_EXPORT_EDIT_FIELDS.map((field) => (
                    <th key={field.key} className={`px-3 py-2 font-medium ${'wide' in field && field.wide ? 'min-w-72' : 'min-w-40'}`}>
                      {t(field.labelKey)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {rows.map((row, rowIndex) => (
                  <tr key={`${row.device_id ?? rowIndex}-${rowIndex}`} className={!row.include ? 'opacity-50' : undefined}>
                    <td className="px-3 py-2 align-top">
                      <input
                        type="checkbox"
                        checked={row.include}
                        onChange={(event) => updateRow(rowIndex, { include: event.target.checked })}
                      />
                    </td>
                    {IDOIT_EXPORT_EDIT_FIELDS.map((field) => (
                      <td key={field.key} className="px-2 py-2 align-top">
                        {'wide' in field && field.wide ? (
                          <textarea
                            className="h-20 w-full rounded-lg border border-border bg-surface px-2 py-1 text-xs text-text-base focus:outline-none focus:ring-2 focus:ring-primary/40"
                            value={String(row[field.key] ?? '')}
                            onChange={(event) => updateRow(rowIndex, { [field.key]: event.target.value } as Partial<IdoitExportRow>)}
                          />
                        ) : (
                          <Input
                            className="text-xs"
                            value={String(row[field.key] ?? '')}
                            onChange={(event) => updateRow(rowIndex, { [field.key]: event.target.value } as Partial<IdoitExportRow>)}
                          />
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

export default function Settings() {
  const { t, lang, setLang } = useI18n()
  const [settings, setSettings] = useState<AllSettings | null>(null)
  const debugSort = useSort(), syncLogSort = useSort(), haSort = useSort(), observationSort = useSort(), nodeSort = useSort()
  const profileSort = useSort(), switchSort = useSort(), querySort = useSort(), resultSort = useSort(), endpointSort = useSort()
  const [saving, setSaving] = useState(false)
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [httpsCertificate, setHttpsCertificate] = useState<File | null>(null)
  const [httpsPrivateKey, setHttpsPrivateKey] = useState<File | null>(null)
  const [httpsCaChain, setHttpsCaChain] = useState<File | null>(null)
  const [telegramTokenDirty, setTelegramTokenDirty] = useState(false)
  const [idoitConfig, setIdoitConfig] = useState<IdoitConfig | null>(null)
  // Sync all runs against saved settings. Never run the old (possibly broader) policy from an edited form.
  const [savedIdoitPolicy, setSavedIdoitPolicy] = useState('')
  const policyChanged = idoitConfig !== null && JSON.stringify(idoitSyncPolicy(idoitConfig)) !== savedIdoitPolicy
  const policyEmpty = idoitConfig?.idoit_sync_scope === 'custom' && !idoitConfig.idoit_sync_conditions?.length
  const [idoitLoadError, setIdoitLoadError] = useState(false)
  const [idoitApiKey, setIdoitApiKey] = useState('')
  const [idoitBasicPassword, setIdoitBasicPassword] = useState('')
  const [idoitTesting, setIdoitTesting] = useState(false)
  const [applicationTestTitle, setApplicationTestTitle] = useState('')
  const [applicationTestBusy, setApplicationTestBusy] = useState(false)
  const [applicationTestResult, setApplicationTestResult] = useState<Record<string, unknown> | null>(null)
  const [idoitSyncingAll, setIdoitSyncingAll] = useState(false)
  const [idoitEnablingAll, setIdoitEnablingAll] = useState(false)
  const [idoitSyncProgress, setIdoitSyncProgress] = useState<{ current: number; total: number; success: number; failure: number; skipped: number; label?: string } | null>(null)
  const [idoitTestError, setIdoitTestError] = useState<IdoitErrorDetails | null>(null)
  const [idoitLogs, setIdoitLogs] = useState<IdoitSyncLogEntry[]>([])
  const [idoitLogsLoading, setIdoitLogsLoading] = useState(false)
  const [debugLogs, setDebugLogs] = useState<DebugLogEntry[]>([])
  const [debugLogsLoading, setDebugLogsLoading] = useState(false)
  const [debugTopic, setDebugTopic] = useState<'all' | 'cmdb' | 'idoit' | 'vsphere'>('cmdb')
  const [debugQuery, setDebugQuery] = useState('')
  const [idoitMappingExpanded, setIdoitMappingExpanded] = useState(false)
  const [scanNodes, setScanNodes] = useState<ScanNode[]>([])
  const [scanNodesLoading, setScanNodesLoading] = useState(false)
  const [scanNodeName, setScanNodeName] = useState('')
  const [scanNodeSite, setScanNodeSite] = useState('')
  const [scanNodeSegment, setScanNodeSegment] = useState('')
  const [scanNodeProvisioning, setScanNodeProvisioning] = useState<ScanNodeProvisioning | null>(null)
  const [snmpProfiles, setSnmpProfiles] = useState<SnmpProfile[]>([])
  const [snmpSwitches, setSnmpSwitches] = useState<SnmpSwitch[]>([])
  const [snmpEndpoints, setSnmpEndpoints] = useState<SnmpEndpoint[]>([])
  const [snmpCustomQueries, setSnmpCustomQueries] = useState<SnmpCustomQuery[]>([])
  const [snmpCustomResults, setSnmpCustomResults] = useState<SnmpCustomResult[]>([])
  const [snmpLoading, setSnmpLoading] = useState(false)
  const [snmpProfileName, setSnmpProfileName] = useState('')
  const [snmpVersion, setSnmpVersion] = useState<SnmpProfileCreate['version']>('2c')
  const [snmpCommunity, setSnmpCommunity] = useState('')
  const [snmpUsername, setSnmpUsername] = useState('')
  const [snmpSecurityLevel, setSnmpSecurityLevel] = useState<SnmpProfileCreate['security_level']>('authPriv')
  const [snmpAuthProtocol, setSnmpAuthProtocol] = useState<SnmpProfileCreate['auth_protocol']>('SHA')
  const [snmpAuthPassword, setSnmpAuthPassword] = useState('')
  const [snmpPrivacyProtocol, setSnmpPrivacyProtocol] = useState<SnmpProfileCreate['privacy_protocol']>('AES')
  const [snmpPrivacyPassword, setSnmpPrivacyPassword] = useState('')
  const [snmpSwitchName, setSnmpSwitchName] = useState('')
  const [snmpSwitchHost, setSnmpSwitchHost] = useState('')
  const [snmpProfileId, setSnmpProfileId] = useState('')
  const [snmpCustomQueryName, setSnmpCustomQueryName] = useState('')
  const [snmpCustomQueryTag, setSnmpCustomQueryTag] = useState('switch')
  const [snmpCustomQueryOid, setSnmpCustomQueryOid] = useState('')
  const [snmpCustomQueryType, setSnmpCustomQueryType] = useState<SnmpCustomQueryCreate['query_type']>('scalar')
  const [snmpCustomValueType, setSnmpCustomValueType] = useState<SnmpCustomQueryCreate['value_type']>('text')
  const [editingSnmpSwitchId, setEditingSnmpSwitchId] = useState<number | null>(null)
  const [editingSnmpSwitchName, setEditingSnmpSwitchName] = useState('')
  const [editingSnmpSwitchHost, setEditingSnmpSwitchHost] = useState('')
  const [editingSnmpSwitchProfileId, setEditingSnmpSwitchProfileId] = useState('')
  const [editingSnmpSwitchEnabled, setEditingSnmpSwitchEnabled] = useState(true)
  const [snmpDiagnosticsSelection, setSnmpDiagnosticsSelection] = useState<SnmpDiagnosticsSelection | null>(null)
  const [passiveCaptureLoading, setPassiveCaptureLoading] = useState(false)
  const [passiveDiagnosticLoading, setPassiveDiagnosticLoading] = useState(false)
  const [passiveCaptureReport, setPassiveCaptureReport] = useState<PassiveDiscoveryCaptureReport | null>(null)
  const [passiveObservations, setPassiveObservations] = useState<PassiveDiscoveryObservation[]>([])
  const [passiveHaGroups, setPassiveHaGroups] = useState<PassiveDiscoveryHaGroup[]>([])
  const [activeSection, setActiveSection] = useState<SettingsSection>('system')
  const [databaseInfo, setDatabaseInfo] = useState<{ type: string; version: string } | null>(null)
  useEffect(() => {
    if (activeSection !== 'database') return
    settingsApi.getDatabase().then(setDatabaseInfo).catch(() => setDatabaseInfo(null))
  }, [activeSection])
  // Access sections follow the *saved* feature flags: the backend hides the
  // corresponding routes until a flag is persisted.
  const [savedAccess, setSavedAccess] = useState<{ user_management_enabled: boolean; ldap_enabled: boolean; entra_enabled: boolean } | null>(null)
  const accessFeaturesSaved = !!savedAccess && (savedAccess.user_management_enabled || savedAccess.ldap_enabled || savedAccess.entra_enabled)
  const [searchParams, setSearchParams] = useSearchParams()
  const rememberAccess = (data: AllSettings) => setSavedAccess({
    user_management_enabled: data.user_management_enabled,
    ldap_enabled: data.ldap_enabled,
    entra_enabled: data.entra_enabled,
  })
  const setAdvancedViewEnabled = useUiSettingsStore((state) => state.setAdvancedViewEnabled)
  const setShowCmdbIntegrations = useUiSettingsStore((state) => state.setShowCmdbIntegrations)
  const setShowServicesNav = useUiSettingsStore((state) => state.setShowServicesNav)
  const setShowApplicationsNav = useUiSettingsStore((state) => state.setShowApplicationsNav)
  const setShowPatchesNav = useUiSettingsStore((state) => state.setShowPatchesNav)
  const setFeatures = useUiSettingsStore((state) => state.setFeatures)
  const setShowDhcpMonitorNav = useUiSettingsStore((state) => state.setShowDhcpMonitorNav)
  const setShowNetworkTopologyNav = useUiSettingsStore((state) => state.setShowNetworkTopologyNav)
  const setShowPluginApi = useUiSettingsStore((state) => state.setShowPluginApi)
  const setShowPassiveDiscovery = useUiSettingsStore((state) => state.setShowPassiveDiscovery)
  const setShowMdnsDiscovery = useUiSettingsStore((state) => state.setShowMdnsDiscovery)
  const setShowSsdpDiscovery = useUiSettingsStore((state) => state.setShowSsdpDiscovery)
  const setShowTlsChecks = useUiSettingsStore((state) => state.setShowTlsChecks)
  const setShowPingHistory = useUiSettingsStore((state) => state.setShowPingHistory)
  const setShowBuildInfo = useUiSettingsStore((state) => state.setShowBuildInfo)
  const setShowDebugTools = useUiSettingsStore((state) => state.setShowDebugTools)
  const setShowCustomDashboards = useUiSettingsStore((state) => state.setShowCustomDashboards)
  const idoitMappingState = useMemo(
    () => parseIdoitMapping(idoitConfig?.idoit_mapping_raw || '{}'),
    [idoitConfig?.idoit_mapping_raw]
  )

  useEffect(() => {
    // Load settings once on mount. Language switches should only re-render labels,
    // not re-fetch and overwrite form fields or the mapping editor mid-edit.
    settingsApi.get().then((data) => {
      setSettings(data)
      rememberAccess(data)
      setAdvancedViewEnabled(data.advanced_view_enabled)
      setShowCmdbIntegrations(data.advanced_view_enabled && data.show_cmdb_integrations)
      setShowServicesNav(data.advanced_view_enabled && data.show_services_nav)
      setShowApplicationsNav(data.advanced_view_enabled && data.show_applications_nav)
      setShowPatchesNav(data.advanced_view_enabled && data.show_patches_nav)
      setFeatures(featureFlags(data, data.advanced_view_enabled))
      setShowDhcpMonitorNav(data.advanced_view_enabled && data.show_dhcp_monitor_nav)
      setShowNetworkTopologyNav(data.advanced_view_enabled && data.show_network_topology_nav)
      setShowPluginApi(data.advanced_view_enabled && data.show_plugin_api)
      setShowPassiveDiscovery(data.advanced_view_enabled && data.show_passive_discovery)
      setShowMdnsDiscovery(data.advanced_view_enabled && data.show_mdns_discovery)
      setShowSsdpDiscovery(data.advanced_view_enabled && data.show_ssdp_discovery)
      setShowTlsChecks(data.advanced_view_enabled && data.show_tls_checks)
      setShowPingHistory(data.advanced_view_enabled && data.show_ping_history)
      setShowBuildInfo(data.show_build_info)
      setShowDebugTools(data.advanced_view_enabled && data.show_debug_tools)
      setShowCustomDashboards(data.advanced_view_enabled && data.show_custom_dashboards)
      setTelegramTokenDirty(false)
      if (data.advanced_view_enabled && data.show_plugin_api && data.show_passive_discovery) {
        loadPassiveObservations().catch(() => {})
      }
      if (data.advanced_view_enabled) {
        if (data.show_cmdb_integrations) loadIdoitConfig()
        if (data.show_debug_tools) loadDebugLogs(data.debug_log_level).catch(() => {})
        loadScanNodes().catch(() => {})
        loadSnmp().catch(() => {})
      }
    }).catch(() => {
      toast.error(t('settings_load_failed'))
    })
  }, [])

  useEffect(() => {
    // Returning from an Entra ID test sign-in (redirected by the backend).
    const entraTest = searchParams.get('entra_test')
    if (!entraTest) return
    setActiveSection('access')
    if (entraTest === 'ok') toast.success(t('entra_test_ok'))
    else toast.error(t('entra_test_failed'))
    const next = new URLSearchParams(searchParams)
    next.delete('entra_test')
    setSearchParams(next, { replace: true })
  }, [searchParams])

  useEffect(() => {
    if (savedAccess && !accessFeaturesSaved && activeSection === 'access') {
      setActiveSection('features')
    }
  }, [activeSection, savedAccess, accessFeaturesSaved])

  useEffect(() => {
    if (settings && !settings.advanced_view_enabled && ['automation', 'lifecycle', 'inventory', 'database', 'cmdb', 'debug'].includes(activeSection)) {
      setActiveSection('system')
      return
    }
    if (settings && (!settings.advanced_view_enabled || !settings.show_cmdb_integrations) && activeSection === 'cmdb') {
      setActiveSection('system')
    }
    if (settings && (!settings.advanced_view_enabled || !settings.show_debug_tools) && activeSection === 'debug') {
      setActiveSection('system')
    }
  }, [activeSection, settings])

  if (!settings) {
    return (
      <div className="flex justify-center py-16">
        <Spinner size="lg" />
      </div>
    )
  }

  const current = settings
  const passiveDiscoveryCaptureSeconds = Math.max(3, Math.min(120, Number(current.passive_discovery_capture_seconds) || 30))
  const notificationRuleChannels = [
    {
      label: t('notification_in_app'),
      description: t('notification_in_app_hint'),
      newDeviceKey: 'notify_on_new_device' as NotificationRuleKey,
      networkChangeKey: 'notify_on_network_changes' as NotificationRuleKey,
    },
    {
      label: t('notification_channel_telegram'),
      description: t('notification_channel_telegram_hint'),
      newDeviceKey: 'telegram_notify_new_device' as NotificationRuleKey,
      networkChangeKey: 'telegram_notify_network_changes' as NotificationRuleKey,
    },
    {
      label: t('notification_channel_webhook'),
      description: t('notification_channel_webhook_hint'),
      newDeviceKey: 'webhook_notify_new_device' as NotificationRuleKey,
      networkChangeKey: 'webhook_notify_network_changes' as NotificationRuleKey,
    },
    {
      label: t('notification_channel_email'),
      description: t('notification_channel_email_hint'),
      newDeviceKey: 'smtp_notify_new_device' as NotificationRuleKey,
      networkChangeKey: 'smtp_notify_network_changes' as NotificationRuleKey,
    },
  ]
  const notificationRuleRows = [
    { label: t('notify_on_system_error'), keys: ["notify_on_system_error","telegram_notify_system_error","webhook_notify_system_error","smtp_notify_system_error"] as NotificationRuleKey[] },
    { label: t('notify_on_idoit_incomplete'), keys: ["notify_on_idoit_incomplete","telegram_notify_idoit_incomplete","webhook_notify_idoit_incomplete","smtp_notify_idoit_incomplete"] as NotificationRuleKey[] },
    { label: t('notify_on_new_device'), keys: notificationRuleChannels.map((channel) => channel.newDeviceKey) },
    { label: t('notify_on_network_changes'), keys: notificationRuleChannels.map((channel) => channel.networkChangeKey) },
    {
      label: t('notify_on_ip_address_change'),
      keys: [
        'notify_on_ip_address_change',
        'telegram_notify_ip_address_change',
        'webhook_notify_ip_address_change',
        'smtp_notify_ip_address_change',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_hostname_change'),
      keys: [
        'notify_on_hostname_change',
        'telegram_notify_hostname_change',
        'webhook_notify_hostname_change',
        'smtp_notify_hostname_change',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_device_online'),
      keys: [
        'notify_on_device_online',
        'telegram_notify_device_online',
        'webhook_notify_device_online',
        'smtp_notify_device_online',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_device_offline'),
      keys: [
        'notify_on_device_offline',
        'telegram_notify_device_offline',
        'webhook_notify_device_offline',
        'smtp_notify_device_offline',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_device_archive_change'),
      keys: [
        'notify_on_device_archive_change',
        'telegram_notify_device_archive_change',
        'webhook_notify_device_archive_change',
        'smtp_notify_device_archive_change',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_mac_drift'),
      keys: [
        'notify_on_mac_drift',
        'telegram_notify_mac_drift',
        'webhook_notify_mac_drift',
        'smtp_notify_mac_drift',
      ] as NotificationRuleKey[],
    },
    {
      label: t('notify_on_unknown_dhcp_server'),
      keys: [
        'notify_on_unknown_dhcp_server',
        'telegram_notify_unknown_dhcp_server',
        'webhook_notify_unknown_dhcp_server',
        'smtp_notify_unknown_dhcp_server',
      ] as NotificationRuleKey[],
    },
  ]

  function updateNotificationRule(key: NotificationRuleKey, checked: boolean) {
    setSettings({ ...current, [key]: checked })
  }

  async function loadIdoitConfig() {
    // This endpoint is optional for the rest of Settings. If it fails, keep the
    // CMDB card usable by showing an inline retry instead of an endless spinner.
    setIdoitLoadError(false)
    try {
      const data = await idoitApi.getConfig()
      setIdoitConfig(data)
      setSavedIdoitPolicy(JSON.stringify(idoitSyncPolicy(data)))
      setIdoitApiKey('')
      setIdoitBasicPassword('')
      loadIdoitLogs().catch(() => {})
    } catch {
      setIdoitConfig(null)
      setIdoitLoadError(true)
      toast.error(t('idoit_settings_load_failed'))
    }
  }

  async function loadIdoitLogs() {
    setIdoitLogsLoading(true)
    try {
      setIdoitLogs(await idoitApi.getLogs(50))
    } catch {
      toast.error(t('idoit_logs_load_failed'))
    } finally {
      setIdoitLogsLoading(false)
    }
  }

  async function loadDebugLogs(levelOverride?: AllSettings['debug_log_level']) {
    setDebugLogsLoading(true)
    try {
      const response = await debugApi.getLogs({
        topic: debugTopic,
        level: levelOverride || current.debug_log_level,
        q: debugQuery.trim() || undefined,
        limit: 150,
      })
      setDebugLogs(response.entries)
    } catch {
      toast.error(t('debug_logs_load_failed'))
    } finally {
      setDebugLogsLoading(false)
    }
  }

  async function loadScanNodes() {
    setScanNodesLoading(true)
    try {
      setScanNodes(await scanNodesApi.list())
    } catch {
      toast.error('Scan Nodes konnten nicht geladen werden')
    } finally {
      setScanNodesLoading(false)
    }
  }

  async function loadSnmp() {
    setSnmpLoading(true)
    try {
      const [profiles, switches, endpoints, customQueries, customResults] = await Promise.all([
        snmpApi.listProfiles(),
        snmpApi.listSwitches(),
        snmpApi.listEndpoints(),
        snmpApi.listCustomQueries(),
        snmpApi.listCustomResults(),
      ])
      setSnmpProfiles(profiles)
      setSnmpSwitches(switches)
      setSnmpEndpoints(endpoints)
      setSnmpCustomQueries(customQueries)
      setSnmpCustomResults(customResults)
      if (!snmpProfileId && profiles[0]) setSnmpProfileId(String(profiles[0].id))
    } catch {
      toast.error(t('snmp_load_failed'))
    } finally {
      setSnmpLoading(false)
    }
  }

  async function startPassiveDiscoveryCapture() {
    setPassiveCaptureLoading(true)
    try {
      await passiveDiscoveryApi.capture(passiveDiscoveryCaptureSeconds)
      setTimeout(() => loadPassiveObservations().catch(() => {}), (passiveDiscoveryCaptureSeconds + 2) * 1000)
      toast.success(t('multicast_discovery_capture_started'))
    } catch {
      toast.error(t('multicast_discovery_capture_failed'))
    } finally {
      setPassiveCaptureLoading(false)
    }
  }

  async function runPassiveDiscoveryDiagnostics() {
    setPassiveDiagnosticLoading(true)
    try {
      const report = await passiveDiscoveryApi.diagnostics(10)
      setPassiveCaptureReport(report)
      loadPassiveObservations().catch(() => {})
      if (report.errors.length > 0) {
        toast.error(report.errors[0])
      } else if (report.packets_seen === 0) {
        toast.error(t('multicast_discovery_no_packets'))
      } else {
        toast.success(t('multicast_discovery_diagnostic_result', {
          packets: report.packets_seen,
          stored: report.observations_stored,
        }))
      }
    } catch {
      toast.error(t('multicast_discovery_diagnostics_failed'))
    } finally {
      setPassiveDiagnosticLoading(false)
    }
  }

  async function loadPassiveObservations() {
    const observations = await passiveDiscoveryApi.observations()
    setPassiveObservations(dedupePassiveObservations(observations))
    try {
      const haGroups = await passiveDiscoveryApi.haGroups()
      setPassiveHaGroups(haGroups)
    } catch {
      // Keep observations fresh even if HA grouping is temporarily unavailable.
    }
  }

  async function createSnmpProfile() {
    const needsCommunity = snmpVersion !== '3'
    const needsAuth = snmpVersion === '3' && ['authNoPriv', 'authPriv'].includes(snmpSecurityLevel)
    const needsPrivacy = snmpVersion === '3' && snmpSecurityLevel === 'authPriv'
    if (
      !snmpProfileName.trim()
      || (needsCommunity && !snmpCommunity.trim())
      || (snmpVersion === '3' && !snmpUsername.trim())
      || (needsAuth && !snmpAuthPassword.trim())
      || (needsPrivacy && !snmpPrivacyPassword.trim())
    ) return
    setSnmpLoading(true)
    try {
      await snmpApi.createProfile({
        name: snmpProfileName.trim(),
        version: snmpVersion,
        community: snmpCommunity.trim(),
        username: snmpUsername.trim(),
        security_level: snmpSecurityLevel,
        auth_protocol: snmpAuthProtocol,
        auth_password: snmpAuthPassword.trim(),
        privacy_protocol: snmpPrivacyProtocol,
        privacy_password: snmpPrivacyPassword.trim(),
        port: 161,
        enabled: true,
      })
      setSnmpProfileName('')
      setSnmpCommunity('')
      setSnmpUsername('')
      setSnmpAuthPassword('')
      setSnmpPrivacyPassword('')
      await loadSnmp()
      toast.success(t('snmp_profile_saved'))
    } catch {
      toast.error(t('snmp_profile_save_failed'))
    } finally {
      setSnmpLoading(false)
    }
  }

  async function createSnmpSwitch() {
    if (!snmpSwitchName.trim() || !snmpSwitchHost.trim() || !snmpProfileId) return
    setSnmpLoading(true)
    try {
      await snmpApi.createSwitch({
        name: snmpSwitchName.trim(),
        host: snmpSwitchHost.trim(),
        profile_id: Number(snmpProfileId),
        enabled: true,
      })
      setSnmpSwitchName('')
      setSnmpSwitchHost('')
      await loadSnmp()
      toast.success(t('snmp_switch_saved'))
    } catch {
      toast.error(t('snmp_switch_save_failed'))
    } finally {
      setSnmpLoading(false)
    }
  }

  async function createSnmpCustomQuery() {
    if (!snmpCustomQueryName.trim() || !snmpCustomQueryOid.trim()) return
    setSnmpLoading(true)
    try {
      await snmpApi.createCustomQuery({
        name: snmpCustomQueryName.trim(),
        target_tag: snmpCustomQueryTag.trim() || '*',
        oid: snmpCustomQueryOid.trim(),
        query_type: snmpCustomQueryType,
        value_type: snmpCustomValueType,
        enabled: true,
      })
      setSnmpCustomQueryName('')
      setSnmpCustomQueryOid('')
      await loadSnmp()
      toast.success(t('snmp_custom_query_saved'))
    } catch (error) {
      toast.error(`${t('snmp_custom_query_save_failed')}: ${extractApiErrorMessage(error, t('snmp_custom_query_save_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function deleteSnmpCustomQuery(query: SnmpCustomQuery) {
    if (!confirm(t('snmp_custom_query_delete_confirm', { name: query.name }))) return
    setSnmpLoading(true)
    try {
      await snmpApi.deleteCustomQuery(query.id)
      await loadSnmp()
      toast.success(t('snmp_custom_query_deleted'))
    } catch (error) {
      toast.error(`${t('snmp_custom_query_delete_failed')}: ${extractApiErrorMessage(error, t('snmp_custom_query_delete_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function pollSnmpCustomQueries(switchId: number) {
    setSnmpLoading(true)
    try {
      const result = await snmpApi.pollCustomQueries(switchId)
      await loadSnmp()
      toast.success(t('snmp_custom_query_poll_complete', {
        matched: String(result.matched),
        stored: String(result.stored),
        failed: String(result.failed),
      }))
    } catch (error) {
      toast.error(`${t('snmp_custom_query_poll_failed')}: ${extractApiErrorMessage(error, t('snmp_custom_query_poll_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  function startEditingSnmpSwitch(item: SnmpSwitch) {
    setEditingSnmpSwitchId(item.id)
    setEditingSnmpSwitchName(item.name)
    setEditingSnmpSwitchHost(item.host)
    setEditingSnmpSwitchProfileId(item.profile_id ? String(item.profile_id) : '')
    setEditingSnmpSwitchEnabled(item.enabled)
  }

  function cancelEditingSnmpSwitch() {
    setEditingSnmpSwitchId(null)
    setEditingSnmpSwitchName('')
    setEditingSnmpSwitchHost('')
    setEditingSnmpSwitchProfileId('')
    setEditingSnmpSwitchEnabled(true)
  }

  async function saveSnmpSwitch(item: SnmpSwitch) {
    if (!editingSnmpSwitchName.trim() || !editingSnmpSwitchHost.trim() || !editingSnmpSwitchProfileId) return
    setSnmpLoading(true)
    try {
      await snmpApi.updateSwitch(item.id, {
        name: editingSnmpSwitchName.trim(),
        host: editingSnmpSwitchHost.trim(),
        profile_id: Number(editingSnmpSwitchProfileId),
        device_id: item.device_id ?? null,
        enabled: editingSnmpSwitchEnabled,
      })
      cancelEditingSnmpSwitch()
      await loadSnmp()
      toast.success(t('snmp_switch_saved'))
    } catch (error) {
      toast.error(`${t('snmp_switch_save_failed')}: ${extractApiErrorMessage(error, t('snmp_switch_save_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function pollSnmpSwitch(switchId: number) {
    setSnmpLoading(true)
    try {
      const result = await snmpApi.pollSwitch(switchId)
      setSnmpDiagnosticsSelection({
        title: result.switch.name,
        diagnostics: result.diagnostics,
        isError: false,
      })
      await loadSnmp()
      toast.success(t('snmp_poll_complete'))
    } catch (error) {
      toast.error(`${t('snmp_poll_failed')}: ${extractApiErrorMessage(error, t('snmp_poll_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function deleteSnmpProfile(profile: SnmpProfile) {
    if (!confirm(t('snmp_profile_delete_confirm', { name: profile.name }))) return
    setSnmpLoading(true)
    try {
      await snmpApi.deleteProfile(profile.id)
      if (snmpProfileId === String(profile.id)) setSnmpProfileId('')
      await loadSnmp()
      toast.success(t('snmp_profile_deleted'))
    } catch (error) {
      toast.error(`${t('snmp_profile_delete_failed')}: ${extractApiErrorMessage(error, t('snmp_profile_delete_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function deleteSnmpSwitch(item: SnmpSwitch) {
    if (!confirm(t('snmp_switch_delete_confirm', { name: item.name }))) return
    setSnmpLoading(true)
    try {
      await snmpApi.deleteSwitch(item.id)
      await loadSnmp()
      toast.success(t('snmp_switch_deleted'))
    } catch (error) {
      toast.error(`${t('snmp_switch_delete_failed')}: ${extractApiErrorMessage(error, t('snmp_switch_delete_failed'))}`)
    } finally {
      setSnmpLoading(false)
    }
  }

  async function createScanNode() {
    if (!scanNodeName.trim()) {
      toast.error('Name fehlt')
      return
    }
    setScanNodesLoading(true)
    try {
      const created = await scanNodesApi.create({ name: scanNodeName.trim(), site: scanNodeSite.trim(), segment_label: scanNodeSegment.trim() })
      setScanNodeProvisioning(created)
      setScanNodeName('')
      setScanNodeSite('')
      setScanNodeSegment('')
      await loadScanNodes()
      toast.success('Scan Node erstellt')
    } catch {
      toast.error('Scan Node konnte nicht erstellt werden')
    } finally {
      setScanNodesLoading(false)
    }
  }

  async function rotateScanNodeToken(id: number) {
    setScanNodesLoading(true)
    try {
      const rotated = await scanNodesApi.rotateToken(id)
      setScanNodeProvisioning(rotated)
      await loadScanNodes()
      toast.success('Neuer Token erzeugt')
    } catch {
      toast.error('Token konnte nicht rotiert werden')
    } finally {
      setScanNodesLoading(false)
    }
  }

  async function deleteScanNode(id: number) {
    setScanNodesLoading(true)
    try {
      await scanNodesApi.delete(id)
      await loadScanNodes()
      toast.success('Scan Node geloescht')
    } catch {
      toast.error('Scan Node konnte nicht geloescht werden')
    } finally {
      setScanNodesLoading(false)
    }
  }

  async function copyScanNodeCommand() {
    if (!scanNodeProvisioning?.install_command) return
    await navigator.clipboard.writeText(scanNodeProvisioning.install_command)
    toast.success('Einzeiler kopiert')
  }

  async function saveTelegram() {
    setSaving(true)
    try {
      await settingsApi.updateTelegram({
        telegram_bot_token: current.telegram_bot_token,
        telegram_chat_id: current.telegram_chat_id,
        telegram_enabled: current.telegram_enabled,
        notify_telegram_update: current.notify_telegram_update,
      })
      setSettings({ ...current, telegram_bot_token: current.telegram_bot_token ? '••••••••' : '' })
      setTelegramTokenDirty(false)
      toast.success(t('telegram_settings_saved'))
    } catch {
      toast.error(t('telegram_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveNotificationRules() {
    setSaving(true)
    try {
      await settingsApi.updateNotificationRules({
        notify_on_new_device: current.notify_on_new_device,
        notify_on_network_changes: current.notify_on_network_changes,
        notify_on_ip_address_change: current.notify_on_ip_address_change,
        notify_on_hostname_change: current.notify_on_hostname_change,
        notify_on_device_online: current.notify_on_device_online,
        notify_on_device_offline: current.notify_on_device_offline,
        notify_on_device_archive_change: current.notify_on_device_archive_change,
        notify_on_mac_drift: current.notify_on_mac_drift,
        notify_on_unknown_dhcp_server: current.notify_on_unknown_dhcp_server,
        telegram_notify_new_device: current.telegram_notify_new_device,
        telegram_notify_network_changes: current.telegram_notify_network_changes,
        telegram_notify_ip_address_change: current.telegram_notify_ip_address_change,
        telegram_notify_hostname_change: current.telegram_notify_hostname_change,
        telegram_notify_device_online: current.telegram_notify_device_online,
        telegram_notify_device_offline: current.telegram_notify_device_offline,
        telegram_notify_device_archive_change: current.telegram_notify_device_archive_change,
        telegram_notify_mac_drift: current.telegram_notify_mac_drift,
        telegram_notify_unknown_dhcp_server: current.telegram_notify_unknown_dhcp_server,
        webhook_notify_new_device: current.webhook_notify_new_device,
        webhook_notify_network_changes: current.webhook_notify_network_changes,
        webhook_notify_ip_address_change: current.webhook_notify_ip_address_change,
        webhook_notify_hostname_change: current.webhook_notify_hostname_change,
        webhook_notify_device_online: current.webhook_notify_device_online,
        webhook_notify_device_offline: current.webhook_notify_device_offline,
        webhook_notify_device_archive_change: current.webhook_notify_device_archive_change,
        webhook_notify_mac_drift: current.webhook_notify_mac_drift,
        webhook_notify_unknown_dhcp_server: current.webhook_notify_unknown_dhcp_server,
        smtp_notify_new_device: current.smtp_notify_new_device,
        smtp_notify_network_changes: current.smtp_notify_network_changes,
        smtp_notify_ip_address_change: current.smtp_notify_ip_address_change,
        smtp_notify_hostname_change: current.smtp_notify_hostname_change,
        smtp_notify_device_online: current.smtp_notify_device_online,
        smtp_notify_device_offline: current.smtp_notify_device_offline,
        smtp_notify_device_archive_change: current.smtp_notify_device_archive_change,
        smtp_notify_mac_drift: current.smtp_notify_mac_drift,
        smtp_notify_unknown_dhcp_server: current.smtp_notify_unknown_dhcp_server,
        notify_on_system_error: current.notify_on_system_error,
        telegram_notify_system_error: current.telegram_notify_system_error,
        webhook_notify_system_error: current.webhook_notify_system_error,
        smtp_notify_system_error: current.smtp_notify_system_error,
        notify_on_idoit_incomplete: current.notify_on_idoit_incomplete,
        telegram_notify_idoit_incomplete: current.telegram_notify_idoit_incomplete,
        webhook_notify_idoit_incomplete: current.webhook_notify_idoit_incomplete,
        smtp_notify_idoit_incomplete: current.smtp_notify_idoit_incomplete,
      })
      toast.success(t('notification_rules_saved'))
    } catch {
      toast.error(t('notification_rules_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveDhcp() {
    setSaving(true)
    try {
      await settingsApi.updateDhcp(current.dhcp_ranges)
      toast.success(t('dhcp_range_saved'))
    } catch {
      toast.error(t('dhcp_range_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveScanRange() {
    setSaving(true)
    try {
      await settingsApi.updateScanRange(current.scan_start, current.scan_end, current.scan_additional_targets)
      toast.success(t('scan_range_saved'))
    } catch {
      toast.error(t('scan_range_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveSchedule() {
    setSaving(true)
    try {
      await settingsApi.updateScanSchedule(current.scan_interval_minutes)
      toast.success(t('scan_interval_saved'))
    } catch {
      toast.error(t('scan_interval_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function savePassiveDiscoverySchedule() {
    setSaving(true)
    try {
      await settingsApi.updatePassiveDiscovery({
        passive_discovery_background_enabled: current.passive_discovery_background_enabled,
        passive_discovery_interval_minutes: current.passive_discovery_interval_minutes,
        passive_discovery_capture_seconds: current.passive_discovery_capture_seconds,
      })
      toast.success(t('multicast_discovery_saved'))
    } catch {
      toast.error(t('multicast_discovery_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function savePingMonitorSchedule() {
    setSaving(true)
    try {
      await settingsApi.updatePingMonitor({
        ping_monitor_enabled: current.ping_monitor_enabled,
        ping_monitor_interval_minutes: current.ping_monitor_interval_minutes,
      })
      toast.success(t('ping_monitor_saved'))
    } catch {
      toast.error(t('ping_monitor_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveDeviceRetention() {
    setSaving(true)
    try {
      await settingsApi.updateDeviceRetention({
        device_archive_after_days: current.device_archive_after_days,
        device_delete_archived_after_days: current.device_delete_archived_after_days,
      })
      toast.success(t('device_retention_saved'))
    } catch {
      toast.error(t('device_retention_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function savePortScanSettings() {
    setSaving(true)
    try {
      await settingsApi.updatePortScanSettings({
        port_scan_range: current.port_scan_range,
        port_scan_background_enabled: current.port_scan_background_enabled,
        port_scan_interval_minutes: current.port_scan_interval_minutes,
      })
      toast.success(t('port_scan_settings_saved'))
    } catch {
      toast.error(t('port_scan_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveSnmpPollSettings() {
    setSaving(true)
    try {
      await settingsApi.updateSnmpPollSettings({
        snmp_poll_enabled: current.snmp_poll_enabled,
        snmp_poll_interval_minutes: current.snmp_poll_interval_minutes,
      })
      toast.success(t('snmp_poll_settings_saved'))
    } catch {
      toast.error(t('snmp_poll_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveServerUrl() {
    setSaving(true)
    try {
      await settingsApi.updateServerUrl(current.server_url)
      toast.success(t('server_url_saved'))
    } catch {
      toast.error(t('server_url_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveHttpsSettings() {
    setSaving(true)
    const switchesToHttps = current.https_enabled && window.location.protocol === 'http:'
    const nextSettings = {
      ...current,
      https_enabled: current.https_enabled,
      https_port: current.https_port,
      https_redirect_http: current.https_redirect_http,
      https_configured: current.https_configured || Boolean(httpsCertificate && httpsPrivateKey),
    }
    const redirectUrl = switchesToHttps ? buildHttpsSettingsUrl(current.https_port) : null
    try {
      await settingsApi.updateHttps({
        enabled: current.https_enabled,
        https_port: current.https_port,
        redirect_http: current.https_redirect_http,
        certificate: httpsCertificate,
        private_key: httpsPrivateKey,
        ca_chain: httpsCaChain,
      })
      setSettings(nextSettings)
      setHttpsCertificate(null)
      setHttpsPrivateKey(null)
      setHttpsCaChain(null)
      toast.success(t('https_settings_saved'))
      if (redirectUrl) {
        window.setTimeout(() => {
          window.location.href = redirectUrl
        }, 1000)
      }
    } catch (error) {
      const hasServerResponse = Boolean((error as { response?: unknown })?.response)
      if (!hasServerResponse && redirectUrl) {
        setSettings(nextSettings)
        setHttpsCertificate(null)
        setHttpsPrivateKey(null)
        setHttpsCaChain(null)
        toast.success(t('https_settings_saved'))
        window.setTimeout(() => {
          window.location.href = redirectUrl
        }, 1000)
        return
      }
      toast.error(t('https_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function testTelegram() {
    try {
      await settingsApi.testTelegram()
      toast.success(t('test_message_sent'))
    } catch {
      toast.error(t('telegram_test_failed'))
    }
  }

  async function saveSmtp() {
    setSaving(true)
    try {
      await settingsApi.updateSmtp({
        smtp_host: current.smtp_host,
        smtp_port: current.smtp_port,
        smtp_username: current.smtp_username,
        smtp_password: current.smtp_password,
        smtp_from_email: current.smtp_from_email,
        smtp_to_email: current.smtp_to_email,
        smtp_enabled: current.smtp_enabled,
        smtp_use_tls: current.smtp_use_tls,
      })
      toast.success(t('email_settings_saved'))
    } catch {
      toast.error(t('email_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function testSmtp() {
    try {
      await settingsApi.testSmtp()
      toast.success(t('test_email_sent'))
    } catch {
      toast.error(t('smtp_test_failed'))
    }
  }

  async function saveWebhook() {
    setSaving(true)
    try {
      await settingsApi.updateWebhook({
        webhook_url: current.webhook_url,
        webhook_enabled: current.webhook_enabled,
      })
      toast.success(t('webhook_settings_saved'))
    } catch {
      toast.error(t('webhook_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function testWebhook() {
    try {
      await settingsApi.testWebhook()
      toast.success(t('test_webhook_sent'))
    } catch {
      toast.error(t('webhook_test_failed'))
    }
  }

  async function checkForUpdates() {
    setCheckingUpdate(true)
    try {
      const result = await settingsApi.checkUpdate()
      if (result.update_available) {
        toast.success(
          t('update_available', { version: result.latest_version })
        )
      } else {
        toast.success(
          t('no_update_available', { version: result.current_version })
        )
      }
    } catch {
      toast.error(t('update_check_failed'))
    } finally {
      setCheckingUpdate(false)
    }
  }

  async function handleExportSettings() {
    try {
      const resp = await adminApi.exportSettings()
      downloadBlob(resp.data, 'lanlens-settings.json')
    } catch {
      toast.error(t('export_failed'))
    }
  }

  async function handleExportDatabase() {
    try {
      const resp = await adminApi.exportDatabase()
      const filename = adminApi.getFilenameFromDisposition(
        resp.headers['content-disposition'],
        'lanlens-backup.db'
      )
      downloadBlob(resp.data, filename)
    } catch {
      toast.error(t('database_export_failed'))
    }
  }

  async function handleImportSettings(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      const result = await adminApi.importSettings(file)
      toast.success(result.data.message || t('settings_imported'))
      settingsApi.get().then((data) => {
        setSettings(data)
        rememberAccess(data)
        setAdvancedViewEnabled(data.advanced_view_enabled)
        setShowCmdbIntegrations(data.advanced_view_enabled && data.show_cmdb_integrations)
        setShowServicesNav(data.advanced_view_enabled && data.show_services_nav)
        setShowApplicationsNav(data.advanced_view_enabled && data.show_applications_nav)
      setShowPatchesNav(data.advanced_view_enabled && data.show_patches_nav)
      setFeatures(featureFlags(data, data.advanced_view_enabled))
        setShowDhcpMonitorNav(data.advanced_view_enabled && data.show_dhcp_monitor_nav)
        setShowNetworkTopologyNav(data.advanced_view_enabled && data.show_network_topology_nav)
        setShowPluginApi(data.advanced_view_enabled && data.show_plugin_api)
        setShowPassiveDiscovery(data.advanced_view_enabled && data.show_passive_discovery)
        setShowMdnsDiscovery(data.advanced_view_enabled && data.show_mdns_discovery)
        setShowSsdpDiscovery(data.advanced_view_enabled && data.show_ssdp_discovery)
        setShowTlsChecks(data.advanced_view_enabled && data.show_tls_checks)
        setShowPingHistory(data.advanced_view_enabled && data.show_ping_history)
        setShowBuildInfo(data.show_build_info)
      })
    } catch {
      toast.error(t('import_failed'))
    }
    e.target.value = '' // reset file input
  }

  async function saveCmdb() {
    setSaving(true)
    try {
      await settingsApi.updateCmdb(current.cmdb_id_prefix, current.cmdb_id_digits)
      toast.success(t('cmdb_settings_saved'))
    } catch {
      toast.error(t('cmdb_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function saveIdoit() {
    if (!idoitConfig) return
    setSaving(true)
    try {
      const payload = {
        idoit_enabled: idoitConfig.idoit_enabled,
        idoit_base_url: idoitConfig.idoit_base_url,
        idoit_jsonrpc_path: idoitConfig.idoit_jsonrpc_path,
        idoit_portal_url: idoitConfig.idoit_portal_url,
        idoit_timeout_seconds: idoitConfig.idoit_timeout_seconds,
        idoit_verify_tls: idoitConfig.idoit_verify_tls,
        idoit_basic_username: idoitConfig.idoit_basic_username,
        idoit_default_object_type: idoitConfig.idoit_default_object_type,
        idoit_auto_sync_enabled: idoitConfig.idoit_auto_sync_enabled,
        ...idoitSyncPolicy(idoitConfig),
        idoit_create_policy: idoitConfig.idoit_create_policy,
        idoit_overwrite_existing: idoitConfig.idoit_overwrite_existing,
        idoit_sync_interval_minutes: idoitConfig.idoit_sync_interval_minutes,
        idoit_offline_retire_days: idoitConfig.idoit_offline_retire_days,
        idoit_sync_status_field: idoitConfig.idoit_sync_status_field,
        idoit_patch_logbook_enabled: Boolean(idoitConfig.idoit_patch_logbook_enabled),
        idoit_mapping_json: idoitConfig.idoit_mapping_raw,
        // Do not send an empty API key: the backend interprets omitted as
        // "keep existing secret", while an explicit non-empty value rotates it.
        ...(idoitApiKey ? { idoit_api_key: idoitApiKey } : {}),
        ...(idoitBasicPassword ? { idoit_basic_password: idoitBasicPassword } : {}),
      }
      const updated = await idoitApi.updateConfig(payload)
      setIdoitConfig(updated)
      setSavedIdoitPolicy(JSON.stringify(idoitSyncPolicy(updated)))
      setIdoitApiKey('')
      setIdoitBasicPassword('')
      setIdoitTestError(null)
      toast.success(t('idoit_settings_saved'))
    } catch (error) {
      const details = extractIdoitErrorDetails(error)
      setIdoitTestError({ ...details, message: details.message || t('idoit_settings_save_failed') })
      toast.error(details.message || t('idoit_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function testIdoitConnection() {
    if (!idoitConfig) return
    setIdoitTesting(true)
    try {
      const result = await idoitApi.testConnection({
        idoit_enabled: idoitConfig.idoit_enabled,
        idoit_base_url: idoitConfig.idoit_base_url,
        idoit_jsonrpc_path: idoitConfig.idoit_jsonrpc_path,
        idoit_portal_url: idoitConfig.idoit_portal_url,
        idoit_timeout_seconds: idoitConfig.idoit_timeout_seconds,
        idoit_verify_tls: idoitConfig.idoit_verify_tls,
        idoit_basic_username: idoitConfig.idoit_basic_username,
        idoit_default_object_type: idoitConfig.idoit_default_object_type,
        idoit_auto_sync_enabled: idoitConfig.idoit_auto_sync_enabled,
        ...idoitSyncPolicy(idoitConfig),
        idoit_create_policy: idoitConfig.idoit_create_policy,
        idoit_sync_interval_minutes: idoitConfig.idoit_sync_interval_minutes,
        idoit_offline_retire_days: idoitConfig.idoit_offline_retire_days,
        idoit_sync_status_field: idoitConfig.idoit_sync_status_field,
        idoit_mapping_json: idoitConfig.idoit_mapping_raw,
        ...(idoitApiKey ? { idoit_api_key: idoitApiKey } : {}),
        ...(idoitBasicPassword ? { idoit_basic_password: idoitBasicPassword } : {}),
      })
      setIdoitTestError(null)
      if (result.message) {
        toast.success(String(result.message))
      } else {
        toast.success(t('idoit_connection_success'))
      }
    } catch (error) {
      const details = extractIdoitErrorDetails(error)
      setIdoitTestError(details)
      toast.error(details.message || t('idoit_connection_failed'))
    } finally {
      setIdoitTesting(false)
    }
  }

  async function testIdoitMapping() {
    setIdoitTesting(true)
    try {
      const result = await idoitApi.testMapping()
      if (result.ok === false) {
        toast.error(t('idoit_mapping_has_errors'))
      } else {
        toast.success(t('idoit_mapping_valid'))
      }
    } catch {
      toast.error(t('idoit_mapping_test_failed'))
    } finally {
      setIdoitTesting(false)
    }
  }

  function updateIdoitMapping(updater: (mapping: IdoitMapping) => IdoitMapping) {
    if (!idoitConfig || !idoitMappingState.mapping) return
    setIdoitConfig({
      ...idoitConfig,
      idoit_mapping_raw: stringifyIdoitMapping(updater(idoitMappingState.mapping)),
    })
  }

  function updateIdoitFieldMapping(sourceField: string, targetField: string) {
    updateIdoitMapping((mapping) => {
      const fields = { ...(mapping.fields || {}) }
      const trimmed = targetField.trim()
      if (trimmed) {
        fields[sourceField] = trimmed
      } else {
        delete fields[sourceField]
      }
      return { ...mapping, fields }
    })
  }

  function updateIdoitIdentityField(identityField: 'externalIdField' | 'syncStatusField', targetField: string) {
    updateIdoitMapping((mapping) => ({
      ...mapping,
      identity: {
        ...(mapping.identity || {}),
        [identityField]: targetField.trim(),
      },
    }))
  }

  async function syncAllIdoitDevices() {
    setIdoitSyncingAll(true)
    setIdoitSyncProgress(null)
    try {
      const result = await idoitApi.syncAll(progress => setIdoitSyncProgress(progress))
      const {total, success, failure, skipped} = result
      const warnings = result.warnings ?? result.results.filter(entry => entry.status === 'synced_with_warnings' || entry.warnings?.length).length
      setIdoitTestError(null)
      const counts = { success: String(success), failure: String(failure), skipped: String(skipped), warnings: String(warnings) }
      if (failure > 0 && success === 0) {
        const message = t('idoit_bulk_sync_failure', counts)
        setIdoitTestError({ message, stage: 'sync' })
        toast.error(message)
      } else if (total === 0) {
        toast(t('idoit_sync_no_devices'), { icon: 'ℹ️' })
      } else if (failure > 0 || warnings > 0) {
        toast(t('idoit_bulk_sync_warnings', counts), { icon: '⚠️' })
      } else if (skipped > 0) {
        toast(t('idoit_bulk_sync_skipped', counts), { icon: 'ℹ️' })
      } else {
        toast.success(t('idoit_bulk_sync_success', counts))
      }
    } catch (error) {
      const details = extractIdoitErrorDetails(error)
      setIdoitTestError(details)
      toast.error(details.message || t('idoit_sync_failed'))
    } finally {
      loadIdoitConfig().catch(() => {})
      loadIdoitLogs().catch(() => {})
      setIdoitSyncingAll(false)
      setIdoitSyncProgress(null)
    }
  }

  async function enableIdoitSyncForAllDevices() {
    setIdoitEnablingAll(true)
    try {
      const result = await idoitApi.enableSyncAll()
      toast.success(t('idoit_enable_sync_all_success', {
        updated: String(result.updated),
        total: String(result.total),
      }))
    } catch (error) {
      const details = extractIdoitErrorDetails(error)
      setIdoitTestError(details)
      toast.error(details.message || t('idoit_enable_sync_all_failed'))
    } finally {
      setIdoitEnablingAll(false)
    }
  }

  async function saveUi() {
    setSaving(true)
    try {
      await settingsApi.updateUi(
        current.advanced_view_enabled,
        current.show_cmdb_integrations,
        current.show_services_nav,
        current.show_dhcp_monitor_nav,
        current.show_network_topology_nav,
        current.show_plugin_api,
        current.show_passive_discovery,
        current.show_mdns_discovery,
        current.show_ssdp_discovery,
        current.show_tls_checks,
        current.show_ping_history,
        current.show_os_inference,
        current.show_build_info,
        current.show_debug_tools,
        current.show_custom_dashboards,
        current.debug_log_level,
        current.show_applications_nav,
        current.show_vsphere,
        current.rest_api_enabled,
        {
          user_management_enabled: current.user_management_enabled,
          ldap_enabled: current.ldap_enabled,
          entra_enabled: current.entra_enabled,
        },
        current.show_patches_nav,
        featureFlags(current),
      )
      rememberAccess(current)
      setAdvancedViewEnabled(current.advanced_view_enabled)
      setShowCmdbIntegrations(current.advanced_view_enabled && current.show_cmdb_integrations)
      setShowServicesNav(current.advanced_view_enabled && current.show_services_nav)
      setShowApplicationsNav(current.advanced_view_enabled && current.show_applications_nav)
      setShowPatchesNav(current.advanced_view_enabled && current.show_patches_nav)
      setFeatures(featureFlags(current, current.advanced_view_enabled))
      setShowDhcpMonitorNav(current.advanced_view_enabled && current.show_dhcp_monitor_nav)
      setShowNetworkTopologyNav(current.advanced_view_enabled && current.show_network_topology_nav)
      setShowPluginApi(current.advanced_view_enabled && current.show_plugin_api)
      setShowPassiveDiscovery(current.advanced_view_enabled && current.show_passive_discovery)
      setShowMdnsDiscovery(current.advanced_view_enabled && current.show_mdns_discovery)
      setShowSsdpDiscovery(current.advanced_view_enabled && current.show_ssdp_discovery)
      setShowTlsChecks(current.advanced_view_enabled && current.show_tls_checks)
      setShowPingHistory(current.advanced_view_enabled && current.show_ping_history)
      setShowBuildInfo(current.show_build_info)
      setShowDebugTools(current.advanced_view_enabled && current.show_debug_tools)
      setShowCustomDashboards(current.advanced_view_enabled && current.show_custom_dashboards)
      useUiSettingsStore.getState().setShowVsphere(current.advanced_view_enabled && current.show_vsphere)
      if (current.advanced_view_enabled) {
        if (current.show_cmdb_integrations) {
          loadIdoitConfig()
        } else {
          setIdoitConfig(null)
          setIdoitLoadError(false)
        }
        if (current.show_debug_tools) {
          loadDebugLogs().catch(() => {})
        } else {
          setDebugLogs([])
        }
        loadScanNodes().catch(() => {})
        loadSnmp().catch(() => {})
      } else {
        setIdoitConfig(null)
        setIdoitLoadError(false)
        setDebugLogs([])
      }
      toast.success(t('ui_settings_saved'))
    } catch {
      toast.error(t('ui_settings_save_failed'))
    } finally {
      setSaving(false)
    }
  }

  const settingSections: { key: SettingsSection; label: string }[] = [
    { key: 'system' as const, label: t('system') },
    { key: 'network' as const, label: t('network_discovery') },
    { key: 'notifications' as const, label: t('notifications') },
    { key: 'backup' as const, label: t('backup_restore') },
    { key: 'features' as const, label: 'Features & advanced' },
    ...(accessFeaturesSaved ? [{ key: 'access' as const, label: t('access_settings_tab') }] : []),
    ...(current.advanced_view_enabled || current.rest_api_enabled ? [{ key: 'api' as const, label: t('api_settings') }] : []),
    ...(current.advanced_view_enabled ? [
      { key: 'automation' as const, label: t('automation_settings_tab') },
      { key: 'lifecycle' as const, label: t('lifecycle_settings_tab') },
      { key: 'inventory' as const, label: t('inventory_tools_title') },
      { key: 'database' as const, label: t('database') },
    ] : []),
    ...(current.advanced_view_enabled && current.show_cmdb_integrations ? [{ key: 'cmdb' as const, label: t('cmdb_tab') }] : []),
    ...(current.advanced_view_enabled && current.show_debug_tools ? [{ key: 'debug' as const, label: t('debug_tab') }] : []),
  ]

  // Keep the first navigation level deliberately small. The contextual second
  // level surfaces related settings without making every technical section
  // compete for attention in one crowded strip.
  const settingsNavGroups: { key: string; label: string; sections: SettingsSection[] }[] = [
    { key: 'general', label: t('system'), sections: ['system', 'features', 'access'] },
    { key: 'network', label: t('network_discovery'), sections: ['network'] },
    { key: 'operations', label: t('automation_settings_tab'), sections: ['automation', 'lifecycle', 'notifications'] },
    { key: 'data', label: t('inventory_tools_title'), sections: ['inventory', 'api', 'backup', 'database', 'cmdb', 'debug'] },
  ]
  const visibleNavGroups = settingsNavGroups.map((group) => ({
    ...group,
    sections: group.sections.filter((section) => settingSections.some((candidate) => candidate.key === section)),
  })).filter((group) => group.sections.length > 0)
  const activeNavGroup = visibleNavGroups.find((group) => group.sections.includes(activeSection)) ?? visibleNavGroups[0]

  const featureGroups = [
    {
      id: 'core',
      title: t('feature_category_core'),
      description: t('feature_category_core_hint'),
      items: [
        {
          key: 'advanced',
          checked: current.advanced_view_enabled,
          label: t('advanced_view_enabled'),
          description: t('advanced_view_enabled_hint'),
          onChange: (checked: boolean) => setSettings({
            ...current,
            advanced_view_enabled: checked,
            show_cmdb_integrations: checked ? current.show_cmdb_integrations : false,
            show_services_nav: checked ? current.show_services_nav : false,
            show_applications_nav: checked ? current.show_applications_nav : false,
                show_patches_nav: checked ? current.show_patches_nav : false,
                ...featureFlags(current, checked),
            show_vsphere: checked ? current.show_vsphere : false,
            show_dhcp_monitor_nav: checked ? current.show_dhcp_monitor_nav : false,
            show_network_topology_nav: checked ? current.show_network_topology_nav : false,
            show_plugin_api: checked ? current.show_plugin_api : false,
            show_passive_discovery: checked ? current.show_passive_discovery : false,
            show_mdns_discovery: checked ? current.show_mdns_discovery : false,
            show_ssdp_discovery: checked ? current.show_ssdp_discovery : false,
            show_tls_checks: checked ? current.show_tls_checks : false,
            show_ping_history: checked ? current.show_ping_history : false,
            show_debug_tools: checked ? current.show_debug_tools : false,
            show_custom_dashboards: checked ? current.show_custom_dashboards : false,
          }),
        },
        {
          key: 'build-info',
          checked: current.show_build_info,
          label: t('show_build_info'),
          description: t('show_build_info_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_build_info: checked }),
        },
        {
          key: 'debug-tools',
          checked: current.show_debug_tools,
          disabled: !current.advanced_view_enabled,
          label: t('show_debug_tools'),
          description: t('show_debug_tools_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_debug_tools: checked }),
        },
        {
          key: 'custom-dashboards',
          checked: current.show_custom_dashboards,
          disabled: !current.advanced_view_enabled,
          label: 'Custom dashboards',
          description: 'Create reusable device filters and save them as dashboard views.',
          onChange: (checked: boolean) => setSettings({ ...current, show_custom_dashboards: checked }),
        },
      ],
    },
    {
      id: 'access',
      title: t('feature_category_access'),
      description: t('feature_category_access_hint'),
      items: [
        {
          key: 'user-management',
          checked: current.user_management_enabled,
          label: t('feature_user_management'),
          description: t('feature_user_management_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, user_management_enabled: checked }),
        },
        {
          key: 'ldap',
          checked: current.ldap_enabled,
          label: t('feature_ldap'),
          description: t('feature_ldap_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, ldap_enabled: checked }),
        },
        {
          key: 'entra',
          checked: current.entra_enabled,
          label: t('feature_entra'),
          description: t('feature_entra_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, entra_enabled: checked }),
        },
      ],
    },
    {
      id: 'monitoring',
      title: t('feature_category_monitoring'),
      description: t('feature_category_monitoring_hint'),
      items: [
        {
          key: 'tls',
          checked: current.show_tls_checks,
          disabled: !current.advanced_view_enabled,
          label: t('show_tls_checks'),
          description: t('show_tls_checks_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_tls_checks: checked }),
        },
        {
          key: 'ping-history',
          checked: current.show_ping_history,
          disabled: !current.advanced_view_enabled,
          label: t('show_ping_history'),
          description: t('show_ping_history_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_ping_history: checked }),
        },
        {
          key: 'os-inference',
          checked: current.show_os_inference,
          label: t('show_os_inference'),
          description: t('show_os_inference_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_os_inference: checked }),
        },
        {
          key: 'dhcp-monitor',
          checked: current.show_dhcp_monitor_nav,
          disabled: !current.advanced_view_enabled,
          label: t('show_dhcp_monitor_nav'),
          description: t('show_dhcp_monitor_nav_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_dhcp_monitor_nav: checked }),
        },
        {
          key: 'network-topology',
          checked: current.show_network_topology_nav,
          disabled: !current.advanced_view_enabled,
          label: t('show_network_topology_nav'),
          description: t('show_network_topology_nav_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_network_topology_nav: checked }),
        },
      ],
    },
    {
      id: 'extensions',
      title: t('feature_category_extensions'),
      description: t('feature_category_extensions_hint'),
      items: [
        {
          key: 'vsphere',
          checked: current.show_vsphere,
          disabled: !current.advanced_view_enabled,
          label: t('vsphere_enable'),
          description: t('vsphere_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_vsphere: checked }),
        },
        {
          key: 'rest-api',
          checked: current.rest_api_enabled,
          label: t('api_feature'),
          description: t('api_feature_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, rest_api_enabled: checked }),
        },
        {
          key: 'plugin-api',
          checked: current.show_plugin_api,
          disabled: !current.advanced_view_enabled,
          label: t('show_plugin_api'),
          description: t('show_plugin_api_hint'),
          onChange: (checked: boolean) => setSettings({
            ...current,
            show_plugin_api: checked,
            show_passive_discovery: checked ? current.show_passive_discovery : false,
            show_mdns_discovery: checked ? current.show_mdns_discovery : false,
            show_ssdp_discovery: checked ? current.show_ssdp_discovery : false,
          }),
        },
        {
          key: 'passive-discovery',
          checked: current.show_passive_discovery,
          disabled: !current.advanced_view_enabled || !current.show_plugin_api,
          label: t('show_passive_discovery'),
          description: t('show_passive_discovery_hint'),
          onChange: (checked: boolean) => setSettings({
            ...current,
            show_passive_discovery: checked,
            show_mdns_discovery: checked ? current.show_mdns_discovery : false,
            show_ssdp_discovery: checked ? current.show_ssdp_discovery : false,
          }),
        },
        {
          key: 'mdns-discovery',
          checked: current.show_mdns_discovery,
          disabled: !current.advanced_view_enabled || !current.show_plugin_api || !current.show_passive_discovery,
          label: t('show_mdns_discovery'),
          description: t('show_mdns_discovery_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_mdns_discovery: checked }),
        },
        {
          key: 'ssdp-discovery',
          checked: current.show_ssdp_discovery,
          disabled: !current.advanced_view_enabled || !current.show_plugin_api || !current.show_passive_discovery,
          label: t('show_ssdp_discovery'),
          description: t('show_ssdp_discovery_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_ssdp_discovery: checked }),
        },
      ],
    },
    {
      id: 'inventory',
      title: t('feature_category_inventory'),
      description: t('feature_category_inventory_hint'),
      items: [
        {
          key: 'applications',
          checked: current.show_applications_nav,
          disabled: !current.advanced_view_enabled,
          label: t('show_applications_nav'),
          description: t('show_applications_nav_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_applications_nav: checked }),
        },
        {
          key: 'patches',
          checked: current.show_patches_nav,
          disabled: !current.advanced_view_enabled,
          label: t('show_patches_nav'),
          description: t('show_patches_nav_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_patches_nav: checked }),
        },
        ...OPTIONAL_FEATURES.map((name) => ({
          key: name,
          checked: current[name],
          disabled: !current.advanced_view_enabled,
          label: t(name),
          description: t(`${name}_hint`),
          onChange: (checked: boolean) => setSettings({ ...current, [name]: checked }),
        })),
        {
          key: 'services',
          checked: current.show_services_nav,
          disabled: !current.advanced_view_enabled,
          label: t('show_services_nav'),
          description: t('show_services_nav_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_services_nav: checked }),
        },
        {
          key: 'cmdb',
          checked: current.show_cmdb_integrations,
          disabled: !current.advanced_view_enabled,
          label: t('show_cmdb_integrations'),
          description: t('show_cmdb_integrations_hint'),
          onChange: (checked: boolean) => setSettings({ ...current, show_cmdb_integrations: checked }),
        },
      ],
    },
  ]

  return (
    <div className="space-y-6">
      <nav aria-label="Settings areas" className="rounded-xl border border-border bg-surface p-2">
        <div className="flex gap-1 overflow-x-auto">
        {visibleNavGroups.map((group) => (
          <button
            key={group.key}
            onClick={() => setActiveSection(group.sections[0])}
            aria-label={`Settings area: ${group.label}`}
            className={`px-3 py-2 rounded-lg text-sm font-medium whitespace-nowrap transition-colors ${activeNavGroup?.key === group.key ? 'bg-primary-dim text-primary' : 'text-text-muted hover:text-text-base hover:bg-surface2'}`}
          >
            {group.label}
          </button>
        ))}
        </div>
        {activeNavGroup && activeNavGroup.sections.length > 1 && (
          <div className="mt-2 flex gap-1 overflow-x-auto border-t border-border pt-2" aria-label={`${activeNavGroup.label} settings`}>
            {activeNavGroup.sections.map((sectionKey) => {
              const section = settingSections.find((candidate) => candidate.key === sectionKey)
              if (!section) return null
              return (
                <button
                  key={section.key}
                  onClick={() => setActiveSection(section.key)}
                  aria-label={`Settings section: ${section.label}`}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${activeSection === section.key ? 'bg-surface2 text-text-base shadow-sm' : 'text-text-subtle hover:bg-surface2 hover:text-text-muted'}`}
                >
                  {section.label}
                </button>
              )
            })}
          </div>
        )}
      </nav>

      {/* ── SYSTEM ────────────────────────────────────────────────────────── */}
      {activeSection === 'system' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('system')}
        </h2>
        <div className="space-y-4">
          <Card>
            <div className="flex items-center justify-between gap-4 mb-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">LanLens</h2>
                <p className="text-sm text-text-subtle">
                  {t('general_instance_settings')}
                </p>
              </div>
              <Button onClick={checkForUpdates} loading={checkingUpdate}>
                {t('check_updates_now')}
              </Button>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="block text-sm text-text-subtle mb-1">
                  {t('language')}
                </label>
                <select
                  className="input-field"
                  value={lang}
                  onChange={(e) => setLang(e.target.value as typeof lang)}
                >
                  <option value="en">English</option>
                  <option value="de">Deutsch</option>
                  <option value="it">Italiano</option>
                  <option value="zh">中文</option>
                </select>
              </div>

              <div>
                <label className="block text-sm text-text-subtle mb-1">Server URL</label>
                <Input
                  value={current.server_url}
                  onChange={(e) => setSettings({ ...current, server_url: e.target.value })}
                  placeholder="https://lanlens.example.com"
                />
              </div>
            </div>

            <div className="mt-4">
              <Button onClick={saveServerUrl} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>

          <Card>
            <div className="flex items-start justify-between gap-4 mb-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">{t('https_settings')}</h2>
                <p className="text-sm text-text-subtle">{t('https_settings_description')}</p>
              </div>
              <span className={`rounded-full px-2 py-1 text-xs ${current.https_configured ? 'bg-success/10 text-success' : 'bg-surface2 text-text-subtle'}`}>
                {current.https_configured ? t('certificate_configured') : t('certificate_missing')}
              </span>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.https_enabled}
                  onChange={(e) => setSettings({ ...current, https_enabled: e.target.checked })}
                />
                {t('enable_https')}
              </label>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.https_redirect_http}
                  onChange={(e) => setSettings({ ...current, https_redirect_http: e.target.checked })}
                />
                {t('redirect_http_to_https')}
              </label>

              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('https_port')}</label>
                <Input
                  type="number"
                  min="1"
                  max="65535"
                  value={String(current.https_port)}
                  onChange={(e) => setSettings({ ...current, https_port: Number(e.target.value) || 7765 })}
                />
                <p className="mt-1 text-xs text-text-subtle">{t('https_port_hint')}</p>
              </div>
            </div>

            <div className="mt-4 grid gap-4 md:grid-cols-3">
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('certificate_file')}</label>
                <input
                  className="block w-full text-sm text-text-muted file:mr-3 file:rounded-md file:border-0 file:bg-primary file:px-3 file:py-2 file:text-sm file:font-medium file:text-white"
                  type="file"
                  accept=".crt,.cer,.pem"
                  onChange={(e) => setHttpsCertificate(e.target.files?.[0] || null)}
                />
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('private_key_file')}</label>
                <input
                  className="block w-full text-sm text-text-muted file:mr-3 file:rounded-md file:border-0 file:bg-primary file:px-3 file:py-2 file:text-sm file:font-medium file:text-white"
                  type="file"
                  accept=".key,.pem"
                  onChange={(e) => setHttpsPrivateKey(e.target.files?.[0] || null)}
                />
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('ca_chain_file')}</label>
                <input
                  className="block w-full text-sm text-text-muted file:mr-3 file:rounded-md file:border-0 file:bg-surface2 file:px-3 file:py-2 file:text-sm file:font-medium file:text-text-base"
                  type="file"
                  accept=".crt,.cer,.pem"
                  onChange={(e) => setHttpsCaChain(e.target.files?.[0] || null)}
                />
              </div>
            </div>

            <p className="mt-3 text-xs text-text-subtle">{t('https_upload_hint')}</p>
            <div className="mt-4">
              <Button onClick={saveHttpsSettings} loading={saving}>{t('save_https_settings')}</Button>
            </div>
          </Card>

        </div>
      </div>
      )}

      {/* ── FEATURE VISIBILITY ───────────────────────────────────────────── */}
      {activeSection === 'features' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('feature_visibility_tab')}
        </h2>
        <div className="space-y-4">
          <Card className="border-primary/30 bg-primary-dim/20">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div><h2 className="text-lg font-semibold text-text-base">Homelab-first, enterprise when needed</h2><p className="mt-1 max-w-3xl text-sm text-text-subtle">Keep the navigation focused on discovery, devices, notifications and backups. Enable Advanced View only when you need automation, lifecycle controls, integrations, diagnostics or large-environment tooling.</p></div>
              <ToggleSwitch checked={current.advanced_view_enabled} label={t('advanced_view_enabled')} description="" onChange={(checked) => setSettings({
                ...current,
                advanced_view_enabled: checked,
                show_cmdb_integrations: checked ? current.show_cmdb_integrations : false,
                show_services_nav: checked ? current.show_services_nav : false,
                show_applications_nav: checked ? current.show_applications_nav : false,
                show_patches_nav: checked ? current.show_patches_nav : false,
                ...featureFlags(current, checked),
                show_vsphere: checked ? current.show_vsphere : false,
                show_dhcp_monitor_nav: checked ? current.show_dhcp_monitor_nav : false,
                show_network_topology_nav: checked ? current.show_network_topology_nav : false,
                show_plugin_api: checked ? current.show_plugin_api : false,
                show_passive_discovery: checked ? current.show_passive_discovery : false,
                show_mdns_discovery: checked ? current.show_mdns_discovery : false,
                show_ssdp_discovery: checked ? current.show_ssdp_discovery : false,
                show_tls_checks: checked ? current.show_tls_checks : false,
                show_ping_history: checked ? current.show_ping_history : false,
                show_debug_tools: checked ? current.show_debug_tools : false,
                show_custom_dashboards: checked ? current.show_custom_dashboards : false,
              })} />
            </div>
          </Card>
          <div><h2 className="text-lg font-semibold text-text-base mb-1">{t('feature_visibility_title')}</h2><p className="text-sm text-text-subtle">{t('feature_visibility_description')}</p></div>
          {featureGroups.map((group) => (
            <Card key={group.id}>
              <div className="mb-4">
                <h3 className="text-sm font-semibold text-text-base">{group.title}</h3>
                <p className="mt-1 text-xs text-text-subtle">{group.description}</p>
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                {group.items.filter((item) => item.key !== 'advanced').map((item) => (
                  <ToggleSwitch
                    key={item.key}
                    checked={item.checked}
                    disabled={'disabled' in item ? item.disabled : false}
                    label={item.label}
                    description={item.description}
                    onChange={item.onChange}
                  />
                ))}
              </div>
            </Card>
          ))}
          <div className="flex justify-end">
            <Button onClick={saveUi} loading={saving}>{t('save_changes')}</Button>
          </div>
        </div>
      </div>
      )}

      {activeSection === 'access' && savedAccess && (
        <AccessManagement
          userManagement={savedAccess.user_management_enabled}
          ldap={savedAccess.ldap_enabled}
          entra={savedAccess.entra_enabled}
        />
      )}

      {activeSection === 'api' && <ApiTokensCard onManageFeatures={() => setActiveSection('features')} />}

      {/* ── DEBUG ─────────────────────────────────────────────────────────── */}
      {activeSection === 'debug' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('debug_tab')}
        </h2>
        <div className="space-y-4">
          <div>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('debug_title')}</h2>
            <p className="text-sm text-text-subtle">{t('debug_description')}</p>
          </div>

          <Card>
            <div className="grid gap-3 lg:grid-cols-[180px_180px_minmax(220px,1fr)_auto] lg:items-end">
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('debug_topic')}</label>
                <select
                  className="w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base"
                  value={debugTopic}
                  onChange={(e) => setDebugTopic(e.target.value as 'all' | 'cmdb' | 'idoit' | 'vsphere')}
                >
                  <option value="cmdb">CMDB</option>
                  <option value="idoit">i-doit</option>
                  <option value="vsphere">VMware / vSphere</option>
                  <option value="all">{t('filter_all')}</option>
                </select>
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('debug_level')}</label>
                <select
                  className="w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base"
                  value={current.debug_log_level}
                  onChange={(e) => setSettings({ ...current, debug_log_level: e.target.value as AllSettings['debug_log_level'] })}
                >
                  <option value="error">Error</option>
                  <option value="warning">Warning</option>
                  <option value="info">Info</option>
                  <option value="debug">Debug</option>
                  <option value="trace">Trace</option>
                </select>
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('debug_search')}</label>
                <Input
                  value={debugQuery}
                  onChange={(e) => setDebugQuery(e.target.value)}
                  placeholder={t('debug_search_placeholder')}
                />
              </div>
              <div className="flex gap-2">
                <Button variant="outline" onClick={saveUi} loading={saving}>{t('save_changes')}</Button>
                <Button onClick={() => loadDebugLogs()} loading={debugLogsLoading}>{t('refresh')}</Button>
              </div>
            </div>
          </Card>

          <Card>
            {debugLogs.length === 0 ? (
              <p className="text-sm text-text-subtle">{t('debug_logs_empty')}</p>
            ) : (
              <div className="max-h-[620px] overflow-auto rounded-lg border border-border bg-background">
                <table className="min-w-full text-left text-xs">
                  <thead className="sticky top-0 bg-surface text-text-subtle">
                    <tr>
                      <SortTh sort={debugSort} sortKey="created_at" className="px-3 py-2 font-medium">{t('time')}</SortTh>
                      <SortTh sort={debugSort} sortKey="level" className="px-3 py-2 font-medium">{t('debug_level')}</SortTh>
                      <SortTh sort={debugSort} sortKey="source" className="px-3 py-2 font-medium">{t('debug_topic')}</SortTh>
                      <SortTh sort={debugSort} sortKey="device_name" className="px-3 py-2 font-medium">{t('col_device')}</SortTh>
                      <SortTh sort={debugSort} sortKey="message" className="px-3 py-2 font-medium">{t('message')}</SortTh>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {debugSort.apply(debugLogs).map((entry) => (
                      <tr key={entry.id} className="align-top">
                        <td className="whitespace-nowrap px-3 py-2 text-text-subtle">{formatDateTime(entry.created_at)}</td>
                        <td className="px-3 py-2">
                          <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${entry.level === 'error' ? 'bg-danger/15 text-danger' : entry.level === 'warning' ? 'bg-warning/15 text-warning' : 'bg-success/15 text-success'}`}>
                            {entry.level}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-text-subtle">{entry.source}</td>
                        <td className="px-3 py-2">
                          {entry.device_id ? (
                            <Link to={`/devices/${entry.device_id}`} className="font-medium text-primary hover:underline">
                              {entry.device_name || `Device #${entry.device_id}`}
                            </Link>
                          ) : (
                            <span className="text-text-subtle">{entry.device_name || '—'}</span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-text-muted">
                          <p>{entry.message || '—'}</p>
                          <p className="mt-1 text-[11px] text-text-subtle">
                            {entry.mode} · {entry.result}{entry.object_id ? ` · Object ${entry.object_id}` : ''}
                          </p>
                          <details className="mt-2">
                            <summary className="cursor-pointer text-[11px] font-medium text-primary hover:underline">{t('debug_details')}</summary>
                            <pre className="mt-2 max-w-3xl overflow-auto whitespace-pre-wrap break-words rounded bg-surface p-2 font-mono text-[11px] text-text-muted border border-border">
                              {JSON.stringify(entry.details || {}, null, 2)}
                            </pre>
                          </details>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      </div>
      )}

      {/* ── AUTOMATION ───────────────────────────────────────────────────── */}
      {activeSection === 'automation' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('automation_settings_tab')}
        </h2>
        <div className="space-y-4">
          <div>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('automation_settings_title')}</h2>
            <p className="text-sm text-text-subtle">{t('automation_settings_description')}</p>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-2">{t('scan_schedule_title')}</h2>
            <p className="text-sm text-text-subtle mb-4">{t('scan_schedule_description')}</p>
            <div className="max-w-sm">
              <label className="block text-sm text-text-subtle mb-1">{t('interval_minutes')}</label>
              <Input
                type="number"
                min="1"
                value={String(current.scan_interval_minutes)}
                onChange={(e) => setSettings({ ...current, scan_interval_minutes: Number(e.target.value) || 1 })}
              />
            </div>
            <div className="mt-4">
              <Button onClick={saveSchedule} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>

          <Card>
            <div className="flex flex-col gap-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">{t('ping_monitor_title')}</h2>
                <p className="text-sm text-text-subtle">{t('ping_monitor_description')}</p>
              </div>
              <ToggleSwitch
                checked={current.ping_monitor_enabled}
                label={t('ping_monitor_background')}
                description={t('ping_monitor_background_hint')}
                onChange={(checked) => setSettings({ ...current, ping_monitor_enabled: checked })}
              />
              <div className="max-w-sm">
                <label className="block text-sm text-text-subtle mb-1">{t('ping_monitor_interval')}</label>
                <Input
                  type="number"
                  min="1"
                  value={String(current.ping_monitor_interval_minutes)}
                  onChange={(e) => setSettings({ ...current, ping_monitor_interval_minutes: Number(e.target.value) || 5 })}
                />
              </div>
              <div>
                <Button onClick={savePingMonitorSchedule} loading={saving}>{t('ping_monitor_save')}</Button>
              </div>
            </div>
          </Card>
          </div>

        </div>
      </div>
      )}

      {/* ── LIFECYCLE ────────────────────────────────────────────────────── */}
      {activeSection === 'lifecycle' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('lifecycle_settings_tab')}
        </h2>
        <div className="space-y-4">
          <div>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('lifecycle_settings_title')}</h2>
            <p className="text-sm text-text-subtle">{t('lifecycle_settings_description')}</p>
          </div>

          <Card>
            <div className="flex flex-col gap-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">{t('device_retention_title')}</h2>
                <p className="text-sm text-text-subtle">{t('device_retention_description')}</p>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <label className="block text-sm text-text-subtle mb-1">{t('device_archive_after_days')}</label>
                  <Input
                    type="number"
                    min="0"
                    max="3650"
                    value={String(current.device_archive_after_days)}
                    onChange={(e) => setSettings({ ...current, device_archive_after_days: Math.max(0, Number(e.target.value) || 0) })}
                  />
                  <p className="mt-1 text-xs text-text-subtle">{t('device_retention_zero_disabled')}</p>
                </div>
                <div>
                  <label className="block text-sm text-text-subtle mb-1">{t('device_delete_archived_after_days')}</label>
                  <Input
                    type="number"
                    min="0"
                    max="3650"
                    value={String(current.device_delete_archived_after_days)}
                    onChange={(e) => setSettings({ ...current, device_delete_archived_after_days: Math.max(0, Number(e.target.value) || 0) })}
                  />
                  <p className="mt-1 text-xs text-text-subtle">{t('device_delete_archived_after_days_hint')}</p>
                </div>
              </div>
              <div>
                <Button onClick={saveDeviceRetention} loading={saving}>{t('device_retention_save')}</Button>
              </div>
            </div>
          </Card>
        </div>
      </div>
      )}

      {/* ── DATABASE ──────────────────────────────────────────────────────── */}
      {activeSection === 'database' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('database')}
        </h2>
        <div className="space-y-4">
          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-1">
              {t('database_connection')}
            </h2>
            {databaseInfo && (
              <p className="text-sm text-text-base mb-3" data-testid="database-type">
                {t('database_in_use', { type: `${databaseInfo.type} ${databaseInfo.version}`.trim() })}
              </p>
            )}
            <p className="text-sm text-text-subtle mb-3">
              {t('sqlite_default_description')}
            </p>
            <div className="bg-surface2 rounded-lg border border-border p-3 space-y-2 text-xs font-mono">
              <p className="text-text-subtle"># docker-compose.yml environment:</p>
              <p className="text-success">DATABASE_URL=postgresql://user:password@postgres:5432/lanlens</p>
              <p className="text-success">DATABASE_URL=mariadb://user:password@mariadb:3306/lanlens</p>
            </div>
            <p className="text-xs text-text-subtle mt-3">
              {t('database_move_hint')}
            </p>
          </Card>
        </div>
      </div>
      )}

      {/* ── NETWORK DISCOVERY ─────────────────────────────────────────────── */}
      {activeSection === 'network' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('network_discovery')}
        </h2>
        <div className="space-y-4">
          <DnsNamesSettingsCard />
          <div>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('discovery_category_ranges')}</h2>
            <p className="text-sm text-text-subtle">{t('discovery_category_ranges_hint')}</p>
          </div>
          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-2">{t('dhcp_range_title')}</h2>
            <p className="text-sm text-text-subtle mb-4">
              {t('dhcp_tagging_description')}
            </p>
            <div className="space-y-3">
              {current.dhcp_ranges.map((range, index) => (
                <div key={index} className="rounded-lg border border-border bg-surface2 p-3">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="text-sm font-medium text-text-base">
                      {t('dhcp_range_number').replace('{number}', String(index + 1))}
                    </span>
                    {current.dhcp_ranges.length > 1 && (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setSettings({
                          ...current,
                          dhcp_ranges: current.dhcp_ranges.filter((_, itemIndex) => itemIndex !== index),
                        })}
                      >
                        {t('remove')}
                      </Button>
                    )}
                  </div>
                  <div className="grid gap-3 md:grid-cols-2">
                    <div>
                      <label className="block text-sm text-text-subtle mb-1">{t('dhcp_start_label')}</label>
                      <Input
                        value={range.start}
                        onChange={(e) => setSettings({
                          ...current,
                          dhcp_ranges: current.dhcp_ranges.map((item, itemIndex) => (
                            itemIndex === index ? { ...item, start: e.target.value } : item
                          )),
                        })}
                      />
                    </div>
                    <div>
                      <label className="block text-sm text-text-subtle mb-1">{t('dhcp_end_label')}</label>
                      <Input
                        value={range.end}
                        onChange={(e) => setSettings({
                          ...current,
                          dhcp_ranges: current.dhcp_ranges.map((item, itemIndex) => (
                            itemIndex === index ? { ...item, end: e.target.value } : item
                          )),
                        })}
                      />
                    </div>
                  </div>
                </div>
              ))}
              <div>
                <Button
                  variant="outline"
                  onClick={() => setSettings({
                    ...current,
                    dhcp_ranges: [...current.dhcp_ranges, { start: '', end: '' }],
                  })}
                >
                  {t('add_dhcp_range')}
                </Button>
              </div>
            </div>
            <div className="mt-4">
              <Button onClick={saveDhcp} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>

          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-2">{t('scan_range_title')}</h2>
            <p className="text-sm text-text-subtle mb-4">
              {t('arp_scan_description')}
            </p>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('scan_start_label')}</label>
                <Input value={current.scan_start} onChange={(e) => setSettings({ ...current, scan_start: e.target.value })} />
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('scan_end_label')}</label>
                <Input value={current.scan_end} onChange={(e) => setSettings({ ...current, scan_end: e.target.value })} />
              </div>
            </div>
            <div className="mt-4">
              <label className="block text-sm text-text-subtle mb-1">{t('additional_scan_targets_label')}</label>
              <textarea
                className="w-full min-h-24 rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base focus:outline-none focus:ring-2 focus:ring-primary/40"
                value={current.scan_additional_targets || ''}
                onChange={(e) => setSettings({ ...current, scan_additional_targets: e.target.value })}
                placeholder="192.168.10.0/24\n10.10.0.0/24"
              />
              <p className="mt-2 text-xs text-text-subtle">{t('additional_scan_targets_hint')}</p>
            </div>
            <div className="mt-4">
              <Button onClick={saveScanRange} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>

          <div className="pt-2">
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('discovery_category_multicast')}</h2>
            <p className="text-sm text-text-subtle">{t('discovery_category_multicast_hint')}</p>
          </div>

          {current.advanced_view_enabled && current.show_plugin_api && current.show_passive_discovery && (
          <Card>
            <div className="flex flex-col gap-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold text-text-base">{t('multicast_discovery_capture')}</h2>
                  <p className="text-sm text-text-subtle">
                    {t('multicast_discovery_capture_hint')}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" onClick={runPassiveDiscoveryDiagnostics} loading={passiveDiagnosticLoading}>
                    {t('multicast_discovery_diagnostics_10s')}
                  </Button>
                  <Button variant="outline" onClick={startPassiveDiscoveryCapture} loading={passiveCaptureLoading}>
                    {t('multicast_discovery_capture_seconds', { seconds: passiveDiscoveryCaptureSeconds })}
                  </Button>
                </div>
              </div>
              <div className="rounded-lg border border-border bg-surface2/35 p-3">
                <div className="mb-3">
                  <h3 className="text-sm font-semibold text-text-base">{t('multicast_discovery_background_title')}</h3>
                  <p className="mt-1 text-xs text-text-subtle">{t('multicast_discovery_background_description')}</p>
                </div>
                <div className="grid gap-4 lg:grid-cols-[1fr_1fr_auto] lg:items-end">
                  <ToggleSwitch
                    checked={current.passive_discovery_background_enabled}
                    label={t('multicast_discovery_background')}
                    description={t('multicast_discovery_background_hint')}
                    onChange={(checked) => setSettings({ ...current, passive_discovery_background_enabled: checked })}
                  />
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block text-sm text-text-subtle mb-1">{t('multicast_discovery_interval')}</label>
                      <Input
                        type="number"
                        min="1"
                        max="1440"
                        aria-label={t('multicast_discovery_interval')}
                        value={String(current.passive_discovery_interval_minutes)}
                        onChange={(e) => setSettings({ ...current, passive_discovery_interval_minutes: Number(e.target.value) || 15 })}
                      />
                    </div>
                    <div>
                      <label className="block text-sm text-text-subtle mb-1">{t('multicast_discovery_duration')}</label>
                      <Input
                        type="number"
                        min="3"
                        max="120"
                        aria-label={t('multicast_discovery_duration')}
                        value={String(current.passive_discovery_capture_seconds)}
                        onChange={(e) => setSettings({ ...current, passive_discovery_capture_seconds: Number(e.target.value) || 30 })}
                      />
                    </div>
                  </div>
                  <Button onClick={savePassiveDiscoverySchedule} loading={saving}>{t('multicast_discovery_save_background')}</Button>
                </div>
                <p className="mt-3 text-xs text-text-subtle">{t('multicast_discovery_schedule_hint')}</p>
              </div>
              {passiveCaptureReport && (
                <div className="rounded-lg border border-border bg-surface2/35 p-3 text-xs text-text-subtle">
                  <div className="mb-2 font-medium text-text-muted">{t('multicast_discovery_last_diagnostic')}</div>
                  <div className="grid gap-2 md:grid-cols-3">
                    <div>{t('multicast_discovery_packets_seen')}: <span className="text-text-base">{passiveCaptureReport.packets_seen}</span></div>
                    <div>{t('multicast_discovery_packets_parsed')}: <span className="text-text-base">{passiveCaptureReport.packets_parsed}</span></div>
                    <div>{t('multicast_discovery_observations_stored')}: <span className="text-text-base">{passiveCaptureReport.observations_stored}</span></div>
                    <div>{t('multicast_discovery_observations_linked')}: <span className="text-text-base">{passiveCaptureReport.observations_linked}</span></div>
                    <div>{t('multicast_discovery_duplicates')}: <span className="text-text-base">{passiveCaptureReport.duplicates_skipped}</span></div>
                    <div>{t('multicast_discovery_protocols')}: <span className="text-text-base">{passiveCaptureReport.protocols.join(', ')}</span></div>
                    <div>{t('multicast_discovery_filter')}: <span className="text-text-base">{passiveCaptureReport.filter || '-'}</span></div>
                  </div>
                  {passiveCaptureReport.errors.length > 0 && (
                    <div className="mt-2 text-danger">{passiveCaptureReport.errors.join(' · ')}</div>
                  )}
                </div>
              )}
              {passiveHaGroups.length > 0 && (
                <div className="rounded-lg border border-border bg-surface2/35 p-3">
                  <div className="mb-3 text-sm font-medium text-text-base">{t('passive_ha_groups')}</div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="border-b border-border text-text-subtle uppercase tracking-wider">
                          <SortTh sort={haSort} sortKey="protocol" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_protocol')}</SortTh>
                          <SortTh sort={haSort} sortKey="group" className="py-2 pr-3 text-left font-medium">{t('passive_ha_group')}</SortTh>
                          <SortTh sort={haSort} sortKey="active" className="py-2 pr-3 text-left font-medium">{t('passive_ha_active')}</SortTh>
                          <SortTh sort={haSort} sortKey="member_count" className="py-2 pr-3 text-left font-medium">{t('passive_ha_members')}</SortTh>
                          <SortTh sort={haSort} sortKey="observed_at" className="py-2 text-left font-medium">{t('last_seen')}</SortTh>
                        </tr>
                      </thead>
                      <tbody>
                        {haSort.apply(passiveHaGroups.slice(0, 8), {
                          group: (row) => row.virtual_ip || row.destination_ip || row.group_key,
                          active: (row) => row.active_device_label || row.members[0]?.source_ip || row.members[0]?.source_mac,
                        }).map((row) => (
                          <tr key={row.group_key} className="border-b border-border last:border-0">
                            <td className="py-2 pr-3 font-mono text-text-muted">{row.protocol.toUpperCase()}</td>
                            <td className="py-2 pr-3 text-text-subtle">{row.virtual_ip || row.destination_ip || row.group_key}</td>
                            <td className="py-2 pr-3 text-text-subtle">
                              {row.active_device_id ? (
                                <Link className="text-accent hover:underline" to={`/devices/${row.active_device_id}`}>
                                  {row.active_device_label || `Device #${row.active_device_id}`}
                                </Link>
                              ) : (row.members[0]?.source_ip || row.members[0]?.source_mac || '-')}
                            </td>
                            <td className="py-2 pr-3 text-text-subtle">{row.member_count}</td>
                            <td className="py-2 text-text-subtle">{formatDateTime(row.observed_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
              {passiveObservations.length > 0 && (
                <div className="rounded-lg border border-border bg-surface2/35 p-3">
                  <div className="mb-3 flex items-center justify-between gap-3">
                    <div className="text-sm font-medium text-text-base">{t('multicast_discovery_recent_observations')}</div>
                    <button
                      type="button"
                      className="text-xs text-accent hover:underline"
                      onClick={() => loadPassiveObservations().catch(() => {})}
                    >
                      {t('refresh')}
                    </button>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="border-b border-border text-text-subtle uppercase tracking-wider">
                          <SortTh sort={observationSort} sortKey="protocol" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_protocol')}</SortTh>
                          <SortTh sort={observationSort} sortKey="source" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_source')}</SortTh>
                          <SortTh sort={observationSort} sortKey="service" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_service')}</SortTh>
                          <SortTh sort={observationSort} sortKey="linked_device_label" className="py-2 pr-3 text-left font-medium">{t('multicast_discovery_linked_device')}</SortTh>
                          <SortTh sort={observationSort} sortKey="observed_at" className="py-2 text-left font-medium">{t('last_seen')}</SortTh>
                        </tr>
                      </thead>
                      <tbody>
                        {observationSort.apply(passiveObservations.slice(0, 12), {
                          source: (row) => row.source_ip || row.source_mac, service: (row) => row.service_name || row.service_type || row.summary,
                        }).map((row) => (
                          <tr key={row.id} className="border-b border-border last:border-0">
                            <td className="py-2 pr-3 font-mono text-text-muted">{row.protocol}</td>
                            <td className="py-2 pr-3 font-mono text-text-subtle">{row.source_ip || row.source_mac || '-'}</td>
                            <td className="py-2 pr-3 text-text-subtle">{row.service_name || row.service_type || row.summary || '-'}</td>
                            <td className="py-2 pr-3 text-text-subtle">
                              {row.linked_device_id ? (
                                <Link className="text-accent hover:underline" to={`/devices/${row.linked_device_id}`}>
                                  {row.linked_device_label || `Device #${row.linked_device_id}`}
                                </Link>
                              ) : (
                                <span>{t('multicast_discovery_unlinked')}</span>
                              )}
                            </td>
                            <td className="py-2 text-text-subtle">{formatDateTime(row.observed_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
              <div className="grid gap-2 text-xs text-text-subtle md:grid-cols-3">
                <div className="rounded-lg border border-border bg-surface2/40 p-3">{t('multicast_discovery_mdns_hint')}</div>
                <div className="rounded-lg border border-border bg-surface2/40 p-3">{t('multicast_discovery_ssdp_hint')}</div>
                <div className="rounded-lg border border-border bg-surface2/40 p-3">{t('multicast_discovery_control_hint')}</div>
              </div>
            </div>
          </Card>
          )}

          <div className="pt-2">
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('discovery_category_remote')}</h2>
            <p className="text-sm text-text-subtle">{t('discovery_category_remote_hint')}</p>
          </div>

          {current.advanced_view_enabled && (
          <Card>
            <div className="flex items-start justify-between gap-4 mb-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base mb-1">{t('scan_nodes_title')}</h2>
                <p className="text-sm text-text-subtle">{t('scan_nodes_description')}</p>
              </div>
              <Button variant="outline" onClick={loadScanNodes} loading={scanNodesLoading}>{t('refresh')}</Button>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <Input placeholder={t('scan_node_name_placeholder')} value={scanNodeName} onChange={(e) => setScanNodeName(e.target.value)} />
              <Input placeholder={t('scan_node_site_placeholder')} value={scanNodeSite} onChange={(e) => setScanNodeSite(e.target.value)} />
              <Input placeholder={t('scan_node_segment_placeholder')} value={scanNodeSegment} onChange={(e) => setScanNodeSegment(e.target.value)} />
            </div>
            <div className="mt-3">
              <Button onClick={createScanNode} loading={scanNodesLoading}>{t('scan_node_generate_command')}</Button>
            </div>

            {scanNodeProvisioning && (
              <div className="mt-4 rounded-lg border border-primary/30 bg-primary-dim/20 p-3">
                <div className="flex items-center justify-between gap-3 mb-2">
                  <p className="text-sm font-medium text-text-base">{t('scan_node_install_command', { name: scanNodeProvisioning.name })}</p>
                  <Button size="sm" variant="outline" onClick={copyScanNodeCommand}>{t('scan_node_copy')}</Button>
                </div>
                <pre className="overflow-auto whitespace-pre-wrap break-all rounded bg-background p-3 text-xs text-text-muted">{scanNodeProvisioning.install_command}</pre>
                <p className="mt-2 text-xs text-text-subtle">{t('scan_node_token_notice')}</p>
              </div>
            )}

            <div className="mt-4 overflow-auto rounded-lg border border-border">
              <table className="min-w-full text-left text-xs">
                <thead className="bg-surface2 text-text-subtle">
                  <tr>
                    <SortTh sort={nodeSort} sortKey="name" className="px-3 py-2 font-medium">{t('name')}</SortTh>
                    <SortTh sort={nodeSort} sortKey="site" className="px-3 py-2 font-medium">{t('location')}</SortTh>
                    <SortTh sort={nodeSort} sortKey="segment_label" className="px-3 py-2 font-medium">{t('segment')}</SortTh>
                    <SortTh sort={nodeSort} sortKey="status" className="px-3 py-2 font-medium">{t('status')}</SortTh>
                    <SortTh sort={nodeSort} sortKey="last_seen" className="px-3 py-2 font-medium">{t('last_seen')}</SortTh>
                    <th className="px-3 py-2 font-medium">{t('actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {scanNodes.length === 0 ? (
                    <tr><td className="px-3 py-3 text-text-subtle" colSpan={6}>{t('scan_node_none')}</td></tr>
                  ) : nodeSort.apply(scanNodes).map((node) => (
                    <tr key={node.id}>
                      <td className="px-3 py-2 font-medium text-text-base">{node.name}</td>
                      <td className="px-3 py-2 text-text-muted">{node.site || '—'}</td>
                      <td className="px-3 py-2 text-text-muted">{node.segment_label || '—'}</td>
                      <td className="px-3 py-2 text-text-muted">{node.status}</td>
                      <td className="px-3 py-2 text-text-muted">{node.last_seen ? formatDateTime(node.last_seen) : '—'}</td>
                      <td className="px-3 py-2">
                        <div className="flex gap-2">
                          <Button size="sm" variant="outline" onClick={() => rotateScanNodeToken(node.id)}>{t('scan_node_token')}</Button>
                          <Button size="sm" variant="danger" onClick={() => deleteScanNode(node.id)}>{t('delete')}</Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          )}

          {current.advanced_view_enabled && (
          <Card>
            <div className="flex items-start justify-between gap-4 mb-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">{t('snmp_topology_title')}</h2>
                <p className="text-sm text-text-subtle">{t('snmp_topology_description')}</p>
              </div>
              <Button variant="outline" onClick={loadSnmp} loading={snmpLoading}>{t('refresh')}</Button>
            </div>

            <div className="mb-4 rounded-lg border border-border bg-surface2/40 p-3">
              <div className="grid gap-4 md:grid-cols-[1fr_12rem_auto] md:items-end">
                <ToggleSwitch
                  checked={current.snmp_poll_enabled}
                  label={t('snmp_poll_background')}
                  description={t('snmp_poll_background_hint')}
                  onChange={(checked) => setSettings({ ...current, snmp_poll_enabled: checked })}
                />
                <div>
                  <label className="block text-sm text-text-subtle mb-1">{t('snmp_poll_interval')}</label>
                  <Input
                    type="number"
                    min="1"
                    max="1440"
                    aria-label={t('snmp_poll_interval')}
                    value={String(current.snmp_poll_interval_minutes)}
                    onChange={(e) => setSettings({ ...current, snmp_poll_interval_minutes: Number(e.target.value) || 60 })}
                  />
                </div>
                <Button onClick={saveSnmpPollSettings} loading={saving}>{t('save_changes')}</Button>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-4">
              <Input placeholder={t('snmp_profile_name')} value={snmpProfileName} onChange={(e) => setSnmpProfileName(e.target.value)} />
              <select className="input-field" value={snmpVersion} onChange={(e) => setSnmpVersion(e.target.value as SnmpProfileCreate['version'])}>
                <option value="1">{t('snmp_version_1')}</option>
                <option value="2c">{t('snmp_version_2c')}</option>
                <option value="3">{t('snmp_version_3')}</option>
              </select>
              {snmpVersion === '3' ? (
                <>
                  <Input placeholder={t('snmp_username')} value={snmpUsername} onChange={(e) => setSnmpUsername(e.target.value)} />
                  <select className="input-field" value={snmpSecurityLevel} onChange={(e) => setSnmpSecurityLevel(e.target.value as SnmpProfileCreate['security_level'])}>
                    <option value="noAuthNoPriv">{t('snmp_security_noauth')}</option>
                    <option value="authNoPriv">{t('snmp_security_auth')}</option>
                    <option value="authPriv">{t('snmp_security_authpriv')}</option>
                  </select>
                  {snmpSecurityLevel !== 'noAuthNoPriv' && (
                    <>
                      <select className="input-field" value={snmpAuthProtocol} onChange={(e) => setSnmpAuthProtocol(e.target.value as SnmpProfileCreate['auth_protocol'])}>
                        <option value="SHA">{t('snmp_auth_sha')}</option>
                        <option value="MD5">{t('snmp_auth_md5')}</option>
                      </select>
                      <Input placeholder={t('snmp_auth_password')} type="password" value={snmpAuthPassword} onChange={(e) => setSnmpAuthPassword(e.target.value)} />
                    </>
                  )}
                  {snmpSecurityLevel === 'authPriv' && (
                    <>
                      <select className="input-field" value={snmpPrivacyProtocol} onChange={(e) => setSnmpPrivacyProtocol(e.target.value as SnmpProfileCreate['privacy_protocol'])}>
                        <option value="AES">{t('snmp_privacy_aes')}</option>
                        <option value="DES">{t('snmp_privacy_des')}</option>
                      </select>
                      <Input placeholder={t('snmp_privacy_password')} type="password" value={snmpPrivacyPassword} onChange={(e) => setSnmpPrivacyPassword(e.target.value)} />
                    </>
                  )}
                </>
              ) : (
                <Input placeholder={t('snmp_community')} type="password" value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} />
              )}
              <Button onClick={createSnmpProfile} loading={snmpLoading}>{t('snmp_add_profile')}</Button>
            </div>

            <div className="mt-4 overflow-auto rounded-lg border border-border">
              <table className="min-w-full text-left text-xs">
                <thead className="bg-surface2 text-text-subtle">
                  <tr>
                    <SortTh sort={profileSort} sortKey="name" className="px-3 py-2 font-medium">{t('snmp_profile_name')}</SortTh>
                    <SortTh sort={profileSort} sortKey="version" className="px-3 py-2 font-medium">{t('profile')}</SortTh>
                    <SortTh sort={profileSort} sortKey="port" className="px-3 py-2 font-medium">{t('port')}</SortTh>
                    <th className="px-3 py-2 font-medium">{t('actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {snmpProfiles.length === 0 ? (
                    <tr><td className="px-3 py-3 text-text-subtle" colSpan={4}>{t('snmp_no_profiles')}</td></tr>
                  ) : profileSort.apply(snmpProfiles).map((profile) => (
                    <tr key={profile.id}>
                      <td className="px-3 py-2 font-medium text-text-base">{profile.name}</td>
                      <td className="px-3 py-2 text-text-muted">
                        {profile.version === '3' ? t('snmp_version_3') : profile.version === '1' ? t('snmp_version_1') : t('snmp_version_2c')}
                      </td>
                      <td className="px-3 py-2 text-text-muted">{profile.port}</td>
                      <td className="px-3 py-2">
                        <Button size="sm" variant="danger" onClick={() => deleteSnmpProfile(profile)} disabled={snmpLoading}>
                          {t('delete')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="mt-4 grid gap-3 md:grid-cols-4">
              <Input placeholder={t('snmp_switch_name')} value={snmpSwitchName} onChange={(e) => setSnmpSwitchName(e.target.value)} />
              <Input placeholder={t('snmp_switch_host')} value={snmpSwitchHost} onChange={(e) => setSnmpSwitchHost(e.target.value)} />
              <select className="input-field" value={snmpProfileId} onChange={(e) => setSnmpProfileId(e.target.value)}>
                <option value="">{t('snmp_select_profile')}</option>
                {snmpProfiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>{profile.name}</option>
                ))}
              </select>
              <Button onClick={createSnmpSwitch} loading={snmpLoading}>{t('snmp_add_switch')}</Button>
            </div>

            <div className="mt-4 overflow-auto rounded-lg border border-border">
              <table className="min-w-full text-left text-xs">
                <thead className="bg-surface2 text-text-subtle">
                  <tr>
                    <SortTh sort={switchSort} sortKey="name" className="px-3 py-2 font-medium">{t('name')}</SortTh>
                    <SortTh sort={switchSort} sortKey="host" className="px-3 py-2 font-medium">{t('snmp_host')}</SortTh>
                    <SortTh sort={switchSort} sortKey="sys_name" className="px-3 py-2 font-medium">{t('snmp_sys_name')}</SortTh>
                    <SortTh sort={switchSort} sortKey="profile" className="px-3 py-2 font-medium">{t('profile')}</SortTh>
                    <SortTh sort={switchSort} sortKey="vendor" className="px-3 py-2 font-medium">{t('vendor')}</SortTh>
                    <SortTh sort={switchSort} sortKey="interface_count" className="px-3 py-2 font-medium">{t('interfaces')}</SortTh>
                    <SortTh sort={switchSort} sortKey="mac_count" className="px-3 py-2 font-medium">{t('snmp_macs')}</SortTh>
                    <SortTh sort={switchSort} sortKey="last_poll_at" className="px-3 py-2 font-medium">{t('last_seen')}</SortTh>
                    <th className="px-3 py-2 font-medium min-w-[15rem]">{t('actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {snmpSwitches.length === 0 ? (
                    <tr><td className="px-3 py-3 text-text-subtle" colSpan={9}>{t('snmp_no_switches')}</td></tr>
                  ) : switchSort.apply(snmpSwitches, { profile: (item) => snmpProfiles.find((profile) => profile.id === item.profile_id)?.name }).map((item) => {
                    const isEditing = editingSnmpSwitchId === item.id
                    const assignedProfile = snmpProfiles.find((profile) => profile.id === item.profile_id)
                    return (
                    <tr key={item.id}>
                      <td className="px-3 py-2 font-medium text-text-base">
                        {isEditing ? (
                          <Input
                            aria-label={t('snmp_switch_name')}
                            value={editingSnmpSwitchName}
                            onChange={(e) => setEditingSnmpSwitchName(e.target.value)}
                          />
                        ) : (
                          <>
                            <div>{item.name}</div>
                            {item.last_error && (
                              <div className="mt-1 max-w-xs truncate rounded-md border border-danger/30 bg-danger/10 px-2 py-1 text-[11px] font-normal text-danger" title={item.last_error}>
                                {item.last_error.split('\n')[0]}
                              </div>
                            )}
                          </>
                        )}
                      </td>
                      <td className="px-3 py-2 text-text-muted">
                        {isEditing ? (
                          <Input
                            aria-label={t('snmp_switch_host')}
                            value={editingSnmpSwitchHost}
                            onChange={(e) => setEditingSnmpSwitchHost(e.target.value)}
                          />
                        ) : item.host}
                      </td>
                      <td className="px-3 py-2 text-text-muted">{item.sys_name || '—'}</td>
                      <td className="px-3 py-2 text-text-muted">
                        {isEditing ? (
                          <select
                            aria-label={t('snmp_select_profile')}
                            className="input-field min-w-[10rem]"
                            value={editingSnmpSwitchProfileId}
                            onChange={(e) => setEditingSnmpSwitchProfileId(e.target.value)}
                          >
                            <option value="">{t('snmp_select_profile')}</option>
                            {snmpProfiles.map((profile) => (
                              <option key={profile.id} value={profile.id}>{profile.name}</option>
                            ))}
                          </select>
                        ) : (assignedProfile?.name || '—')}
                      </td>
                      <td className="px-3 py-2 text-text-muted">
                        {isEditing ? '—' : (
                          <>
                            <div>{item.vendor || '—'}</div>
                            {item.vendor_notes && <div className="mt-1 max-w-xs text-[11px] text-text-subtle">{item.vendor_notes}</div>}
                          </>
                        )}
                      </td>
                      <td className="px-3 py-2 text-text-muted">{item.interface_count}</td>
                      <td className="px-3 py-2 text-text-muted">{item.mac_count}</td>
                      <td className="px-3 py-2 text-text-muted">{item.last_poll_at ? formatDateTime(item.last_poll_at) : '—'}</td>
                      <td className="px-3 py-2 min-w-[15rem]">
                        <div className="flex flex-wrap items-center gap-2">
                          {isEditing ? (
                            <>
                              <CompactToggle
                                checked={editingSnmpSwitchEnabled}
                                disabled={snmpLoading}
                                onChange={setEditingSnmpSwitchEnabled}
                                label={editingSnmpSwitchEnabled ? t('enabled') : t('disabled')}
                              />
                              <Button size="sm" onClick={() => saveSnmpSwitch(item)} disabled={snmpLoading}>{t('save')}</Button>
                              <Button size="sm" variant="outline" onClick={cancelEditingSnmpSwitch} disabled={snmpLoading}>{t('cancel')}</Button>
                            </>
                          ) : (
                            <>
                              <Button size="sm" variant="outline" onClick={() => startEditingSnmpSwitch(item)} disabled={snmpLoading}>{t('edit')}</Button>
                              <Button size="sm" variant="outline" onClick={() => pollSnmpSwitch(item.id)} disabled={snmpLoading || !item.enabled}>{t('poll_now')}</Button>
                              <Button size="sm" variant="outline" onClick={() => pollSnmpCustomQueries(item.id)} disabled={snmpLoading || !item.enabled}>{t('snmp_custom_poll_now')}</Button>
                              {(item.last_diagnostics || item.last_error) && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => setSnmpDiagnosticsSelection({
                                    title: item.name,
                                    diagnostics: item.last_diagnostics || item.last_error || '',
                                    isError: Boolean(item.last_error),
                                  })}
                                  disabled={snmpLoading}
                                >
                                  {t('details')}
                                </Button>
                              )}
                              <Button size="sm" variant="danger" onClick={() => deleteSnmpSwitch(item)} disabled={snmpLoading}>{t('delete')}</Button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  )})}
                </tbody>
              </table>
            </div>

            <div className="mt-5 rounded-lg border border-border bg-surface2/40 p-4">
              <div className="mb-3">
                <h3 className="text-sm font-semibold text-text-base">{t('snmp_custom_queries_title')}</h3>
                <p className="text-xs text-text-subtle">{t('snmp_custom_queries_hint')}</p>
              </div>
              <div className="grid gap-3 md:grid-cols-[1fr_9rem_1fr_8rem_8rem_auto]">
                <Input placeholder={t('snmp_custom_query_name')} value={snmpCustomQueryName} onChange={(e) => setSnmpCustomQueryName(e.target.value)} />
                <Input placeholder={t('snmp_custom_query_tag')} value={snmpCustomQueryTag} onChange={(e) => setSnmpCustomQueryTag(e.target.value)} />
                <Input placeholder={t('snmp_custom_query_oid')} value={snmpCustomQueryOid} onChange={(e) => setSnmpCustomQueryOid(e.target.value)} />
                <select className="input-field" value={snmpCustomQueryType} onChange={(e) => setSnmpCustomQueryType(e.target.value as SnmpCustomQueryCreate['query_type'])}>
                  <option value="scalar">{t('snmp_custom_query_scalar')}</option>
                  <option value="table">{t('snmp_custom_query_table')}</option>
                </select>
                <select className="input-field" value={snmpCustomValueType} onChange={(e) => setSnmpCustomValueType(e.target.value as SnmpCustomQueryCreate['value_type'])}>
                  <option value="text">{t('snmp_custom_value_text')}</option>
                  <option value="integer">{t('snmp_custom_value_integer')}</option>
                  <option value="counter">{t('snmp_custom_value_counter')}</option>
                  <option value="gauge">{t('snmp_custom_value_gauge')}</option>
                  <option value="numeric">{t('snmp_custom_value_numeric')}</option>
                </select>
                <Button onClick={createSnmpCustomQuery} loading={snmpLoading}>{t('add')}</Button>
              </div>
              <div className="mt-4 overflow-auto rounded-lg border border-border">
                <table className="min-w-full text-left text-xs">
                  <thead className="bg-surface2 text-text-subtle">
                    <tr>
                      <SortTh sort={querySort} sortKey="name" className="px-3 py-2 font-medium">{t('name')}</SortTh>
                      <SortTh sort={querySort} sortKey="target_tag" className="px-3 py-2 font-medium">{t('snmp_custom_query_tag')}</SortTh>
                      <SortTh sort={querySort} sortKey="oid" className="px-3 py-2 font-medium">{t('snmp_custom_query_oid')}</SortTh>
                      <SortTh sort={querySort} sortKey="type" className="px-3 py-2 font-medium">{t('type')}</SortTh>
                      <th className="px-3 py-2 font-medium">{t('actions')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {snmpCustomQueries.length === 0 ? (
                      <tr><td className="px-3 py-3 text-text-subtle" colSpan={5}>{t('snmp_no_custom_queries')}</td></tr>
                    ) : querySort.apply(snmpCustomQueries, { type: (query) => `${query.query_type} / ${query.value_type}` }).map((query) => (
                      <tr key={query.id}>
                        <td className="px-3 py-2 font-medium text-text-base">{query.name}</td>
                        <td className="px-3 py-2 text-text-muted">{query.target_tag || '*'}</td>
                        <td className="px-3 py-2 font-mono text-text-muted">{query.oid}</td>
                        <td className="px-3 py-2 text-text-muted">{query.query_type} / {query.value_type}</td>
                        <td className="px-3 py-2">
                          <Button size="sm" variant="danger" onClick={() => deleteSnmpCustomQuery(query)} disabled={snmpLoading}>{t('delete')}</Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-4 overflow-auto rounded-lg border border-border">
                <table className="min-w-full text-left text-xs">
                  <thead className="bg-surface2 text-text-subtle">
                    <tr>
                      <SortTh sort={resultSort} sortKey="query_name" className="px-3 py-2 font-medium">{t('snmp_custom_query_name')}</SortTh>
                      <SortTh sort={resultSort} sortKey="switch" className="px-3 py-2 font-medium">{t('snmp_switch')}</SortTh>
                      <SortTh sort={resultSort} sortKey="oid" className="px-3 py-2 font-medium">{t('snmp_custom_query_oid')}</SortTh>
                      <SortTh sort={resultSort} sortKey="value" className="px-3 py-2 font-medium">{t('value')}</SortTh>
                      <SortTh sort={resultSort} sortKey="polled_at" className="px-3 py-2 font-medium">{t('last_seen')}</SortTh>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {resultSort.apply(snmpCustomResults.slice(0, 20), {
                      switch: (row) => row.switch_name || row.switch_host, oid: (row) => row.oid_suffix ? `${row.oid}.${row.oid_suffix}` : row.oid,
                      value: (row) => row.status === 'error' ? row.error : row.value,
                    }).map((row) => (
                      <tr key={row.id}>
                        <td className="px-3 py-2 font-medium text-text-base">{row.query_name}</td>
                        <td className="px-3 py-2 text-text-muted">{row.switch_name || row.switch_host}</td>
                        <td className="px-3 py-2 font-mono text-text-muted">{row.oid_suffix ? `${row.oid}.${row.oid_suffix}` : row.oid}</td>
                        <td className={row.status === 'error' ? 'px-3 py-2 text-danger' : 'px-3 py-2 text-text-muted'}>{row.status === 'error' ? (row.error || t('error')) : row.value}</td>
                        <td className="px-3 py-2 text-text-muted">{formatDateTime(row.polled_at)}</td>
                      </tr>
                    ))}
                    {snmpCustomResults.length === 0 && (
                      <tr><td className="px-3 py-3 text-text-subtle" colSpan={5}>{t('snmp_no_custom_results')}</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="mt-4 overflow-auto rounded-lg border border-border">
              <table className="min-w-full text-left text-xs">
                <thead className="bg-surface2 text-text-subtle">
                  <tr>
                    <SortTh sort={endpointSort} sortKey="device_label" className="px-3 py-2 font-medium">{t('col_device')}</SortTh>
                    <SortTh sort={endpointSort} sortKey="mac_address" className="px-3 py-2 font-medium">{t('mac_address')}</SortTh>
                    <SortTh sort={endpointSort} sortKey="switch_name" className="px-3 py-2 font-medium">{t('snmp_switch')}</SortTh>
                    <SortTh sort={endpointSort} sortKey="port" className="px-3 py-2 font-medium">{t('port')}</SortTh>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {endpointSort.apply(snmpEndpoints, { port: (entry) => entry.interface_name || entry.if_index }).slice(0, 20).map((entry) => (
                    <tr key={`${entry.switch_host}-${entry.mac_address}-${entry.vlan || ''}`}>
                      <td className="px-3 py-2 text-text-muted">{entry.device_label || '—'}</td>
                      <td className="px-3 py-2 text-text-muted">{entry.mac_address}</td>
                      <td className="px-3 py-2 text-text-muted">{entry.switch_name}</td>
                      <td className="px-3 py-2 text-text-muted">{entry.interface_name || entry.if_index || '—'}</td>
                    </tr>
                  ))}
                  {snmpEndpoints.length === 0 && (
                    <tr><td className="px-3 py-3 text-text-subtle" colSpan={4}>{t('snmp_no_endpoints')}</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
          )}

          {current.advanced_view_enabled && (
          <Card>
            <div className="flex flex-col gap-4">
              <div>
                <h2 className="text-lg font-semibold text-text-base">{t('port_scan_range_title')}</h2>
                <p className="text-sm text-text-subtle">{t('port_scan_range_description')}</p>
              </div>
              <ToggleSwitch
                checked={current.port_scan_background_enabled}
                label={t('port_scan_background')}
                description={t('port_scan_background_hint')}
                onChange={(checked) => setSettings({ ...current, port_scan_background_enabled: checked })}
              />
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('port_range_list')}
                  </label>
                  <Input
                    aria-label={t('port_range_list')}
                    value={current.port_scan_range}
                    onChange={(e) => setSettings({ ...current, port_scan_range: e.target.value })}
                    placeholder="top:1000"
                  />
                  <p className="mt-1 text-xs text-text-subtle">{t('port_range_examples')}</p>
                </div>
                <div>
                  <label className="block text-sm text-text-subtle mb-1">{t('port_scan_interval')}</label>
                  <Input
                    type="number"
                    min="1"
                    max="1440"
                    aria-label={t('port_scan_interval')}
                    value={String(current.port_scan_interval_minutes)}
                    onChange={(e) => setSettings({ ...current, port_scan_interval_minutes: Number(e.target.value) || 60 })}
                  />
                </div>
              </div>
              <Button onClick={savePortScanSettings} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>
          )}
        </div>
      </div>
      )}

      {/* ── NOTIFICATIONS ─────────────────────────────────────────────────── */}
      {activeSection === 'notifications' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('notifications')}
        </h2>
        <div className="space-y-4">
          <Card>
            <div className="mb-4">
              <h2 className="text-lg font-semibold text-text-base">{t('notification_rules')}</h2>
              <p className="mt-1 text-sm text-text-subtle">{t('notification_rules_hint')}</p>
            </div>
            <div className="hidden overflow-hidden rounded-lg border border-border md:block">
              <div className="grid grid-cols-[minmax(132px,1.3fr)_repeat(4,minmax(88px,1fr))] bg-surface2/70 text-xs font-medium uppercase tracking-wide text-text-subtle">
                <div className="px-3 py-2">{t('notification_event')}</div>
                {notificationRuleChannels.map((channel) => (
                  <div key={channel.label} className="px-3 py-2 text-center" title={channel.description}>
                    {channel.label}
                  </div>
                ))}
              </div>
              {notificationRuleRows.map((row) => (
                <div key={row.label} className="grid grid-cols-[minmax(132px,1.3fr)_repeat(4,minmax(88px,1fr))] border-t border-border bg-surface/60">
                  <div className="px-3 py-3 text-sm font-medium text-text-base">{row.label}</div>
                  {row.keys.map((key) => (
                    <div key={key} className="flex items-center justify-center px-3 py-3">
                      <button
                        type="button"
                        aria-pressed={Boolean(current[key])}
                        aria-label={`${row.label}: ${key}`}
                        onClick={() => updateNotificationRule(key, !current[key])}
                        className={`relative h-6 w-11 rounded-full transition-colors ${
                          current[key] ? 'bg-primary' : 'bg-border'
                        }`}
                      >
                        <span className={`absolute left-0 top-1 h-4 w-4 rounded-full bg-white transition-transform ${
                          current[key] ? 'translate-x-6' : 'translate-x-1'
                        }`} />
                      </button>
                    </div>
                  ))}
                  {Array.from({ length: Math.max(0, notificationRuleChannels.length - row.keys.length) }).map((_, index) => (
                    <div key={`${row.label}-empty-${index}`} className="px-3 py-3" />
                  ))}
                </div>
              ))}
            </div>
            <div className="space-y-3 md:hidden">
              {notificationRuleRows.map((row) => (
                <div key={row.label} className="rounded-lg border border-border bg-surface/60 p-3">
                  <div className="text-sm font-medium text-text-base">{row.label}</div>
                  <div className="mt-3 grid gap-2">
                    {row.keys.map((key, index) => {
                      const channel = row.keys.length === 1 ? null : notificationRuleChannels[index]
                      return (
                        <div key={key} className="flex min-h-10 items-center justify-between gap-3 rounded-md bg-surface2/60 px-3 py-2">
                          <span className="text-xs font-medium text-text-subtle">
                            {channel ? channel.label : t('notification_in_app')}
                          </span>
                          <button
                            type="button"
                            aria-pressed={Boolean(current[key])}
                            aria-label={`${row.label}: ${key}`}
                            onClick={() => updateNotificationRule(key, !current[key])}
                            className={`relative h-6 w-11 flex-none rounded-full transition-colors ${
                              current[key] ? 'bg-primary' : 'bg-border'
                            }`}
                          >
                            <span className={`absolute left-0 top-1 h-4 w-4 rounded-full bg-white transition-transform ${
                              current[key] ? 'translate-x-6' : 'translate-x-1'
                            }`} />
                          </button>
                        </div>
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-3 text-xs text-text-subtle">{t('notification_rules_delivery_hint')}</p>
            <div className="mt-4">
              <Button onClick={saveNotificationRules} loading={saving}>{t('save_notification_rules')}</Button>
            </div>
          </Card>

          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-4">Telegram</h2>
            <div className="grid gap-4">
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('telegram_bot_token_label')}</label>
                <Input
                  type="password"
                  value={telegramTokenDirty ? current.telegram_bot_token : ''}
                  placeholder={current.telegram_bot_token ? t('telegram_token_stored_placeholder') : t('telegram_token_new_placeholder')}
                  onChange={(e) => {
                    setTelegramTokenDirty(true)
                    setSettings({ ...current, telegram_bot_token: e.target.value })
                  }}
                />
                {!telegramTokenDirty && current.telegram_bot_token && (
                  <p className="mt-1 text-xs text-text-subtle">{t('telegram_token_masked_hint')}</p>
                )}
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">{t('telegram_chat_id_label')}</label>
                <Input
                  value={current.telegram_chat_id}
                  onChange={(e) => setSettings({ ...current, telegram_chat_id: e.target.value })}
                />
              </div>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.telegram_enabled}
                  onChange={(e) => setSettings({ ...current, telegram_enabled: e.target.checked })}
                />
                {t('enable_telegram_notifications')}
              </label>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.notify_telegram_update}
                  onChange={(e) => setSettings({ ...current, notify_telegram_update: e.target.checked })}
                />
                {t('send_update_notifications')}
              </label>
            </div>
            <div className="mt-4 flex gap-3">
              <Button onClick={saveTelegram} loading={saving}>{t('save_changes')}</Button>
              <Button onClick={testTelegram} variant="outline">{t('test_telegram')}</Button>
            </div>
          </Card>


          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-4">
              {t('notifications_webhook')}
            </h2>
            <div className="grid gap-4">
              <div>
                <label className="block text-sm text-text-subtle mb-1">
                  {t('webhook_url_label')}
                </label>
                <Input
                  value={current.webhook_url}
                  onChange={(e) => setSettings({ ...current, webhook_url: e.target.value })}
                  placeholder="https://gotify.example.com/message?token=..."
                />
                <p className="mt-1 text-xs text-text-subtle">{t('webhook_url_hint')}</p>
              </div>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.webhook_enabled}
                  onChange={(e) => setSettings({ ...current, webhook_enabled: e.target.checked })}
                />
                {t('enable_webhook_notifications')}
              </label>
            </div>
            <div className="mt-4 flex gap-3">
              <Button onClick={saveWebhook} loading={saving}>{t('save_changes')}</Button>
              <Button onClick={testWebhook} variant="outline">
                {t('test_webhook')}
              </Button>
            </div>
          </Card>

          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-4">
              {t('notifications_email')}
            </h2>
            <div className="grid gap-4">
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('smtp_host_label')}
                  </label>
                  <Input
                    value={current.smtp_host}
                    onChange={(e) => setSettings({ ...current, smtp_host: e.target.value })}
                    placeholder="smtp.example.com"
                  />
                </div>
                <div>
                  <label className="block text-sm text-text-subtle mb-1">Port</label>
                  <Input
                    type="number"
                    value={String(current.smtp_port)}
                    onChange={(e) => setSettings({ ...current, smtp_port: Number(e.target.value) || 587 })}
                  />
                </div>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('username')}
                  </label>
                  <Input
                    value={current.smtp_username}
                    onChange={(e) => setSettings({ ...current, smtp_username: e.target.value })}
                    placeholder="user@example.com"
                  />
                </div>
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('password')}
                  </label>
                  <Input
                    type="password"
                    value={current.smtp_password}
                    onChange={(e) => setSettings({ ...current, smtp_password: e.target.value })}
                    placeholder="••••••••"
                  />
                </div>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('from_email')}
                  </label>
                  <Input
                    value={current.smtp_from_email}
                    onChange={(e) => setSettings({ ...current, smtp_from_email: e.target.value })}
                    placeholder="lanlens@example.com"
                  />
                </div>
                <div>
                  <label className="block text-sm text-text-subtle mb-1">
                    {t('to_email')}
                  </label>
                  <Input
                    value={current.smtp_to_email}
                    onChange={(e) => setSettings({ ...current, smtp_to_email: e.target.value })}
                    placeholder="admin@example.com"
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.smtp_enabled}
                  onChange={(e) => setSettings({ ...current, smtp_enabled: e.target.checked })}
                />
                {t('enable_email_notifications')}
              </label>
              <label className="flex items-center gap-2 text-sm text-text-base">
                <input
                  type="checkbox"
                  checked={current.smtp_use_tls}
                  onChange={(e) => setSettings({ ...current, smtp_use_tls: e.target.checked })}
                />
                {t('use_starttls')}
              </label>
            </div>
            <div className="mt-4 flex gap-3">
              <Button onClick={saveSmtp} loading={saving}>{t('save_changes')}</Button>
              <Button onClick={testSmtp} variant="outline">
                {t('test_email')}
              </Button>
            </div>
          </Card>

          <IgnoreRulesCard />
        </div>
      </div>
      )}

      {/* ── INVENTORY TOOLS ───────────────────────────────────────────────── */}
      {activeSection === 'inventory' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('inventory_tools_title')}
        </h2>
        <div className="space-y-4">
          <DocumentationExportCard />
          <DeviceMergeCard />
        </div>
      </div>
      )}

      {/* ── BACKUP / RESTORE ──────────────────────────────────────────────── */}
      {activeSection === 'backup' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('backup_restore')}
        </h2>
        <div className="space-y-4">
          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-1">
              {t('export_import')}
            </h2>
            <p className="text-sm text-text-subtle mb-4">
              {t('back_up_settings_description')}
            </p>
            <div className="flex flex-wrap gap-3">
              <Button variant="outline" onClick={handleExportSettings}>
                {t('export_settings')}
              </Button>
              <Button variant="outline" onClick={handleExportDatabase}>
                {t('export_database')}
              </Button>
            </div>
            <div className="mt-4 pt-4 border-t border-border space-y-3">
              <p className="text-xs text-text-subtle font-medium uppercase tracking-wide">
                {t('restore')}
              </p>
              <label className="flex items-center gap-3 cursor-pointer group">
                <span className="px-3 py-1.5 text-xs font-medium rounded-lg border border-border bg-surface2 text-text-muted group-hover:text-primary group-hover:border-primary/50 transition-colors">
                  {t('import_settings')}
                </span>
                <input
                  type="file"
                  accept=".json"
                  className="hidden"
                  onChange={handleImportSettings}
                />
              </label>
              <p className="text-xs text-text-subtle">
                {t('database_import_hint')}
              </p>
            </div>
          </Card>
          <SelectiveBackupCard />
        </div>
      </div>
      )}

      {/* ── CMDB / I-DOIT ─────────────────────────────────────────────────── */}
      {activeSection === 'cmdb' && (
      <div>
        <h2 className="text-xs font-semibold text-text-subtle uppercase tracking-widest mb-3">
          {t('cmdb_tab')}
        </h2>
        <div className="space-y-4">
          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('cmdb_ids_title')}</h2>
            <p className="text-sm text-text-subtle mb-4">
              {t('cmdb_ids_description')}
            </p>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="block text-sm text-text-subtle mb-1">
                  {t('prefix')}
                </label>
                <Input
                  value={current.cmdb_id_prefix}
                  onChange={(e) => setSettings({ ...current, cmdb_id_prefix: e.target.value.toUpperCase() })}
                  placeholder="DEV"
                  maxLength={20}
                />
              </div>
              <div>
                <label className="block text-sm text-text-subtle mb-1">
                  {t('digits')}
                </label>
                <Input
                  type="number"
                  min={1}
                  max={10}
                  value={String(current.cmdb_id_digits)}
                  onChange={(e) => setSettings({ ...current, cmdb_id_digits: Math.min(10, Math.max(1, Number(e.target.value) || 4)) })}
                />
              </div>
            </div>
            <div className="mt-2 text-xs text-text-subtle">
              {t('preview')}{' '}
              <span className="font-mono text-primary">
                {current.cmdb_id_prefix || 'DEV'}-{'1'.padStart(current.cmdb_id_digits || 4, '0')}
              </span>
            </div>
            <div className="mt-4">
              <Button onClick={saveCmdb} loading={saving}>{t('save_changes')}</Button>
            </div>
          </Card>

          <Card>
            <h2 className="text-lg font-semibold text-text-base mb-1">{t('idoit_integration')}</h2>
            <p className="text-sm text-text-subtle mb-4">
              {t('idoit_integration_description')}
            </p>
            {!idoitConfig ? (
              idoitLoadError ? (
                <div className="rounded-lg border border-danger/40 bg-danger/10 p-4 text-sm text-danger">
                  <p className="mb-3">{t('idoit_settings_load_failed')}</p>
                  <Button onClick={loadIdoitConfig} variant="outline">{t('retry')}</Button>
                </div>
              ) : (
                <div className="py-6"><Spinner /></div>
              )
            ) : (
              <>
                <section className="rounded-xl border border-border bg-surface2/30 p-4">
                  <h3 className="mb-4 text-sm font-semibold text-text-base">{t('idoit_connection_settings')}</h3>
                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_base_url')}</label>
                    <Input
                      value={idoitConfig.idoit_base_url}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_base_url: e.target.value })}
                      placeholder="https://idoit.example.com"
                    />
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_https_required')}</p>
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_jsonrpc_path')}</label>
                    <Input
                      value={idoitConfig.idoit_jsonrpc_path}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_jsonrpc_path: e.target.value })}
                      placeholder="/src/jsonrpc.php"
                    />
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_portal_url')}</label>
                    <Input
                      value={idoitConfig.idoit_portal_url}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_portal_url: e.target.value })}
                      placeholder="https://idoit.example.com"
                    />
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_portal_url_hint')}</p>
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_api_key')}</label>
                    <Input
                      type="password"
                      value={idoitApiKey}
                      onChange={(e) => setIdoitApiKey(e.target.value)}
                      placeholder={idoitConfig.idoit_api_key_configured ? t('idoit_api_key_keep_placeholder') : t('idoit_api_key_new_placeholder')}
                    />
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_basic_username')}</label>
                    <Input
                      value={idoitConfig.idoit_basic_username || ''}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_basic_username: e.target.value })}
                      placeholder="api-user"
                    />
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_basic_auth_hint')}</p>
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_basic_password')}</label>
                    <Input
                      type="password"
                      value={idoitBasicPassword}
                      onChange={(e) => setIdoitBasicPassword(e.target.value)}
                      placeholder={idoitConfig.idoit_basic_password_configured ? t('idoit_basic_password_keep_placeholder') : t('idoit_basic_password_new_placeholder')}
                    />
                  </div>
                  <div className="rounded-lg border border-warning/30 bg-warning/5 p-3 md:col-span-2">
                    <label className="flex items-start gap-2 text-sm text-text-base">
                      <input className="mt-0.5" type="checkbox" checked={!idoitConfig.idoit_verify_tls}
                        onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_verify_tls: !e.target.checked })} />
                      <span><span className="font-medium">{t('idoit_skip_tls')}</span><span className="mt-1 block text-xs text-text-subtle">{t('idoit_skip_tls_warning')}</span></span>
                    </label>
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_timeout_seconds')}</label>
                    <Input
                      type="number"
                      min={3}
                      max={120}
                      value={String(idoitConfig.idoit_timeout_seconds)}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_timeout_seconds: Math.min(120, Math.max(3, Number(e.target.value) || 15)) })}
                    />
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_default_object_type')}</label>
                    <Input
                      value={idoitConfig.idoit_default_object_type}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_default_object_type: e.target.value })}
                      placeholder="C__OBJTYPE__CLIENT"
                    />
                  </div>
                  <div>
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_sync_status_field')}</label>
                    <Input
                      value={idoitConfig.idoit_sync_status_field}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_sync_status_field: e.target.value })}
                      placeholder=""
                    />
                  </div>
                </div>
                </section>

                <section className="mt-4 rounded-xl border border-border bg-surface2/30 p-4">
                  <h3 className="mb-4 text-sm font-semibold text-text-base">{t('idoit_sync_rules')}</h3>
                <div className="grid gap-3">
                  <label className="flex items-center gap-2 text-sm text-text-base">
                    <input
                      type="checkbox"
                      checked={idoitConfig.idoit_enabled}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_enabled: e.target.checked })}
                    />
                    {t('enable_idoit_integration')}
                  </label>
                  <label className="flex items-center gap-2 text-sm text-text-base">
                    <input
                      type="checkbox"
                      checked={idoitConfig.idoit_auto_sync_enabled}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_auto_sync_enabled: e.target.checked })}
                    />
                    {t('enable_idoit_auto_sync')}
                  </label>
                  <IdoitSyncPolicyFields
                    policy={idoitConfig}
                    disabled={saving || idoitSyncingAll}
                    onChange={changes => setIdoitConfig({ ...idoitConfig, ...changes })}
                  />
                  <div className="max-w-md">
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_create_policy')}</label>
                    <select
                      className="w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base"
                      value={idoitConfig.idoit_create_policy || 'match_only'}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_create_policy: e.target.value === 'create_missing' ? 'create_missing' : 'match_only' })}
                    >
                      <option value="match_only">{t('idoit_create_policy_match_only')}</option>
                      <option value="create_missing">{t('idoit_create_policy_create_missing')}</option>
                    </select>
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_create_policy_hint')}</p>
                  </div>
                  <div className="rounded-lg border border-warning/30 bg-warning/5 p-3 max-w-2xl">
                    <label className="flex items-start gap-2 text-sm text-text-base">
                      <input
                        className="mt-0.5"
                        type="checkbox"
                        checked={Boolean(idoitConfig.idoit_overwrite_existing)}
                        onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_overwrite_existing: e.target.checked })}
                      />
                      <span>
                        <span className="font-medium">{t('idoit_overwrite_existing')}</span>
                        <span className="mt-1 block text-xs text-text-subtle">{t('idoit_overwrite_existing_hint')}</span>
                      </span>
                    </label>
                  </div>
                  <div className="rounded-lg border border-border bg-surface2/30 p-3 max-w-2xl">
                    <label className="flex items-start gap-2 text-sm text-text-base">
                      <input
                        className="mt-0.5"
                        type="checkbox"
                        data-testid="idoit-patch-logbook"
                        checked={Boolean(idoitConfig.idoit_patch_logbook_enabled)}
                        onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_patch_logbook_enabled: e.target.checked })}
                      />
                      <span>
                        <span className="font-medium">{t('idoit_patch_logbook_enabled')}</span>
                        <span className="mt-1 block text-xs text-text-subtle">{t('idoit_patch_logbook_enabled_hint')}</span>
                      </span>
                    </label>
                  </div>
                  <div className="max-w-xs">
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_sync_interval_minutes')}</label>
                    <Input
                      type="number"
                      min={5}
                      max={1440}
                      value={String(idoitConfig.idoit_sync_interval_minutes || 60)}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_sync_interval_minutes: Math.min(1440, Math.max(5, Number(e.target.value) || 60)) })}
                    />
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_sync_interval_hint')}</p>
                    {idoitConfig.scheduler?.next_run_at && (
                      <p className="mt-1 text-xs text-text-subtle">{t('idoit_next_sync')}: {formatDateTime(idoitConfig.scheduler.next_run_at)}</p>
                    )}
                  </div>
                  <div className="max-w-xs">
                    <label className="block text-sm text-text-subtle mb-1">{t('idoit_offline_retire_days')}</label>
                    <Input
                      type="number"
                      min={1}
                      max={3650}
                      value={String(idoitConfig.idoit_offline_retire_days || 7)}
                      onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_offline_retire_days: Math.min(3650, Math.max(1, Number(e.target.value) || 7)) })}
                    />
                    <p className="mt-1 text-xs text-text-subtle">{t('idoit_offline_retire_days_hint')}</p>
                  </div>
                </div>
                </section>

                <div className="mt-4 rounded-xl border border-border bg-surface2/30 p-4">
                  <div className="mb-4 flex items-start justify-between gap-4">
                    <div className="flex flex-col gap-1">
                      <h3 className="text-sm font-semibold text-text-muted">{t('idoit_mapping_editor')}</h3>
                      <p className="text-xs text-text-subtle">{t('idoit_mapping_editor_hint')}</p>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setIdoitMappingExpanded((open) => !open)}
                    >
                      {idoitMappingExpanded ? t('collapse') : t('expand')}
                    </Button>
                  </div>

                  {(idoitMappingExpanded || Boolean(idoitMappingState.error)) && (
                  <>
                  {idoitMappingState.error ? (
                    <div className="rounded-lg border border-danger/40 bg-danger/10 p-3 text-sm text-danger">
                      {t('idoit_mapping_json_invalid')}: {idoitMappingState.error}
                    </div>
                  ) : (
                    <div className="space-y-4">
                      <div className="grid md:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-sm text-text-subtle mb-1">{t('idoit_mapping_name')}</label>
                          <Input
                            value={idoitMappingState.mapping?.name || ''}
                            onChange={(e) => updateIdoitMapping((mapping) => ({ ...mapping, name: e.target.value }))}
                            placeholder="Default i-doit mapping"
                          />
                        </div>
                        <div>
                          <label className="block text-sm text-text-subtle mb-1">{t('idoit_mapping_object_type')}</label>
                          <Input
                            value={idoitMappingState.mapping?.objectType || ''}
                            onChange={(e) => updateIdoitMapping((mapping) => ({ ...mapping, objectType: e.target.value.trim() }))}
                            placeholder="C__OBJTYPE__CLIENT"
                          />
                        </div>
                        <div>
                          <label className="block text-sm text-text-subtle mb-1">{t('idoit_external_id_field')}</label>
                          <Input
                            value={typeof idoitMappingState.mapping?.identity?.externalIdField === 'string' ? idoitMappingState.mapping.identity.externalIdField : ''}
                            onChange={(e) => updateIdoitIdentityField('externalIdField', e.target.value)}
                            placeholder=""
                          />
                        </div>
                        <div>
                          <label className="block text-sm text-text-subtle mb-1">{t('idoit_sync_status_field')}</label>
                          <Input
                            value={typeof idoitMappingState.mapping?.identity?.syncStatusField === 'string' ? idoitMappingState.mapping.identity.syncStatusField : idoitConfig.idoit_sync_status_field}
                            onChange={(e) => {
                              const value = e.target.value
                              setIdoitConfig((currentConfig) => {
                                if (!currentConfig) return currentConfig
                                const parsed = parseIdoitMapping(currentConfig.idoit_mapping_raw || '{}')
                                if (!parsed.mapping) return { ...currentConfig, idoit_sync_status_field: value }
                                return {
                                  ...currentConfig,
                                  idoit_sync_status_field: value,
                                  idoit_mapping_raw: stringifyIdoitMapping({
                                    ...parsed.mapping,
                                    identity: { ...(parsed.mapping.identity || {}), syncStatusField: value.trim() },
                                  }),
                                }
                              })
                            }}
                            placeholder=""
                          />
                        </div>
                      </div>

                      <div className="overflow-x-auto rounded-lg border border-border">
                        <table className="w-full text-sm">
                          <thead className="bg-surface2 text-text-subtle">
                            <tr>
                              <th className="text-left font-medium px-3 py-2">{t('idoit_lanlens_field')}</th>
                              <th className="text-left font-medium px-3 py-2">{t('idoit_target_field')}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-border">
                            {IDOIT_MAPPING_GROUPS.flatMap((group) => [
                              <tr key={group.key} className="bg-surface2/60">
                                <th scope="colgroup" colSpan={2} className="px-3 py-2 text-left font-semibold text-text-base">
                                  {t(group.labelKey)}
                                  {group.key === 'patches' && <p className="mt-1 max-w-3xl text-xs font-normal text-text-subtle">{t('idoit_mapping_patches_hint')}</p>}
                                </th>
                              </tr>,
                              ...group.fields.map((field) => (
                                <tr key={field.key}>
                                  <td className="px-3 py-2 text-text-muted whitespace-nowrap">{t(field.labelKey)}</td>
                                  <td className="px-3 py-2 min-w-80">
                                    {'automaticLabelKey' in field ? (
                                      <div className="rounded-lg border border-border bg-surface2 px-3 py-2 text-sm text-text-subtle">
                                        {t(field.automaticLabelKey)}
                                      </div>
                                    ) : (
                                      <Input
                                        aria-label={t(field.labelKey)}
                                        value={idoitMappingState.mapping?.fields?.[field.key] || ''}
                                        onChange={(e) => updateIdoitFieldMapping(field.key, e.target.value)}
                                        placeholder={field.placeholder}
                                      />
                                    )}
                                  </td>
                                </tr>
                              )),
                            ])}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                  </>
                  )}
                </div>

                <details className="mt-4">
                  <summary className="cursor-pointer text-sm text-text-subtle hover:text-text-base">{t('idoit_advanced_json')}</summary>
                  <textarea
                    className="mt-2 w-full min-h-72 rounded-lg border border-border bg-surface px-3 py-2 font-mono text-sm text-text-base focus:outline-none focus:ring-2 focus:ring-primary/40"
                    value={idoitConfig.idoit_mapping_raw || ''}
                    onChange={(e) => setIdoitConfig({ ...idoitConfig, idoit_mapping_raw: e.target.value })}
                    spellCheck={false}
                  />
                </details>

                {idoitConfig.mapping_errors?.length > 0 && (
                  <div className="mt-4 rounded-lg border border-danger/40 bg-danger/10 p-3 text-sm text-danger">
                    <p className="font-medium mb-1">{t('idoit_mapping_validation')}</p>
                    <ul className="list-disc pl-5 space-y-1">
                      {idoitConfig.mapping_errors.map((error) => <li key={error}>{error}</li>)}
                    </ul>
                  </div>
                )}

                {idoitTestError && (
                  <div className="mt-4 rounded-lg border border-danger/40 bg-danger/10 p-3 text-sm text-danger">
                    <p className="font-semibold mb-2">{t('idoit_connection_failed')}</p>
                    <div className="space-y-1">
                      <p>{idoitTestError.message}</p>
                      {idoitTestError.stage && <p><span className="font-medium">Stage:</span> {idoitTestError.stage}</p>}
                      {idoitTestError.status_code && <p><span className="font-medium">HTTP:</span> {idoitTestError.status_code}</p>}
                      {idoitTestError.endpoint && <p className="break-all"><span className="font-medium">Endpoint:</span> {idoitTestError.endpoint}</p>}
                      {idoitTestError.response_body && (
                        <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap rounded bg-background p-2 text-xs text-text-muted border border-border">{idoitTestError.response_body}</pre>
                      )}
                      {idoitTestError.jsonrpc_error != null && (
                        <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap rounded bg-background p-2 text-xs text-text-muted border border-border">{JSON.stringify(idoitTestError.jsonrpc_error, null, 2)}</pre>
                      )}
                    </div>
                  </div>
                )}

                <div className="mt-4 flex flex-wrap gap-3">
                  <Button onClick={saveIdoit} disabled={policyEmpty} loading={saving}>{t('save_changes')}</Button>
                  <Button onClick={testIdoitConnection} disabled={policyEmpty} loading={idoitTesting} variant="outline">{t('test_connection')}</Button>
                  <Button onClick={testIdoitMapping} loading={idoitTesting} variant="outline">{t('test_mapping')}</Button>
                  <Button onClick={enableIdoitSyncForAllDevices} loading={idoitEnablingAll} variant="outline">
                    {t('idoit_enable_sync_all')}
                  </Button>
                  <Button onClick={syncAllIdoitDevices} disabled={policyChanged || policyEmpty} loading={idoitSyncingAll} variant="outline">
                    {idoitSyncProgress
                      ? t('idoit_sync_progress', { current: String(idoitSyncProgress.current), total: String(idoitSyncProgress.total) })
                      : t('idoit_sync_all_now')}
                  </Button>
                </div>
                {policyChanged && !policyEmpty && <p className="mt-2 text-sm text-text-subtle">{t('idoit_sync_save_first')}</p>}
                {idoitSyncProgress && (
                  <div className="mt-3 rounded-lg border border-primary/30 bg-primary-dim/30 p-3 text-sm text-text-muted">
                    <div className="flex items-center justify-between gap-3 mb-2">
                      <span className="font-medium text-text-base">
                        {t('idoit_sync_progress', { current: String(idoitSyncProgress.current), total: String(idoitSyncProgress.total) })}
                      </span>
                      <span className="text-xs text-text-subtle">
                        {t('idoit_sync_progress_counts', {
                          success: String(idoitSyncProgress.success),
                          failure: String(idoitSyncProgress.failure),
                          skipped: String(idoitSyncProgress.skipped),
                        })}
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-surface overflow-hidden">
                      <div
                        className="h-full bg-primary transition-all"
                        style={{ width: `${Math.round((idoitSyncProgress.current / Math.max(idoitSyncProgress.total, 1)) * 100)}%` }}
                      />
                    </div>
                    {idoitSyncProgress.label && <p className="mt-2 text-xs text-text-subtle truncate">{idoitSyncProgress.label}</p>}
                  </div>
                )}

                <section className="mt-4 rounded-xl border border-border bg-surface2/30 p-4 space-y-3">
                  <h3 className="text-sm font-semibold text-text-base">{t('idoit_application_test')}</h3>
                  <p className="text-xs text-text-subtle">{t('idoit_application_test_hint')}</p>
                  <div className="flex flex-wrap gap-2">
                    <input className="flex-1 min-w-48 rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base"
                      aria-label={t('idoit_application_test')} maxLength={255} value={applicationTestTitle}
                      onChange={e => {setApplicationTestTitle(e.target.value); setApplicationTestResult(null)}} />
                    <Button variant="outline" loading={applicationTestBusy} disabled={!applicationTestTitle.trim()} onClick={async () => {
                      setApplicationTestBusy(true); setApplicationTestResult(null)
                      try {setApplicationTestResult(await idoitApi.testApplication(applicationTestTitle.trim()))}
                      catch (error) {setApplicationTestResult({error: extractIdoitErrorDetails(error).message})}
                      finally {setApplicationTestBusy(false)}
                    }}>{t('idoit_application_test')}</Button>
                  </div>
                  {applicationTestResult && <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-background p-3 text-xs text-text-muted">{JSON.stringify(applicationTestResult, null, 2)}</pre>}
                </section>
                <IdoitExportReviewPanel />
                {idoitConfig.idoit_enabled && <CertificateCleanup onArchived={() => { loadIdoitLogs().catch(() => {}) }} />}

                <div className="mt-4 rounded-xl border border-border bg-surface2/30 p-4">
                  <div className="mb-3 flex items-center justify-between gap-3">
                    <div>
                      <h3 className="text-sm font-semibold text-text-muted">{t('idoit_sync_logs')}</h3>
                      <p className="text-xs text-text-subtle">{t('idoit_sync_logs_hint')}</p>
                    </div>
                    <Button size="sm" variant="outline" onClick={loadIdoitLogs} loading={idoitLogsLoading}>{t('refresh')}</Button>
                  </div>
                  {idoitLogs.length === 0 ? (
                    <p className="text-sm text-text-subtle">{t('idoit_sync_logs_empty')}</p>
                  ) : (
                    <div className="max-h-96 overflow-auto rounded-lg border border-border bg-background">
                      <table className="min-w-full text-left text-xs">
                        <thead className="sticky top-0 bg-surface text-text-subtle">
                          <tr>
                            <SortTh sort={syncLogSort} sortKey="created_at" className="px-3 py-2 font-medium">{t('time')}</SortTh>
                            <SortTh sort={syncLogSort} sortKey="result" className="px-3 py-2 font-medium">{t('result')}</SortTh>
                            <SortTh sort={syncLogSort} sortKey="mode" className="px-3 py-2 font-medium">{t('mode')}</SortTh>
                            <SortTh sort={syncLogSort} sortKey="device_name" className="px-3 py-2 font-medium">{t('col_device')}</SortTh>
                            <SortTh sort={syncLogSort} sortKey="message" className="px-3 py-2 font-medium">{t('message')}</SortTh>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-border">
                          {syncLogSort.apply(idoitLogs).map((entry) => (
                            <tr key={entry.id} className="align-top">
                              <td className="whitespace-nowrap px-3 py-2 text-text-subtle">{formatDateTime(entry.created_at)}</td>
                              <td className="px-3 py-2">
                                <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${entry.result === 'failure' ? 'bg-danger/15 text-danger' : entry.result === 'skipped' ? 'bg-warning/15 text-warning' : 'bg-success/15 text-success'}`}>
                                  {entry.result}
                                </span>
                              </td>
                              <td className="px-3 py-2 text-text-subtle">{entry.mode}</td>
                              <td className="px-3 py-2">
                                {entry.device_id ? (
                                  <Link
                                    to={`/devices/${entry.device_id}`}
                                    className="font-medium text-primary hover:underline"
                                    title={`Device #${entry.device_id}`}
                                  >
                                    {entry.device_name || `Device #${entry.device_id}`}
                                  </Link>
                                ) : (
                                  <span className="text-text-subtle">{entry.device_name || '—'}</span>
                                )}
                              </td>
                              <td className="px-3 py-2 text-text-muted">
                                <p>{entry.message || '—'}</p>
                                {Boolean(entry.details?.warnings) && (
                                  <pre className="mt-1 max-w-xl whitespace-pre-wrap break-words rounded bg-warning/10 p-2 text-[11px] text-warning">{JSON.stringify(entry.details?.warnings, null, 2)}</pre>
                                )}
                                {Boolean(entry.details?.error) && (
                                  <pre className="mt-1 max-w-xl whitespace-pre-wrap break-words rounded bg-danger/10 p-2 text-[11px] text-danger">{JSON.stringify(entry.details?.error, null, 2)}</pre>
                                )}
                                {Boolean(entry.details) && (
                                  <details className="mt-2">
                                    <summary className="cursor-pointer text-[11px] font-medium text-primary hover:underline">{t('debug_details')}</summary>
                                    <pre className="mt-2 max-w-3xl overflow-auto whitespace-pre-wrap break-words rounded bg-surface p-2 font-mono text-[11px] text-text-muted border border-border">
                                      {JSON.stringify(entry.details || {}, null, 2)}
                                    </pre>
                                  </details>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </>
            )}
          </Card>
        </div>
      </div>
      )}

      <Modal
        open={Boolean(snmpDiagnosticsSelection)}
        onClose={() => setSnmpDiagnosticsSelection(null)}
        title={snmpDiagnosticsSelection ? t('snmp_diagnostics_title', { name: snmpDiagnosticsSelection.title }) : t('details')}
        maxWidth="max-w-4xl"
      >
        {snmpDiagnosticsSelection && (
          <div className="space-y-4">
            <div className={`rounded-lg border px-3 py-2 text-sm ${
              snmpDiagnosticsSelection.isError
                ? 'border-danger/30 bg-danger/10 text-danger'
                : 'border-success/30 bg-success/10 text-success'
            }`}>
              {snmpDiagnosticsSelection.isError ? t('snmp_diagnostics_error_hint') : t('snmp_diagnostics_success_hint')}
            </div>
            <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-background p-4 font-mono text-xs leading-relaxed text-text-muted">
              {snmpDiagnosticsSelection.diagnostics}
            </pre>
          </div>
        )}
      </Modal>
    </div>
  )
}
