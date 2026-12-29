import { useState } from 'react'
import toast from 'react-hot-toast'
import { devicesApi, type Device } from '../../../api/devices'
import { idoitApi, type IdoitSysidLookupResult } from '../../../api/idoit'
import { useI18n } from '../../../i18n'
import { formatDateTime } from '../../../utils/formatters'
import Button from '../../ui/Button'
import { Panel } from '../../ui/kit'
import IdoitSyncStatus, { IdoitSyncStatusBadge } from '../IdoitSyncStatus'
import { InfoRow } from './bits'

export default function IdoitPanel({ device, onDevice }: { device: Device; onDevice: (device: Device) => void }) {
  const { t } = useI18n()
  const [idoitSyncing, setIdoitSyncing] = useState(false)
  const [idoitTestingSysid, setIdoitTestingSysid] = useState(false)
  const [idoitSysidLookup, setIdoitSysidLookup] = useState<IdoitSysidLookupResult | null>(null)

  async function handleIdoitSyncNow() {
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
      } else if (result.status === 'synced' && result.action === 'unchanged' && result.upstream_write_performed === false) {
        toast(t('idoit_sync_unchanged'), { icon: 'ℹ️' })
      } else if (result.status === 'synced' && (result.upstream_write_performed || result.action === 'link_existing')) {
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
      devicesApi.get(device.id).then(onDevice).catch(() => {})
      setIdoitSyncing(false)
    }
  }

  async function handleTestIdoitSysid() {
    const sysid = device.idoit_sysid || ''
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
    try {
      const updated = await devicesApi.update(device.id, { idoit_sync_enabled: enabled })
      onDevice(updated)
      toast.success(enabled ? t('idoit_device_sync_enabled') : t('idoit_device_sync_disabled'))
    } catch {
      toast.error(t('save_failed'))
    }
  }

  return (
    <Panel>
                <div className="flex flex-wrap items-start justify-between gap-3 mb-3">
                  <h2 className="text-base font-semibold text-text-base">{t('idoit_sync')}</h2>
                  <div className="flex flex-wrap items-center gap-2">
                    <IdoitSyncStatusBadge status={device.idoit_sync_status} syncEnabled={device.idoit_sync_enabled} />
                    <Button size="sm" variant="outline" onClick={handleTestIdoitSysid} loading={idoitTestingSysid}>{t('idoit_test_sysid')}</Button>
                    <Button size="sm" variant="outline" onClick={handleIdoitSyncNow} loading={idoitSyncing}>{t('idoit_sync_now')}</Button>
                  </div>
                </div>
                <label className="mb-3 flex items-center gap-2 text-sm text-text-base">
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
                    <p className="mb-0.5 text-[13px] text-text-muted">{t('idoit_object')}</p>
                    {device.idoit_object_url ? (
                      <a className="text-sm text-accent hover:underline" href={device.idoit_object_url} target="_blank" rel="noreferrer">{t('open_in_idoit')}</a>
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
                          <p className="mb-0.5 text-[13px] text-text-muted">{t('idoit_sysid_lookup_result')}</p>
                          <p className={`text-xs font-medium ${idoitSysidLookup.ok ? 'text-success' : 'text-warning'}`}>
                            {idoitSysidLookup.message || (idoitSysidLookup.ok ? t('idoit_sysid_lookup_found', { objectId: idoitSysidLookup.object_id || '—' }) : t('idoit_sysid_lookup_not_found'))}
                          </p>
                        </div>
                        {idoitSysidLookup.object_url && (
                          <a className="text-sm text-accent hover:underline" href={idoitSysidLookup.object_url} target="_blank" rel="noreferrer">{t('open_in_idoit')}</a>
                        )}
                      </div>
                      <details className="mt-2">
                        <summary className="cursor-pointer text-xs font-medium text-primary hover:underline">{t('debug_details')}</summary>
                        <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-surface p-2 font-mono text-xs text-text-muted border border-border">
                          {JSON.stringify(idoitSysidLookup.debug || {}, null, 2)}
                        </pre>
                      </details>
                    </div>
                  )}
                </div>
    </Panel>
  )
}
