import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { vsphereApi, type VsphereConfig, type VsphereResult } from '../../api/vsphere'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import { buttonLink, deepScanLink, Empty, errorDetail, Icon, isTime, LoadError } from '../ui/kit'
import SubNav from './SubNav'
import VmwareConnection from './VmwareConnection'
import VmwareFields from './VmwareFields'
import VmwareInventory from './VmwareInventory'

export const VMWARE_VIEWS = ['inventory', 'fields', 'connection'] as const
export type VmwareView = typeof VMWARE_VIEWS[number]

/** Loads the configuration once, so a draft survives switching between fields and connection. */
export default function VmwareTab({ view }: { view: VmwareView }) {
  const { t } = useI18n()
  const [saved, setSaved] = useState<VsphereConfig | null>(null)
  const [config, setConfig] = useState<VsphereConfig | null>(null)
  const [password, setPassword] = useState('')
  const [failed, setFailed] = useState(false)
  const [saving, setSaving] = useState(false)
  const [discovering, setDiscovering] = useState(false)
  const [result, setResult] = useState<VsphereResult | null>(null)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  const running = useRef(false)

  async function load() {
    try { const data = await vsphereApi.config(); setSaved(data); setConfig(data); setFailed(false) } catch { setFailed(true) }
  }
  useEffect(() => { void load() }, [])
  const configured = !!(saved?.enabled && saved.endpoint && saved.username && saved.has_password)

  useEffect(() => {
    if (!configured) return
    let active = true
    const poll = async () => {
      try {
        const data = await vsphereApi.discoveryStatus()
        if (!active) return
        if (running.current && data.status !== 'running') {
          if (data.result) setResult(data.result)
          if (data.error) setError(data.error)
          const fresh = await vsphereApi.config()
          if (!active) return
          // Only the times change here; an open draft must stay untouched.
          const times = { last_discovery_at: fresh.last_discovery_at, last_scan_attempt_at: fresh.last_scan_attempt_at, next_scan_at: fresh.next_scan_at }
          setSaved((current) => current && { ...current, ...times }); setConfig((current) => current && { ...current, ...times })
          setRevision((value) => value + 1)
        }
        running.current = data.status === 'running'
        setDiscovering(running.current)
      } catch { /* the next poll tries again */ }
    }
    void poll()
    const timer = window.setInterval(poll, 2000)
    return () => { active = false; window.clearInterval(timer) }
  }, [configured])

  async function discover() {
    setError(''); setResult(null)
    try { await vsphereApi.discover(); running.current = true; setDiscovering(true) } catch (failure) { setError(errorDetail(failure) ?? t('vsphere_failed')) }
  }

  if (!saved || !config) return failed ? <LoadError onRetry={() => void load()} /> : <p className="text-sm text-text-muted">{t('loading')}</p>
  const dirty = password !== '' || JSON.stringify(config) !== JSON.stringify(saved)
  const scheduleOk = config.scan_schedule_mode === 'weekly' ? config.scan_schedule_days.length > 0 && isTime(config.scan_schedule_time)
    : Number.isInteger(config.scan_interval_minutes) && config.scan_interval_minutes >= 5 && config.scan_interval_minutes <= 10080
  const edit = (patch: Partial<VsphereConfig>) => setConfig((current) => current && { ...current, ...patch })

  async function save() {
    if (!config) return
    setSaving(true)
    const keep = <T,>(values: Record<string, T>, wanted: (value: T) => boolean) => Object.fromEntries(Object.entries(values).filter(([, value]) => wanted(value)))
    try {
      // An empty name means: do not show this value on the device.
      const data = await vsphereApi.save({ ...config, attribute_mappings: keep(config.attribute_mappings, (name) => name.trim() !== ''), device_field_mappings: keep(config.device_field_mappings, (rule) => rule.target !== '') }, password)
      setSaved(data); setConfig(data); setPassword(''); setRevision((value) => value + 1)
      toast.success(t('vsphere_saved'))
    } catch (failure) {
      toast.error(errorDetail(failure) ?? t('save_failed'))
    } finally { setSaving(false) }
  }

  const footer = (
    <div className="flex flex-wrap items-center gap-2">
      <Button onClick={save} loading={saving} disabled={!dirty || !scheduleOk || discovering}>{t('save_changes')}</Button>
      <Button variant="outline" disabled={!dirty || saving} onClick={() => { setConfig(saved); setPassword('') }}>{t('ds_discard')}</Button>
    </div>
  )
  return (
    <div className="space-y-5">
      <SubNav tab="vmware" active={view} views={[['inventory', t('ds_vm_inventory')], ['fields', t('ds_vm_fields')], ['connection', t('ds_vm_connection')]]}
        action={configured && view !== 'fields' && <Button onClick={discover} loading={discovering} disabled={dirty}><Icon name="refresh" />{t(discovering ? 'ds_vm_discovering' : 'ds_vm_discover')}</Button>} />
      {!saved.enabled ? <p className="text-sm text-text-muted">{t('vsphere_enable_in_features')}</p> : <>
        {error && <p role="alert" className="flex items-start gap-2.5 rounded-xl border border-danger/40 bg-danger-dim px-4 py-3 text-sm text-text-base"><Icon name="error" className="mt-0.5 h-4 w-4 text-danger" /><span className="min-w-0 break-words">{error}</span></p>}
        {result && (
          <div role="status" className="rounded-xl border border-border bg-surface px-4 py-3 text-sm text-text-base">
            <p className="flex items-center gap-2.5"><Icon name="check" className="h-4 w-4 text-success" />{t('ds_vm_result', { hosts: result.hosts ?? 0, vms: result.vms ?? 0 })}</p>
            {result.warnings?.map((warning) => <p key={warning} className="mt-1.5 break-words text-warning">{warning}</p>)}
          </div>
        )}
        {view === 'connection' ? <VmwareConnection {...{ config, saved, password, dirty, edit }} configured={configured} onPassword={setPassword} footer={footer} disabled={saving || discovering} />
          : !configured ? (
            <Empty title={t('ds_vm_setup')} hint={t('ds_vm_setup_hint')}><Link className={buttonLink.primary} to={deepScanLink({ tab: 'vmware', view: 'connection' })}>{t('ds_vm_setup_open')}</Link></Empty>
          ) : view === 'fields' ? <VmwareFields {...{ config, edit }} footer={footer} disabled={saving || discovering} revision={revision} />
            : <VmwareInventory config={saved} revision={revision} />}
      </>}
    </div>
  )
}
