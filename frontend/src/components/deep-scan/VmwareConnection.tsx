import { useState, type ReactNode } from 'react'
import { vsphereApi, type VsphereConfig } from '../../api/vsphere'
import { useI18n } from '../../i18n'
import { formatDayTime } from '../../utils/formatters'
import Button from '../ui/Button'
import { CheckField, errorDetail, Facts, Icon, Panel, ScheduleFields, SelectField, TextField, Toggle } from '../ui/kit'

interface Props {
  config: VsphereConfig
  saved: VsphereConfig
  password: string
  dirty: boolean
  configured: boolean
  disabled: boolean
  edit: (patch: Partial<VsphereConfig>) => void
  onPassword: (password: string) => void
  footer: ReactNode
}

// Attribute keys belong to one vCenter and one read method.
const NO_FIELDS = { sysid_field_key: null, writeback_sysid: false, read_sysid: false, attribute_mappings: {}, device_field_mappings: {} }

export default function VmwareConnection({ config, saved, password, dirty, configured, disabled, edit, onPassword, footer }: Props) {
  const { t, lang } = useI18n()
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null)
  const targetChanged = saved.has_password && (config.endpoint !== saved.endpoint || config.username !== saved.username)
  const fieldsLost = JSON.stringify(config.attribute_mappings) !== JSON.stringify(saved.attribute_mappings)
    && Object.keys(config.attribute_mappings).length === 0

  async function test() {
    setTesting(true); setResult(null)
    try {
      const data = await vsphereApi.test()
      setResult({ ok: true, text: t('ds_vm_test_ok', { hosts: data.host_count ?? data.hosts ?? 0 }) })
    } catch (failure) { setResult({ ok: false, text: errorDetail(failure) ?? t('vsphere_failed') }) } finally { setTesting(false) }
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel className="space-y-4">
          <div>
            <h2 className="text-base font-semibold text-text-base">{t('ds_cr_connection')}</h2>
            <p className="mt-0.5 text-sm text-text-muted">{t('ds_vm_cn_hint')}</p>
          </div>
          <TextField label={t('ds_vm_address')} type="url" maxLength={512} placeholder="https://vcenter.example.net" value={config.endpoint} disabled={disabled} onChange={(event) => edit({ endpoint: event.target.value, verify_tls: true, ...NO_FIELDS })} />
          <TextField label={t('ds_cr_user')} maxLength={255} autoComplete="off" value={config.username} disabled={disabled} onChange={(event) => edit({ username: event.target.value, ...NO_FIELDS })} />
          <TextField label={t('ds_cr_password')} type="password" autoComplete="new-password" maxLength={4096} value={password} disabled={disabled}
            hint={targetChanged ? t('ds_vm_password_again') : saved.has_password ? t('ds_vm_password_saved') : undefined} onChange={(event) => onPassword(event.target.value)} />
          <CheckField label={t('ds_vm_verify')} hint={t('ds_vm_verify_hint')} checked={config.verify_tls} disabled={disabled} onChange={(verify_tls) => edit({ verify_tls })} />
          <SelectField label={t('ds_vm_method')} value={config.custom_attribute_read_method} disabled={disabled} options={[['vi_json', t('ds_vm_method_json')], ['soap', t('ds_vm_method_soap')]]}
            onChange={(event) => edit({ custom_attribute_read_method: event.target.value as VsphereConfig['custom_attribute_read_method'], ...NO_FIELDS })} />
          {fieldsLost && <p role="alert" className="text-sm text-warning">{t('ds_vm_reset_note')}</p>}
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="outline" loading={testing} disabled={disabled || dirty || !configured} onClick={test}>{t('ds_vm_test')}</Button>
            {dirty ? <span className="text-[13px] text-text-muted">{t('ds_vm_save_first')}</span> : result && (
              <span role="status" className="flex min-w-0 flex-1 items-start gap-2 text-sm text-text-base">
                <Icon name={result.ok ? 'check' : 'error'} className={`mt-0.5 h-4 w-4 ${result.ok ? 'text-success' : 'text-danger'}`} /><span className="min-w-0 break-words">{result.text}</span>
              </span>
            )}
          </div>
        </Panel>
        <Panel className="space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-text-base">{t('ds_vm_auto')}</h2>
              <p className="mt-0.5 text-sm text-text-muted">{t('ds_vm_auto_hint')}</p>
            </div>
            <Toggle label={t('ds_vm_auto')} checked={config.auto_scan_enabled} disabled={disabled} onChange={(auto_scan_enabled) => edit({ auto_scan_enabled })} />
          </div>
          <ScheduleFields label={t('ds_sc_schedule')} max={10080} disabled={disabled || !config.auto_scan_enabled} timeLabel={`${t('agent_schedule_time')} (${config.scan_schedule_timezone ?? 'UTC'})`}
            value={{ mode: config.scan_schedule_mode, minutes: config.scan_interval_minutes, days: config.scan_schedule_days, time: config.scan_schedule_time ?? '05:00' }}
            onChange={(value) => edit({ scan_schedule_mode: value.mode, scan_interval_minutes: value.minutes, scan_schedule_days: value.days, scan_schedule_time: value.mode === 'weekly' ? value.time : null })} />
          <div className="border-t border-border pt-4">
            <Facts items={[
              [t('ds_vm_last_label'), saved.last_discovery_at ? formatDayTime(saved.last_discovery_at, lang) : t('ds_never')],
              ...(saved.last_scan_attempt_at ? [[t('vsphere_last_attempt'), formatDayTime(saved.last_scan_attempt_at, lang)] as [string, string]] : []),
              [t('ds_vm_next_label'), saved.next_scan_at ? formatDayTime(saved.next_scan_at, lang) : t('ds_next_manual')],
              [t('ds_vm_zone'), saved.scan_schedule_timezone ?? 'UTC'],
            ]} />
          </div>
        </Panel>
      </div>
      {footer}
    </div>
  )
}
