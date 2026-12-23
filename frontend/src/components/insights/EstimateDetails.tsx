import { useState } from 'react'
import toast from 'react-hot-toast'
import { deviceTypesApi, type DeviceTypeEstimate } from '../../api/insights'
import { useI18n, type TranslationKey } from '../../i18n'
import { DEVICE_CLASSES } from '../devices/DeviceClassIcon'
import Button from '../ui/Button'
import { errorDetail, SelectField } from '../ui/kit'

const KNOWN = ['vendor', 'vendor_manual', 'name', 'port', 'many_ports', 'discovery', 'dhcp', 'capability', 'snmp', 'guest', 'guests']
export const percent = (value: number, lang: string) => `${(value * 100).toLocaleString(lang, { maximumFractionDigits: 0 })} %`

/** Probability, alternatives and reasons of one estimate. */
export default function EstimateDetails({ estimate }: { estimate: DeviceTypeEstimate }) {
  const { t, lang } = useI18n()
  const reason = (item: DeviceTypeEstimate['evidence'][number]) => KNOWN.includes(item.code) ? t(`dt_r_${item.code}` as TranslationKey, { value: item.value }) : item.text
  const shown = [{ device_class: estimate.predicted_class, probability: estimate.confidence }, ...estimate.alternatives.filter((item) => item.probability >= 0.01).slice(0, 4)]
  const groups = [[t('dt_for'), estimate.evidence.filter((item) => item.supports)], [t('dt_against'), estimate.evidence.filter((item) => !item.supports)]] as const
  return (
    <div className="space-y-5 text-sm">
      <ul className="space-y-2" aria-label={t('dt_probability')}>
        {shown.map((item, index) => (
          <li key={item.device_class} className="grid grid-cols-[110px_minmax(0,1fr)_52px] items-center gap-3">
            <span className={index === 0 ? 'font-semibold text-text-base' : 'text-text-muted'}>{item.device_class}</span>
            <span aria-hidden="true" className="h-2 overflow-hidden rounded-full bg-surface2"><span className={`block h-full rounded-full ${index === 0 ? 'bg-primary' : 'bg-text-subtle'}`} style={{ width: `${item.probability * 100}%` }} /></span>
            <span className="text-right tabular-nums text-text-base">{percent(item.probability, lang)}</span>
          </li>
        ))}
      </ul>
      {estimate.evidence.length === 0 ? <p className="text-text-muted">{t('dt_no_reasons')}</p> : groups.map(([title, items]) => items.length > 0 && (
        <div key={title}>
          <h3 className="font-semibold text-text-base">{title}</h3>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-text-muted">{items.map((item, index) => <li key={index} className="break-words">{reason(item)}</li>)}</ul>
        </div>
      ))}
      <p className="text-[13px] text-text-muted">{t('dt_model')}: {estimate.provider}, {estimate.model_version}</p>
    </div>
  )
}

/** Confirm, reject or correct the estimate of one device. */
export function EstimateDecision({ deviceId, estimate, onDone }: { deviceId: number; estimate: DeviceTypeEstimate; onDone: () => void }) {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  async function decide(decision: 'accept' | 'reject', deviceClass?: string) {
    setBusy(true)
    try {
      await deviceTypesApi.review([deviceId], decision, deviceClass)
      toast.success(t('in_saved'))
      onDone()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('in_failed'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-wrap items-end gap-2">
      {estimate.predicted_class !== 'Unknown' && <>
        <Button disabled={busy} onClick={() => void decide('accept')}>{t('dt_accept')}</Button>
        <Button variant="outline" disabled={busy} onClick={() => void decide('reject')}>{t('dt_reject')}</Button>
      </>}
      <SelectField label={t('dt_correct')} hideLabel value="" disabled={busy} wrapper="w-52" onChange={(event) => { if (event.target.value) void decide('accept', event.target.value) }}>
        <option value="">{t('dt_correct')}</option>
        {DEVICE_CLASSES.filter((name) => name !== 'Unknown').map((name) => <option key={name} value={name}>{name}</option>)}
      </SelectField>
    </div>
  )
}
