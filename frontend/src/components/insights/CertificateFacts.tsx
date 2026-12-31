import type { ReactNode } from 'react'
import type { CertificateFacts as Facts_, CertificateStatus } from '../../api/insights'
import { useI18n } from '../../i18n'
import { formatDayTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import { Facts } from '../ui/kit'
import { formatDay } from './shared'

const DAY = 24 * 60 * 60 * 1000

export function certificateStatus(certificate: Pick<Facts_, 'not_before' | 'not_after'>, now = Date.now()): CertificateStatus {
  const end = Date.parse(certificate.not_after)
  if (end < now) return 'expired'
  if (Date.parse(certificate.not_before) > now) return 'not_yet_valid'
  return end - now <= 7 * DAY ? 'critical' : end - now <= 30 * DAY ? 'expiring' : 'valid'
}

export function CertificateBadge({ status, notAfter }: { status: CertificateStatus; notAfter: string }) {
  const { t } = useI18n()
  const days = Math.floor((Date.parse(notAfter) - Date.now()) / DAY)
  const variant = status === 'expired' || status === 'critical' ? 'danger' : status === 'expiring' || status === 'not_yet_valid' ? 'warning' : 'success'
  return (
    <div>
      <Badge variant={variant}>{status === 'expired' ? t('ce_expired') : status === 'not_yet_valid' ? t('ce_not_yet_valid') : status === 'valid' ? t('ce_valid') : t('ce_days_left', { count: days })}</Badge>
      {status === 'expired' && <p className="mt-1 text-[13px] text-text-muted">{t('ce_days_ago', { count: Math.abs(days + 1) })}</p>}
    </div>
  )
}

export const keyText = (certificate: Pick<Facts_, 'key_algorithm' | 'key_size' | 'curve'>) =>
  [certificate.key_algorithm, certificate.curve ?? certificate.key_size].filter(Boolean).join(' ')

export default function CertificateDetails({ certificate, endpoints = [] }: { certificate: Facts_; endpoints?: string[] }) {
  const { t, lang } = useI18n()
  const lines = (values: string[]) => <>{values.map((value) => <span key={value} className="block break-all">{value}</span>)}</>
  const items: [string, ReactNode][] = [
    [t('ce_subject'), certificate.subject],
    [t('ce_issuer'), certificate.self_signed ? t('ce_self_signed') : certificate.issuer],
    [t('ce_from'), formatDay(certificate.not_before, lang)],
    [t('ce_until'), formatDay(certificate.not_after, lang)],
    [t('ce_key'), keyText(certificate)],
    [t('ce_signature'), certificate.signature_algorithm],
  ]
  if (certificate.sans.length) items.push([t('ce_names'), lines(certificate.sans)])
  if (certificate.purposes.length) items.push([t('ce_purposes'), certificate.purposes.map((value) => value.replace(/_/g, ' ')).join(', ')])
  if (certificate.stores.length) items.push([t('ce_stores'), <>
    {lines(certificate.stores)}
    {certificate.retained_at && <span className="text-warning">{t('ce_last_read', { date: formatDayTime(certificate.retained_at, lang) })}</span>}
  </>])
  const unavailable = certificate.unavailable_endpoints ?? []
  const active = endpoints.filter((value) => !unavailable.includes(value))
  if (active.length) items.push([t('ce_endpoints'), lines(active)])
  if (unavailable.length) items.push([t('ce_unavailable_ports'), lines(unavailable)])
  if (certificate.has_private_key !== null && certificate.has_private_key !== undefined) items.push([t('ce_private_key'), t(certificate.has_private_key ? 'in_yes' : 'in_no')])
  items.push([t('ce_serial'), <span key="serial" className="break-all font-mono text-xs">{certificate.serial}</span>], [t('ce_thumbprint'), <span key="thumbprint" className="break-all font-mono text-xs">{certificate.thumbprint}</span>])
  return <Facts items={items} />
}
