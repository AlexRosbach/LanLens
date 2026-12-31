import { useState } from 'react'
import type { CertificateFacts } from '../../../api/insights'
import { useI18n } from '../../../i18n'
import { formatDayTime } from '../../../utils/formatters'
import { normalizeStructuredValue } from '../../deep-scan/FindingsGrid'
import CertificateDetails, { CertificateBadge, certificateStatus, keyText } from '../../insights/CertificateFacts'
import { formatDay } from '../../insights/shared'
import Drawer from '../../ui/Drawer'
import { Cell, Empty, Heading, Table, Two } from '../../ui/kit'
import { useSort } from '../../ui/sorting'
import { SOURCE_LABELS, sourceOf, type DeviceScan } from './useDeviceScan'

interface Stored { certificates: CertificateFacts[]; omitted?: number; invalid?: number; unreadable?: string[] }

function stored(raw: unknown): Stored | null {
  const value = normalizeStructuredValue(raw)
  return value && typeof value === 'object' && Array.isArray((value as Stored).certificates) ? value as Stored : null
}

/** Certificates an agent or scan read on this device; works without the overview page. */
export default function CertificatesTab({ scan }: { scan: DeviceScan }) {
  const { t, lang } = useI18n()
  const sort = useSort()
  const [selected, setSelected] = useState<CertificateFacts | null>(null)
  const finding = scan.findings.filter((item) => item.finding_type === 'certificate' && stored(item.value)).sort((a, b) => b.observed_at.localeCompare(a.observed_at))[0]
  const data = finding ? stored(finding.value) : null
  if (!finding || !data) return <Empty title={t('ce_device_none')} hint={t('ce_device_hint')} />
  const rows = sort.apply(data.certificates, { key: (row) => [row.key_algorithm, row.key_size], issuer: (row) => row.self_signed ? t('ce_self_signed') : row.issuer })
  return (
    <section className="space-y-4">
      <Heading title={t('ce_tab_list')} hint={`${SOURCE_LABELS[sourceOf(finding)] ?? sourceOf(finding)}, ${formatDayTime(finding.observed_at, lang)}`} />
      {rows.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('ce_device_none')}</p> : (
        <Table sort={sort} testId="device-certificates" minWidth={760} columns={[{ sortKey: 'common_name', label: t('ce_name') }, { sortKey: 'issuer', label: t('ce_issuer') }, { sortKey: 'key', label: t('ce_key') }, { sortKey: 'not_after', label: t('ce_until') }, { label: t('ds_state') }]}>
          {rows.map((row) => (
            <tr key={row.sha256}>
              <Cell className="break-words"><button type="button" className="text-left" onClick={() => setSelected(row)}><Two title={<span className="hover:text-accent hover:underline">{row.common_name}</span>} sub={row.stores[0]} /></button></Cell>
              <Cell className="max-w-60 break-words">{row.self_signed ? t('ce_self_signed') : /(?:^|,)CN=([^,]+)/.exec(row.issuer)?.[1] ?? row.issuer}</Cell>
              <Cell>{keyText(row)}</Cell>
              <Cell className="whitespace-nowrap">{formatDay(row.not_after, lang)}</Cell>
              <Cell>
                <CertificateBadge status={certificateStatus(row)} notAfter={row.not_after} />
                {row.retained_at && <p className="mt-1 text-xs text-warning">{t('ce_last_read', { date: formatDayTime(row.retained_at, lang) })}</p>}
              </Cell>
            </tr>
          ))}
        </Table>
      )}
      {Boolean(data.invalid) && <p className="text-sm text-warning">{t('ce_invalid_records', { count: data.invalid ?? 0 })}</p>}
      {Boolean(data.omitted) && <p className="text-sm text-warning">{t('ce_omitted', { count: data.omitted ?? 0 })}</p>}
      {data.unreadable && data.unreadable.length > 0 && <p className="break-words text-sm text-text-muted">{t('ce_unreadable', { paths: data.unreadable.join(', ') })}</p>}
      {selected && <Drawer title={selected.common_name} onClose={() => setSelected(null)}><CertificateDetails certificate={selected} /></Drawer>}
    </section>
  )
}
