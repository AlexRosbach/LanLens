import { useState } from 'react'
import { Link } from 'react-router-dom'
import type { DeepScanFinding } from '../../../api/deepScan'
import { useI18n, type TranslationKey } from '../../../i18n'
import { formatPatchTime } from '../../../utils/patches'
import { normalizeStructuredValue } from '../../deep-scan/FindingsGrid'
import Badge from '../../ui/Badge'
import { buttonLink, Empty, Heading, Pager, Panel } from '../../ui/kit'
import { SOURCE_LABELS, sourceOf, type DeviceScan } from './useDeviceScan'

interface PatchEntry {
  id: string
  installed_at?: string
  title?: string
  kb?: string
  category?: string
  result?: string
  operation?: string
  packages?: string[]
  package_count?: number
  command?: string
  source?: string
}

interface PatchHistory {
  format?: string
  entries: PatchEntry[]
  reboot_required?: boolean | null
  total_entries?: number
  truncated?: boolean
}

const PATCH_CATEGORIES = new Set([
  'upgrade', 'update', 'security_update', 'cumulative_update',
  'servicing_stack_update', 'hotfix', 'driver_update', 'feature_update',
])

export function asPatchHistory(raw: unknown): PatchHistory | null {
  const value = normalizeStructuredValue(raw)
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const entries = (value as { entries?: unknown }).entries
  if (!Array.isArray(entries)) return null
  return {
    ...(value as Omit<PatchHistory, 'entries'>),
    entries: entries.filter((entry): entry is PatchEntry => !!entry && typeof entry === 'object' && typeof (entry as PatchEntry).id === 'string'),
  }
}

function isPatch(entry: PatchEntry): boolean {
  return PATCH_CATEGORIES.has(entry.category || '')
    && (entry.operation || 'install') === 'install'
    && ['succeeded', 'succeeded_with_errors', undefined].includes(entry.result)
}

function patchCountWithin(entries: PatchEntry[], days: number): number {
  const border = Date.now() - days * 24 * 60 * 60 * 1000
  return entries.filter((entry) => {
    const time = Date.parse((entry.installed_at || '').replace(/Z$/, ''))
    return Number.isFinite(time) && time >= border
  }).length
}

const PAGE_SIZE = 25

/** The newest patch history per source; the latest one describes the device. */
export function patchHistories(findings: DeepScanFinding[]) {
  return findings.filter((item) => item.finding_type === 'patch' && item.key === 'patch_history')
    .sort((first, second) => second.observed_at.localeCompare(first.observed_at))
    .flatMap((finding) => { const history = asPatchHistory(finding.value); return history ? [{ finding, history }] : [] })
}

export default function PatchesTab({ scan }: { scan: DeviceScan }) {
  const { t } = useI18n()
  const histories = patchHistories(scan.findings)
  if (histories.length === 0) return <Empty title={t('pt_no_data')} hint={t('pt_no_data_hint')}><Link className={buttonLink.outline} to={`/devices/${scan.deviceId}?tab=sources`}>{t('dv_set_up_source')}</Link></Empty>
  return <div className="space-y-8" id="device-patches">{histories.map(({ finding, history }) => <History key={finding.id} history={history} source={SOURCE_LABELS[sourceOf(finding)] ?? sourceOf(finding)} />)}</div>
}

function History({ history, source }: { history: PatchHistory; source: string }) {
  const { t, lang } = useI18n()
  const [page, setPage] = useState(1)
  const patches = history.entries.filter(isPatch)
  const failed = history.entries.filter((entry) => entry.result === 'failed' || entry.result === 'aborted').length
  const reboot = history.reboot_required
  const pages = Math.max(1, Math.ceil(history.entries.length / PAGE_SIZE))
  const facts = [
    { label: t('pt_last_patch'), value: patches[0] ? formatPatchTime(patches[0].installed_at, lang) : t('patch_none_recorded'), hint: source },
    { label: t('dv_in_30_days'), value: patchCountWithin(patches, 30), hint: t('dv_in_90_days', { count: patchCountWithin(patches, 90) }) },
    { label: t('dv_patch_failed'), value: failed, hint: t('dv_patch_failed_hint'), tone: failed ? 'text-danger' : '' },
    { label: t('pt_reboot'), value: reboot == null ? t('dv_reboot_unknown') : t(reboot ? 'patches_yes' : 'patches_no'), hint: reboot ? t('dv_note_reboot_hint') : '', tone: reboot ? 'text-warning' : '' },
  ]
  return (
    <div className="space-y-6">
      <Panel className="flex flex-wrap gap-x-6 gap-y-5">
        {facts.map((fact) => (
          <div key={fact.label} className="flex-1 basis-44">
            <p className="text-[13px] text-text-muted">{fact.label}</p>
            <p className={`mt-1 text-xl font-bold leading-tight ${fact.tone || 'text-text-base'}`}>{fact.value}</p>
            <p className="mt-1 text-[13px] text-text-muted">{fact.hint}</p>
          </div>
        ))}
      </Panel>
      {history.entries.length > 0 && (
        <section className="space-y-3">
          <Heading title={t('dv_patch_history')} hint={t('dv_patch_history_hint')} />
          <div className="divide-y divide-border rounded-xl border border-border bg-surface px-5">
            {history.entries.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE).map((entry, index) => <Entry key={entry.id} entry={entry} open={page === 1 && index === 0} />)}
          </div>
          <Pager page={page} pages={pages} onPage={setPage} summary={t('pt_shown_installs', { shown: Math.min(PAGE_SIZE, history.entries.length - (page - 1) * PAGE_SIZE), total: history.entries.length.toLocaleString(lang) })} />
          {history.truncated && <p className="text-[13px] text-text-muted">{t('patch_truncated', { count: history.entries.length, total: history.total_entries ?? history.entries.length })}</p>}
        </section>
      )}
    </div>
  )
}

function Entry({ entry, open }: { entry: PatchEntry; open: boolean }) {
  const { t, lang } = useI18n()
  const packages = entry.packages ?? []
  const count = entry.package_count || packages.length
  const bad = entry.result === 'failed' || entry.result === 'aborted'
  const summary = (
    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 align-middle text-sm">
      <span className="font-semibold text-text-base">{packages.length ? formatPatchTime(entry.installed_at, lang) : entry.title || entry.kb || entry.id}</span>
      <span className="text-text-muted">{[
        packages.length ? null : formatPatchTime(entry.installed_at, lang), t(`patch_category_${entry.category || 'update'}` as TranslationKey),
        packages.length ? t('dv_packages', { count: count.toLocaleString(lang) }) : entry.kb && entry.title && !entry.title.includes(entry.kb) ? entry.kb : null,
      ].filter(Boolean).join(' · ')}</span>
      {(bad || packages.length === 0) && <Badge variant={bad ? 'danger' : entry.result?.startsWith('succeeded') ? 'success' : 'muted'}>{t(`patch_result_${entry.result || 'unknown'}` as TranslationKey)}</Badge>}
    </span>
  )
  if (packages.length === 0) return <div className="py-3">{summary}</div>
  return (
    <details className="py-3" open={open}>
      <summary className="cursor-pointer">{summary}</summary>
      <ul className="mt-3 space-y-1.5 pl-5 text-sm">
        {packages.map((text) => {
          const [name, ...change] = text.split(' ')
          return <li key={text} className="flex flex-wrap gap-x-4"><span className="w-60 max-w-full break-words font-medium text-text-base">{name}</span><span className="break-words text-text-muted">{change.join(' ')}</span></li>
        })}
        {count > packages.length && <li className="text-text-muted">{t('dv_more_packages', { count: (count - packages.length).toLocaleString(lang) })}</li>}
      </ul>
    </details>
  )
}
