import { useState } from 'react'
import { Link } from 'react-router-dom'
import { idoitApi, type CertificateCleanupResult, type CertificateCopies, type CleanupProgress } from '../../api/idoit'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import Modal from '../ui/Modal'
import { Cell, Pager, Table } from '../ui/kit'
import { useSort } from '../ui/sorting'

const PAGE_SIZE = 25
/** A rejected request carries a text, a failed job an object with a message. */
function reasonOf(error: unknown): string | null {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  const text = typeof detail === 'object' && detail !== null ? (detail as { message?: unknown }).message : detail
  return typeof text === 'string' ? text : null
}

const keyOf = (item: CertificateCopies) => `${item.object_id}:${item.keep_entry_id}`

/** Finds copies of certificates LanLens wrote to i-doit and archives the selected ones. */
export default function CertificateCleanup({ onArchived }: { onArchived: () => void }) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState<'search' | 'archive' | null>(null)
  const [progress, setProgress] = useState<CleanupProgress | null>(null)
  const [found, setFound] = useState<CertificateCleanupResult | null>(null)
  const [archived, setArchived] = useState<CertificateCleanupResult | null>(null)
  const [skipped, setSkipped] = useState<Set<string>>(new Set())
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const items = found?.results ?? []
  const selected = items.filter(item => !skipped.has(keyOf(item)))
  const copies = selected.reduce((sum, item) => sum + item.copy_entry_ids.length, 0)
  const pages = Math.max(1, Math.ceil(items.length / PAGE_SIZE))
  const visible = sort.apply(items, { copies: (item) => item.copy_entry_ids.length }).slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)

  async function search() {
    setFound(null); setSkipped(new Set()); setPage(1)
    setFound(await idoitApi.searchCertificateCopies(setProgress))
  }

  async function run(kind: 'search' | 'archive', work: () => Promise<void>) {
    setBusy(kind); setError(null); setProgress(null)
    try { await work() } catch (reason) { setError(reasonOf(reason) ?? t('ic_failed')) } finally { setBusy(null); setProgress(null) }
  }

  const archive = () => run('archive', async () => {
    setConfirming(false)
    const objects = new Map<number, number[]>()
    for (const item of selected) objects.set(item.object_id, [...(objects.get(item.object_id) ?? []), ...item.copy_entry_ids])
    setArchived(await idoitApi.archiveCertificateCopies([...objects].map(([object_id, entry_ids]) => ({ object_id, entry_ids })), setProgress))
    onArchived()
    setProgress(null)
    await search()
  })

  const toggle = (item: CertificateCopies) => setSkipped(current => {
    const next = new Set(current)
    if (!next.delete(keyOf(item))) next.add(keyOf(item))
    return next
  })
  const showDate = (value: string) => /^\d{4}-\d{2}-\d{2}$/.test(value)
    ? new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(`${value}T00:00:00Z`)) : value

  return (
    <section className="mt-4 space-y-4 rounded-xl border border-border bg-surface2/30 p-4" aria-labelledby="certificate-cleanup">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="certificate-cleanup" className="text-sm font-semibold text-text-base">{t('ic_title')}</h3>
          <p className="mt-1 max-w-3xl text-sm text-text-muted">{t('ic_hint')}</p>
        </div>
        <Button variant="outline" loading={busy === 'search'} disabled={busy !== null}
          onClick={() => { setArchived(null); run('search', search) }}>{t(found ? 'ic_search_again' : 'ic_search')}</Button>
      </div>

      <div aria-live="polite" className="space-y-1 text-sm empty:hidden">
        {busy && <p className="text-text-muted">{progress ? t('ic_progress', { current: String(progress.current), total: String(progress.total) }) : t('ic_starting')}</p>}
        {archived && <p className="font-medium text-text-base">{t('ic_done', { count: String(archived.archived) })}</p>}
        {archived && archived.changed > 0 && <p className="text-text-muted">{t('ic_changed', { count: String(archived.changed) })}</p>}
        {archived && archived.skipped > 0 && <p className="text-danger">{t('ic_stopped', { count: String(archived.skipped) })}</p>}
      </div>
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
      {archived && <Failures result={archived} />}

      {found && <>
        <div className="space-y-1 text-sm">
          {items.length > 0
            ? <p className="text-text-base">{t('ic_found', { copies: String(found.copies) })}</p>
            : <p className="text-text-base"><span className="font-medium">{t('ic_none')}</span>. {t('ic_none_hint', { total: String(found.total - found.failure - found.skipped) })}</p>}
          {found.unclear > 0 && <p className="text-text-muted">{t('ic_unclear', { count: String(found.unclear) })}</p>}
          {found.skipped > 0 && <p className="text-danger">{t('ic_stopped', { count: String(found.skipped) })}</p>}
        </div>
        <Failures result={found} />
        {items.length > 0 && <>
          <Table sort={sort} testId="certificate-copies" columns={[
            <input key="all" type="checkbox" aria-label={t('ic_select_all')} checked={selected.length === items.length}
              onChange={event => setSkipped(event.target.checked ? new Set() : new Set(items.map(keyOf)))} />,
            { sortKey: 'device_name', label: t('col_device') }, { sortKey: 'common_name', label: t('ic_certificate') }, { sortKey: 'expire_date', label: t('ic_expires') }, { sortKey: 'keep_entry_id', label: t('ic_keep') }, { sortKey: 'copies', label: t('ic_copies'), align: 'right' },
          ]}>
            {visible.map(item => (
              <tr key={keyOf(item)}>
                <Cell><input type="checkbox" aria-label={t('ic_select', { name: item.common_name, device: item.device_name })}
                  checked={!skipped.has(keyOf(item))} onChange={() => toggle(item)} /></Cell>
                <Cell><Link to={`/devices/${item.device_id}`} className="font-semibold text-text-base hover:text-accent hover:underline">{item.device_name}</Link></Cell>
                <Cell className="break-all">{item.common_name}</Cell>
                <Cell className="whitespace-nowrap">{showDate(item.expire_date)}</Cell>
                <Cell className="whitespace-nowrap">{t('ic_entry', { id: String(item.keep_entry_id) })}</Cell>
                <Cell align="right">{item.copy_entry_ids.length}</Cell>
              </tr>
            ))}
          </Table>
          <Pager summary={t('ic_shown', { shown: String(visible.length), total: String(items.length) })} page={page} pages={pages} onPage={setPage} />
          <Button loading={busy === 'archive'} disabled={busy !== null || copies === 0} onClick={() => setConfirming(true)}>
            {t('ic_archive', { count: String(copies) })}
          </Button>
        </>}
      </>}

      <Modal open={confirming} onClose={() => setConfirming(false)} title={t('ic_confirm')}>
        <div className="space-y-4 text-sm text-text-base">
          <p>{t('ic_confirm_text', { copies: String(copies), devices: String(new Set(selected.map(item => item.object_id)).size) })}</p>
          <p className="text-text-muted">{t('ic_confirm_check')}</p>
          <div className="flex justify-end gap-3">
            <Button variant="outline" onClick={() => setConfirming(false)}>{t('cancel')}</Button>
            <Button onClick={archive}>{t('ic_archive', { count: String(copies) })}</Button>
          </div>
        </div>
      </Modal>
    </section>
  )
}

function Failures({ result }: { result: CertificateCleanupResult }) {
  const { t } = useI18n()
  if (!result.errors.length) return null
  return (
    <details className="text-sm">
      <summary className="cursor-pointer font-medium text-danger">{t('ic_errors', { count: String(result.errors.length) })}</summary>
      <ul className="mt-2 max-h-48 space-y-1 overflow-auto text-text-muted">
        {result.errors.map(item => <li key={item.object_id}>{item.device_name}: {item.message}</li>)}
      </ul>
    </details>
  )
}
