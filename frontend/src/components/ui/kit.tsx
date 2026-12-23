import { useEffect, useId, useState, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from 'react'
import { Link } from 'react-router-dom'
import { useI18n } from '../../i18n'
import Button from './Button'
import { ariaSort, SortButton, type Sort } from './sorting'

/** Building blocks shared by the Deep Scan, patch and device pages. */

export const PATH = '/deep-scan-settings'
export const deepScanLink = (params: Record<string, string>) => `${PATH}?${new URLSearchParams(params)}`
export const linkClass = 'font-medium text-accent hover:underline'
export const buttonLink = {
  primary: 'inline-flex items-center gap-2 rounded-lg bg-primary-hover px-4 py-2 text-sm font-medium text-white hover:bg-primary',
  outline: 'inline-flex items-center gap-2 rounded-lg border border-border px-3 py-1.5 text-sm font-medium text-text-base hover:border-primary',
}

const ICONS = {
  plus: 'M12 5v14M5 12h14',
  refresh: 'M20 11a8 8 0 1 0-2.3 6.300M20 5v6h-6',
  check: 'M5 12.500l4.5 4.500L19 7.5',
  warning: 'M12 4L2.5 20h19zM12 10v4.500M12 17.500v.01',
  error: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8v5M12 16v.01',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
} as const

export function Icon({ name, className = 'h-4 w-4' }: { name: keyof typeof ICONS; className?: string }) {
  return (
    <svg className={`shrink-0 ${className}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  )
}

export function Panel({ children, className = '', id }: { children: ReactNode; className?: string; id?: string }) {
  return <section id={id} className={`rounded-xl border border-border bg-surface p-5 ${className}`}>{children}</section>
}

export function Heading({ title, hint, action }: { title: string; hint?: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-base font-semibold text-text-base">{title}</h2>
        {hint && <p className="mt-0.5 max-w-3xl text-sm text-text-muted">{hint}</p>}
      </div>
      {action}
    </div>
  )
}

export function Empty({ title, hint, children }: { title: string; hint?: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-xl border border-border bg-surface px-6 py-8">
      <div>
        <p className="font-semibold text-text-base">{title}</p>
        {hint && <p className="mt-1 max-w-2xl text-sm text-text-muted">{hint}</p>}
      </div>
      {children}
    </div>
  )
}

export function LoadError({ onRetry }: { onRetry: () => void }) {
  const { t } = useI18n()
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-xl border border-border bg-surface px-5 py-4 text-sm text-text-base">
      <span className="flex-1">{t('ds_load_failed')}</span>
      <Button size="sm" variant="outline" onClick={onRetry}>{t('ds_retry')}</Button>
    </div>
  )
}

// ── Tables ────────────────────────────────────────────────────────────────────

/** With `sortKey` and the table's `sort` the header sorts by this column. */
export interface Column { label: string; align?: 'left' | 'right' | 'center'; hidden?: boolean; className?: string; sortKey?: string }
const isColumn = (value: unknown): value is Column => typeof value === 'object' && value !== null && 'label' in value
const ALIGN = { left: 'text-left', right: 'text-right', center: 'text-center' }

export function Table({ columns, children, testId, minWidth = 760, sort }: { columns: (Column | ReactNode)[]; children: ReactNode; testId?: string; minWidth?: number; sort?: Sort }) {
  return (
    <div className="relative overflow-x-auto rounded-xl border border-border bg-surface">
      <table className="w-full text-sm" style={{ minWidth }} data-testid={testId}>
        <thead>
          <tr className="border-b border-border text-[13px] text-text-muted">
            {columns.map((column, index) => {
              if (!isColumn(column)) return <th key={index} scope="col" className="w-10 px-4 py-3">{column}</th>
              return <th key={index} scope="col" aria-sort={ariaSort(sort, column.sortKey)} className={`px-4 py-3 font-medium ${ALIGN[column.align ?? 'left']} ${column.className ?? ''}`}>{column.hidden ? <span className="sr-only">{column.label}</span>
                : sort && column.sortKey ? <SortButton sort={sort} sortKey={column.sortKey}>{column.label}</SortButton> : column.label}</th>
            })}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">{children}</tbody>
      </table>
    </div>
  )
}

export function Cell({ children, align = 'left', className = '' }: { children?: ReactNode; align?: 'left' | 'right' | 'center'; className?: string }) {
  return <td className={`px-4 py-3 align-middle text-text-base ${ALIGN[align]} ${align === 'right' ? 'tabular-nums' : ''} ${className}`}>{children}</td>
}

export function Two({ title, sub, to }: { title: ReactNode; sub?: ReactNode; to?: string }) {
  return (
    <div className="min-w-0">
      {to ? <Link to={to} className="font-semibold text-text-base hover:text-accent hover:underline">{title}</Link> : <span className="font-semibold text-text-base">{title}</span>}
      {sub && <div className="mt-0.5 text-[13px] text-text-muted">{sub}</div>}
    </div>
  )
}

export function Pager({ summary, page, pages, onPage }: { summary: string; page: number; pages: number; onPage: (page: number) => void }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-text-muted">
      <span>{summary}</span>
      {pages > 1 && (
        <div className="flex items-center gap-3">
          <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => onPage(page - 1)}>{t('ds_previous')}</Button>
          <span>{t('ds_page', { page, pages })}</span>
          <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => onPage(page + 1)}>{t('ds_next')}</Button>
        </div>
      )}
    </div>
  )
}

// ── Form fields ───────────────────────────────────────────────────────────────

interface FieldBase { label: string; hint?: ReactNode; error?: string; wrapper?: string; hideLabel?: boolean }

function Shell({ id, label, hint, error, wrapper = '', hideLabel, children }: FieldBase & { id: string; children: ReactNode }) {
  return (
    <div className={`flex min-w-0 flex-col gap-1.5 ${wrapper}`}>
      <label htmlFor={id} className={hideLabel ? 'sr-only' : 'text-[13px] font-medium text-text-base'}>{label}</label>
      {children}
      {error ? <p id={`${id}-hint`} className="text-[13px] text-danger">{error}</p> : hint ? <p id={`${id}-hint`} className="text-[13px] text-text-muted">{hint}</p> : null}
    </div>
  )
}

const control = 'w-full min-w-0 rounded-lg border border-border bg-background px-3 py-2 text-sm text-text-base placeholder-text-subtle focus:border-primary focus:outline-none focus:ring-1 focus:ring-primary disabled:opacity-50'

export function TextField({ label, hint, error, wrapper, hideLabel, className = '', ...props }: FieldBase & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId()
  return (
    <Shell {...{ id, label, hint, error, wrapper, hideLabel }}>
      <input id={id} aria-describedby={hint || error ? `${id}-hint` : undefined} aria-invalid={error ? true : undefined}
        className={`${control} ${error ? 'border-danger' : ''} ${className}`} {...props} />
    </Shell>
  )
}

export function SelectField({ label, hint, error, wrapper, hideLabel, options, children, ...props }: FieldBase & SelectHTMLAttributes<HTMLSelectElement> & { options?: readonly (readonly [string, string])[] }) {
  const id = useId()
  return (
    <Shell {...{ id, label, hint, error, wrapper, hideLabel }}>
      <select id={id} aria-describedby={hint || error ? `${id}-hint` : undefined} className={control} {...props}>
        {options ? options.map(([value, text]) => <option key={value} value={value}>{text}</option>) : children}
      </select>
    </Shell>
  )
}

export function CheckField({ label, hint, checked, disabled, onChange }: { label: string; hint?: string; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void }) {
  const id = useId()
  return (
    <div className="flex items-start gap-2.5">
      <input id={id} type="checkbox" className="mt-0.5 h-4 w-4 accent-primary" checked={checked} disabled={disabled}
        aria-describedby={hint ? `${id}-hint` : undefined} onChange={(event) => onChange(event.target.checked)} />
      <div>
        <label htmlFor={id} className="text-sm text-text-base">{label}</label>
        {hint && <p id={`${id}-hint`} className="mt-0.5 text-[13px] text-text-muted">{hint}</p>}
      </div>
    </div>
  )
}

export function Toggle({ label, checked, disabled, onChange }: { label: string; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void }) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 shrink-0 rounded-full border transition-colors disabled:opacity-50 ${checked ? 'border-primary bg-primary' : 'border-text-subtle bg-transparent'}`}>
      <span className={`absolute left-0 top-[3px] h-4 w-4 rounded-full bg-white transition-transform ${checked ? 'translate-x-[22px]' : 'translate-x-[3px]'}`} />
    </button>
  )
}

export function Choice({ title, hint, active, onClick }: { title: string; hint: string; active: boolean; onClick: () => void }) {
  return (
    <button type="button" aria-pressed={active} onClick={onClick}
      className={`flex-1 basis-48 rounded-lg border px-4 py-3 text-left ${active ? 'border-primary bg-primary-dim' : 'border-border hover:border-primary/50'}`}>
      <span className="block text-sm font-semibold text-text-base">{title}</span>
      <span className="mt-0.5 block text-[13px] text-text-muted">{hint}</span>
    </button>
  )
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(0,140px)_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
      {items.map(([name, value]) => <div key={name} className="contents"><dt className="text-text-muted">{name}</dt><dd className="break-words text-text-base">{value}</dd></div>)}
    </dl>
  )
}

/** A search field that reports its text once typing pauses. */
export function SearchField({ value, onSearch, placeholder, wrapper }: { value: string; onSearch: (value: string) => void; placeholder: string; wrapper?: string }) {
  const { t } = useI18n()
  const [text, setText] = useState(value)
  useEffect(() => {
    if (text === value) return
    const timer = window.setTimeout(() => onSearch(text), 300)
    return () => window.clearTimeout(timer)
  }, [text, value])
  return <TextField label={t('ds_search')} type="search" maxLength={200} placeholder={placeholder} value={text} wrapper={wrapper} onChange={(event) => setText(event.target.value)} />
}

// ── Schedules ─────────────────────────────────────────────────────────────────

// 1 January 2024 was a Monday; weekday 0 is Monday in every schedule.
export const weekday = (index: number, lang: string, style: 'short' | 'long' = 'short') =>
  new Date(2024, 0, 1 + index).toLocaleDateString(lang, { weekday: style })
export const EVERY_DAY = [0, 1, 2, 3, 4, 5, 6]
export const isTime = (value: string | null) => /^([01]\d|2[0-3]):[0-5]\d$/.test(value ?? '')

export function formatDays(days: number[], lang: string): string {
  const sorted = [...days].sort()
  const range = sorted.length > 2 && sorted[sorted.length - 1] - sorted[0] === sorted.length - 1
  return range ? `${weekday(sorted[0], lang)}–${weekday(sorted[sorted.length - 1], lang)}` : sorted.map((day) => weekday(day, lang)).join(', ')
}

export function DayPicker({ days, disabled, onChange }: { days: number[]; disabled?: boolean; onChange: (days: number[]) => void }) {
  const { t, lang } = useI18n()
  return (
    <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('agent_schedule_days')}>
      {EVERY_DAY.map((day) => (
        <button type="button" key={day} aria-label={weekday(day, lang, 'long')} aria-pressed={days.includes(day)} disabled={disabled}
          onClick={() => onChange(days.includes(day) ? days.filter((value) => value !== day) : [...days, day].sort())}
          className={`min-w-11 rounded-lg border px-2.5 py-2 text-[13px] font-semibold disabled:opacity-50 ${days.includes(day) ? 'border-primary bg-primary-dim text-text-base' : 'border-border text-text-muted hover:border-primary/50'}`}>
          {weekday(day, lang)}
        </button>
      ))}
    </div>
  )
}

/** Amount with a unit; stored as minutes everywhere. */
export function IntervalField({ minutes, min = 5, max, disabled, onChange }: { minutes: number; min?: number; max: number; disabled?: boolean; onChange: (minutes: number) => void }) {
  const { t } = useI18n()
  const [unit, setUnit] = useState<60 | 1>(minutes > 0 && minutes % 60 === 0 ? 60 : 1)
  const [text, setText] = useState(String(minutes / unit))
  const valid = Number.isInteger(minutes) && minutes >= min && minutes <= max
  function change(nextText: string, nextUnit: 60 | 1) {
    setText(nextText); setUnit(nextUnit)
    onChange(nextText.trim() ? Number(nextText) * nextUnit : 0)
  }
  return (
    <div>
      <div className="flex flex-wrap gap-3">
        <TextField label={t('ds_sc_every')} type="number" min={1} value={text} disabled={disabled} wrapper="w-28" onChange={(event) => change(event.target.value, unit)} />
        <SelectField label={t('ds_sc_unit')} value={unit} disabled={disabled} wrapper="w-36" onChange={(event) => change(text, Number(event.target.value) as 60 | 1)}>
          <option value={60}>{t('ds_sc_hours')}</option><option value={1}>{t('ds_sc_minutes')}</option>
        </SelectField>
      </div>
      {!valid && !disabled && <p role="alert" className="mt-1.5 text-[13px] text-danger">{t('ds_sc_range', { min, max })}</p>}
    </div>
  )
}

export interface ScheduleValue { mode: 'interval' | 'weekly'; minutes: number; days: number[]; time: string }
export const scheduleValid = (value: ScheduleValue, max: number) => value.mode === 'weekly'
  ? value.days.length > 0 && isTime(value.time)
  : Number.isInteger(value.minutes) && value.minutes >= 5 && value.minutes <= max

export function ScheduleFields({ value, max, label, timeLabel, timeHint, disabled, onChange }: {
  value: ScheduleValue; max: number; label: string; timeLabel?: string; timeHint?: string; disabled?: boolean; onChange: (value: ScheduleValue) => void
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-3">
      <SelectField label={label} value={value.mode} disabled={disabled} wrapper="max-w-sm" onChange={(event) => onChange({ ...value, mode: event.target.value as ScheduleValue['mode'] })}>
        <option value="weekly">{t('ds_sc_weekly')}</option><option value="interval">{t('ds_sc_interval')}</option>
      </SelectField>
      {value.mode === 'interval' ? <IntervalField minutes={value.minutes} max={max} disabled={disabled} onChange={(minutes) => onChange({ ...value, minutes })} /> : <>
        <DayPicker days={value.days} disabled={disabled} onChange={(days) => onChange({ ...value, days })} />
        <TextField label={timeLabel ?? t('agent_schedule_time')} type="time" value={value.time} disabled={disabled} hint={timeHint} wrapper="max-w-[200px]"
          onChange={(event) => onChange({ ...value, time: event.target.value })} />
      </>}
    </div>
  )
}

/** "every 12 h" or "every 45 min" */
export function useIntervalText() {
  const { t } = useI18n()
  return (minutes: number) => minutes > 60 && minutes % 60 === 0 ? t('ds_sc_every_h', { count: minutes / 60 }) : t('ds_sc_every_min', { count: minutes })
}

export const errorDetail = (error: unknown): string | null => {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : null
}

export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches)
  useEffect(() => {
    const list = window.matchMedia(query)
    const update = () => setMatches(list.matches)
    update()
    list.addEventListener('change', update)
    return () => list.removeEventListener('change', update)
  }, [query])
  return matches
}
