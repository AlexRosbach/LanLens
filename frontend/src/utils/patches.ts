import { parseDateStr } from './formatters'

/**
 * Windows Update and rpm record UTC (marked with Z). apt records the local time
 * of the server without a zone, and some entries only have a day: these are
 * shown exactly as recorded.
 */
export function formatPatchTime(value: string | null | undefined, lang: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}:\d{2}))?/.exec(value ?? '')
  if (!value || !match) return value || '–'
  const [, year, month, day, recorded] = match
  const utc = Boolean(recorded) && value.endsWith('Z')
  const date = utc ? parseDateStr(value) : new Date(Number(year), Number(month) - 1, Number(day))
  const text = date.toLocaleDateString(lang, { day: '2-digit', month: '2-digit', year: 'numeric' })
  const time = utc ? date.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }) : recorded
  return time ? `${text}, ${time}` : text
}
