import { useState, type ReactNode } from 'react'

/** Sorting a table by a click on its column header (#193). */

export type SortValue = string | number | boolean | null | undefined
export interface SortState { key: string; direction: 'asc' | 'desc' }
type Values<T> = Record<string, (row: T) => SortValue | SortValue[]>

export interface Sort {
  state: SortState | null
  toggle: (key: string) => void
  /** A sorted copy. Without an entry in `values` the column shows the field of the same name. */
  apply: <T extends object>(rows: readonly T[], values?: Values<T>) => T[]
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
const isEmpty = (value: SortValue) => value === null || value === undefined || value === ''

function compare(left: SortValue, right: SortValue): number {
  return typeof left === 'string' || typeof right === 'string' ? collator.compare(String(left), String(right)) : Number(left) - Number(right)
}

export function sortRows<T extends object>(rows: readonly T[], state: SortState | null, values: Values<T> = {}): T[] {
  if (!state) return [...rows]
  const read = values[state.key] ?? ((row: T) => (row as Record<string, SortValue>)[state.key])
  const sign = state.direction === 'asc' ? 1 : -1
  return rows.map((row) => ({ row, value: [read(row)].flat() })).sort((a, b) => {
    for (let index = 0; index < Math.max(a.value.length, b.value.length); index += 1) {
      const left = a.value[index], right = b.value[index]
      // Rows without a value stay at the end in both directions.
      if (isEmpty(left) || isEmpty(right)) {
        if (isEmpty(left) && isEmpty(right)) continue
        return isEmpty(left) ? 1 : -1
      }
      const result = compare(left, right)
      if (result) return sign * result
    }
    return 0
  }).map(({ row }) => row)
}

/** Ascending, descending, then back to the order the page starts with. */
export function useSort(onChange?: (state: SortState | null) => void, initial: SortState | null = null): Sort {
  const [state, setState] = useState(initial)
  return {
    state,
    toggle: (key) => {
      const next: SortState | null = state?.key !== key ? { key, direction: 'asc' } : state.direction === 'asc' ? { key, direction: 'desc' } : null
      setState(next)
      onChange?.(next)
    },
    apply: (rows, values) => sortRows(rows, state, values),
  }
}

/** Query parameters for lists the server sorts before it cuts them into pages. */
export const sortParams = (state: SortState | null) => state ? { sort: state.key, direction: state.direction } : {}

export const ariaSort = (sort: Sort | undefined, key?: string) =>
  !sort || !key ? undefined : sort.state?.key !== key ? 'none' : sort.state.direction === 'asc' ? 'ascending' : 'descending'

export function SortButton({ sort, sortKey, children }: { sort: Sort; sortKey: string; children: ReactNode }) {
  const direction = sort.state?.key === sortKey ? sort.state.direction : null
  return (
    <button type="button" onClick={() => sort.toggle(sortKey)} style={{ textTransform: 'inherit', textAlign: 'inherit' }}
      className="group inline-flex cursor-pointer select-none items-center gap-1.5 hover:text-text-base">
      <span>{children}</span>
      <svg className={`h-3 w-2 shrink-0 ${direction ? 'text-primary' : 'opacity-40 group-hover:opacity-80'}`} viewBox="0 0 8 12" fill="currentColor" aria-hidden="true">
        {direction !== 'desc' && <path d="M4 0l4 5H0z" />}
        {direction !== 'asc' && <path d="M4 12L0 7h8z" />}
      </svg>
    </button>
  )
}

/** A header cell for tables that are not built with `Table`. */
export function SortTh({ sort, sortKey, className, children }: { sort: Sort; sortKey: string; className?: string; children: ReactNode }) {
  return <th scope="col" className={className} aria-sort={ariaSort(sort, sortKey)}><SortButton sort={sort} sortKey={sortKey}>{children}</SortButton></th>
}
