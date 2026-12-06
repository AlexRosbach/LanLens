import type { DeviceFilterRule, FilterOperator } from '../api/dashboards'

export const BOOLEAN_FIELDS = new Set(['is_online', 'is_registered', 'is_archived', 'ignored', 'notifications_muted', 'idoit_sync_enabled'])
export const DATE_FIELDS = new Set(['first_seen', 'last_seen', 'archived_at'])
export const CATALOG_FIELD = 'application_idoit_catalog'
export const NUMBER_FIELDS = new Set(['id', 'segment_id'])
const textOperators: FilterOperator[] = ['contains', 'not_contains', 'is', 'is_not', 'starts_with', 'ends_with', 'is_empty', 'is_not_empty', 'in']
const orderedOperators: FilterOperator[] = ['is', 'is_not', 'gt', 'gte', 'lt', 'lte', 'is_empty', 'is_not_empty']

export function operatorsFor(field: string): FilterOperator[] {
  if (field === CATALOG_FIELD) return ['is', 'is_not', 'in']
  if (BOOLEAN_FIELDS.has(field)) return ['is', 'is_not']
  if (NUMBER_FIELDS.has(field)) return [...orderedOperators, 'in']
  if (DATE_FIELDS.has(field)) return orderedOperators
  return textOperators
}

export function ruleForField(field: string, previousOperator: FilterOperator): DeviceFilterRule {
  const allowed = operatorsFor(field)
  const operator = allowed.includes(previousOperator) ? previousOperator : allowed[0]
  return { field, operator, value: field === CATALOG_FIELD ? (operator === 'in' ? ['missing'] : 'missing') : BOOLEAN_FIELDS.has(field) ? true : '' }
}

export function filterInputType(rule: DeviceFilterRule): 'text' | 'number' | 'datetime-local' {
  if (rule.operator === 'in') return 'text'
  return DATE_FIELDS.has(rule.field) ? 'datetime-local' : NUMBER_FIELDS.has(rule.field) ? 'number' : 'text'
}

export function inputValue(rule: DeviceFilterRule): string {
  if (Array.isArray(rule.value)) return rule.value.join(', ')
  const value = String(rule.value ?? '')
  if (!DATE_FIELDS.has(rule.field) || !value || !/(Z|[+-]\d\d:\d\d)$/.test(value)) return value
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

export function apiFilters(filters: DeviceFilterRule[]): DeviceFilterRule[] {
  return filters.map(rule => {
    if (!DATE_FIELDS.has(rule.field) || ['is_empty', 'is_not_empty'].includes(rule.operator) || !rule.value) return rule
    const date = new Date(String(rule.value))
    return Number.isFinite(date.getTime()) ? { ...rule, value: date.toISOString() } : rule
  })
}
