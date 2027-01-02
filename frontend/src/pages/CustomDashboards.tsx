import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import Card from '../components/ui/Card'
import Button from '../components/ui/Button'
import Input from '../components/ui/Input'
import Spinner from '../components/ui/Spinner'
import { dashboardsApi, type CustomDashboard, type DashboardPreview, type DeviceFilterRule, type FilterOperator, type SavedDeviceQuery } from '../api/dashboards'
import { SortTh, useSort } from '../components/ui/sorting'
import { useI18n } from '../i18n'
import type { ApplicationCatalogCounts } from '../api/inventory'
import { ApplicationCatalogLabel, ApplicationCatalogSummary, CATALOG_STATES } from '../components/inventory/ApplicationCatalogStatus'
import { apiFilters, CATALOG_FIELD, BOOLEAN_FIELDS, filterInputType, inputValue, operatorsFor, ruleForField } from '../utils/dashboardFilters'

const FIELDS = [
  ['label', 'Label'], ['hostname', 'Hostname'], ['preferred_name', 'Preferred name'], ['ip_address', 'IP address'], ['mac_address', 'MAC address'],
  ['device_class', 'Device class'], ['vendor', 'Vendor'], ['vendor_override', 'Manufacturer override'], ['purpose', 'Purpose'], ['description', 'Description'],
  ['location', 'Location'], ['responsible', 'Responsible'], ['password_location', 'Password location'], ['os_info', 'Operating system'], ['kernel_version', 'Kernel version'],
  ['asset_tag', 'Asset tag'], ['notes', 'Notes'], ['cmdb_id', 'CMDB ID'], ['segment_id', 'Segment ID'], ['id', 'Device ID'],
  ['idoit_sysid', 'i-doit SYSID'], ['application', 'Installed application'], [CATALOG_FIELD, 'Installed application: i-doit catalog'],
  ['is_online', 'Online'], ['is_registered', 'Registered'], ['is_archived', 'Archived'], ['ignored', 'Ignored'], ['notifications_muted', 'Notifications muted'], ['idoit_sync_enabled', 'i-doit sync enabled'],
  ['first_seen', 'First seen'], ['last_seen', 'Last seen'], ['archived_at', 'Archived at'],
] as const
const OPERATORS: Array<[FilterOperator, string]> = [
  ['contains', 'contains'], ['not_contains', 'does not contain'], ['is', 'is'], ['is_not', 'is not'], ['starts_with', 'starts with'], ['ends_with', 'ends with'],
  ['is_empty', 'is empty'], ['is_not_empty', 'is not empty'], ['gt', 'is greater than'], ['gte', 'is at least'], ['lt', 'is less than'], ['lte', 'is at most'], ['in', 'is one of'],
]

const emptyRule = (): DeviceFilterRule => ({ field: 'is_online', operator: 'is', value: true })

function errorMessage(error: unknown, fallback: string): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map(item => typeof item?.msg === 'string' ? item.msg : '').filter(Boolean).join('; ') || fallback
  return fallback
}

// The catalog column holds counts per state; everything else is a plain value.
const columnValue = (value: unknown) => value !== null && typeof value === 'object' ? Object.values(value).map(Number) : value as string | number | boolean | null | undefined

export default function CustomDashboards() {
  const { t } = useI18n()
  const fieldLabel = (key: string, fallback: string) => key === CATALOG_FIELD ? t('dashboard_catalog_field') : fallback
  const [dashboards, setDashboards] = useState<CustomDashboard[]>([])
  const [queries, setQueries] = useState<SavedDeviceQuery[]>([])
  const [selected, setSelected] = useState<CustomDashboard | null>(null)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [filters, setFilters] = useState<DeviceFilterRule[]>([emptyRule()])
  const [columns, setColumns] = useState<string[]>(['location', 'responsible', 'idoit_sysid'])
  const [limit, setLimit] = useState(1000)
  const [preview, setPreview] = useState<DashboardPreview | null>(null)
  const [loading, setLoading] = useState(true)
  const sort = useSort()
  const [saving, setSaving] = useState(false)
  const [queryName, setQueryName] = useState('')

  const dirty = useMemo(() => name.trim().length > 0, [name])
  const load = async () => {
    setLoading(true)
    try {
      const [nextDashboards, nextQueries] = await Promise.all([dashboardsApi.list(), dashboardsApi.listQueries()])
      setDashboards(nextDashboards); setQueries(nextQueries)
    } catch { toast.error('Could not load custom dashboards') } finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])

  const choose = async (dashboard: CustomDashboard) => {
    setSelected(dashboard); setName(dashboard.name); setDescription(dashboard.description || ''); setFilters(dashboard.filters.length ? dashboard.filters : []); setColumns(dashboard.columns || []); setPreview(null)
    try { setPreview(await dashboardsApi.previewSaved(dashboard.id, limit)) } catch { toast.error('Could not load dashboard results') }
  }
  const newDashboard = () => { setSelected(null); setName(''); setDescription(''); setFilters([emptyRule()]); setColumns(['location', 'responsible', 'idoit_sysid']); setPreview(null) }
  const updateRule = (index: number, patch: Partial<DeviceFilterRule>) => setFilters(current => current.map((rule, i) => i === index ? { ...rule, ...patch } : rule))
  const runPreview = async () => {
    setPreview(null)
    try { setPreview(await dashboardsApi.preview(apiFilters(filters), limit, columns)) } catch (error) { toast.error(errorMessage(error, 'The filter is not valid')) }
  }
  const saveDashboard = async () => {
    if (!name.trim()) return toast.error('Give the dashboard a name')
    setSaving(true)
    try {
      const payload = { name: name.trim(), description: description.trim() || null, filters: apiFilters(filters), columns }
      const saved = selected ? await dashboardsApi.update(selected.id, payload) : await dashboardsApi.create(payload)
      setSelected(saved); await load(); await runPreview(); toast.success(selected ? 'Dashboard updated' : 'Dashboard saved')
    } catch (error) { toast.error(errorMessage(error, 'Could not save dashboard')) } finally { setSaving(false) }
  }
  const saveQuery = async () => {
    if (!queryName.trim()) return toast.error('Give the saved filter a name')
    try { await dashboardsApi.createQuery({ name: queryName.trim(), filters: apiFilters(filters) }); setQueryName(''); await load(); toast.success('Filter saved') } catch (error) { toast.error(errorMessage(error, 'Could not save filter')) }
  }
  const deleteSelected = async () => {
    if (!selected || !window.confirm(`Delete dashboard “${selected.name}”?`)) return
    await dashboardsApi.remove(selected.id); newDashboard(); await load(); toast.success('Dashboard removed')
  }
  const selectQuery = async (query: SavedDeviceQuery) => {
    setFilters(query.filters)
    try { setPreview(await dashboardsApi.preview(query.filters, limit, columns)) } catch { toast.error('The saved filter is not valid') }
  }

  if (loading) return <div className="flex justify-center py-16"><Spinner size="lg" /></div>
  return <div className="flex flex-col gap-5">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div><h1 className="text-2xl font-bold text-text-base">Custom dashboards</h1><p className="mt-1 text-sm text-text-subtle">Build Jira-style device filters, preview them live, and save them as reusable dashboards.</p></div>
      <Button onClick={newDashboard}>New dashboard</Button>
    </div>
    <Card className="space-y-4"><div className="flex flex-wrap items-center justify-between gap-2"><div><h2 className="font-semibold text-text-base">Saved dashboards</h2><p className="text-xs text-text-subtle">Choose a view or start from a saved filter without leaving the workspace.</p></div><span className="rounded-full bg-surface2 px-2 py-1 text-xs text-text-subtle">{dashboards.length} saved</span></div>
      <div className="flex gap-2 overflow-x-auto pb-1">{dashboards.length === 0 ? <p className="py-2 text-sm text-text-subtle">No saved dashboards yet.</p> : dashboards.map(dashboard => <button key={dashboard.id} onClick={() => void choose(dashboard)} className={`min-w-52 shrink-0 rounded-lg border px-3 py-2.5 text-left transition-colors ${selected?.id === dashboard.id ? 'border-primary bg-primary-dim text-primary' : 'border-border hover:bg-surface2 text-text-base'}`}><span className="block text-sm font-medium">{dashboard.name}</span>{dashboard.description && <span className="mt-0.5 block truncate text-xs text-text-subtle">{dashboard.description}</span>}</button>)}</div>
      <div className="border-t border-border pt-3"><div className="flex flex-wrap items-center gap-2"><h3 className="mr-1 text-xs font-semibold uppercase tracking-wide text-text-subtle">Saved filters</h3>{queries.length === 0 ? <p className="text-xs text-text-subtle">Save a filter below to reuse it.</p> : queries.map(query => <span key={query.id} className="inline-flex items-center gap-1 rounded-md bg-surface2 px-2 py-1 text-xs"><button onClick={() => void selectQuery(query)} className="hover:text-primary">{query.name}</button><button aria-label={`Remove ${query.name}`} onClick={async () => { await dashboardsApi.removeQuery(query.id); await load() }} className="text-text-subtle hover:text-danger">×</button></span>)}</div></div>
    </Card>
    <div className="flex flex-col gap-5">
        <Card><div className="grid gap-3 md:grid-cols-2"><div><label className="mb-1 block text-sm text-text-subtle">Dashboard name</label><Input value={name} onChange={e => setName(e.target.value)} placeholder="e.g. Production servers" /></div><div><label className="mb-1 block text-sm text-text-subtle">Description</label><Input value={description} onChange={e => setDescription(e.target.value)} placeholder="Optional context" /></div></div>
          <div className="mt-5 flex items-center justify-between"><div><h2 className="font-semibold text-text-base">Filter builder</h2><p className="text-xs text-text-subtle">Every stored device field can be combined with AND logic.</p></div><button disabled={filters.length >= 30} onClick={() => setFilters(current => [...current, emptyRule()])} className="rounded-lg border border-border px-3 py-1.5 text-sm text-text-muted hover:bg-surface2">+ Add filter</button></div>
          <div className="mt-3 flex flex-col gap-2">{filters.length === 0 && <p className="rounded-lg bg-surface2 px-3 py-2 text-sm text-text-subtle">No filters: this dashboard includes every device.</p>}{filters.map((rule, index) => { const isBoolean = BOOLEAN_FIELDS.has(rule.field); const isEmpty = rule.operator === 'is_empty' || rule.operator === 'is_not_empty'; const inputType = filterInputType(rule); return <div key={index} className="grid gap-2 rounded-lg border border-border bg-surface2/50 p-2 md:grid-cols-[minmax(150px,1fr)_minmax(150px,1fr)_minmax(170px,1fr)_auto]"><select className="rounded-md border border-border bg-surface px-2 py-2 text-sm" value={rule.field} aria-label={`Filter ${index + 1} field`} onChange={e => updateRule(index, ruleForField(e.target.value, rule.operator))}>{FIELDS.map(([key, label]) => <option key={key} value={key}>{fieldLabel(key, label)}</option>)}</select><select className="rounded-md border border-border bg-surface px-2 py-2 text-sm" aria-label={`Filter ${index + 1} operator`} value={rule.operator} onChange={e => { const operator = e.target.value as FilterOperator; updateRule(index, { operator, ...(rule.field === CATALOG_FIELD ? { value: operator === 'in' ? (Array.isArray(rule.value) ? rule.value : [String(rule.value || 'missing')]) : (Array.isArray(rule.value) ? rule.value[0] || 'missing' : rule.value) } : {}) }) }}>{OPERATORS.filter(([operator]) => operatorsFor(rule.field).includes(operator)).map(([operator, label]) => <option key={operator} value={operator}>{label}</option>)}</select>{isEmpty ? <div className="px-2 py-2 text-sm text-text-subtle">No value needed</div> : isBoolean ? <select className="rounded-md border border-border bg-surface px-2 py-2 text-sm" value={String(rule.value)} onChange={e => updateRule(index, { value: e.target.value === 'true' })}><option value="true">Yes</option><option value="false">No</option></select> : rule.field === CATALOG_FIELD ? <select multiple={rule.operator === 'in'} className="rounded-md border border-border bg-surface px-2 py-2 text-sm" aria-label={`Filter ${index + 1} value`} value={rule.operator === 'in' ? (Array.isArray(rule.value) ? rule.value.map(String) : String(rule.value || '').split(',').map(value => value.trim())) : String(rule.value || 'unknown')} onChange={event => updateRule(index, { value: rule.operator === 'in' ? Array.from(event.target.selectedOptions, option => option.value) : event.target.value })}>{CATALOG_STATES.map(state => <option key={state} value={state}><ApplicationCatalogLabel state={state} /></option>)}</select> : <Input type={inputType} aria-label={`Filter ${index + 1} value`}  value={inputValue(rule)} onChange={e => updateRule(index, { value: e.target.value })} placeholder={rule.operator === 'in' ? 'Value 1, Value 2' : 'Value'} /> }<button onClick={() => setFilters(current => current.filter((_, i) => i !== index))} className="px-2 text-text-subtle hover:text-danger" aria-label="Remove filter">×</button></div>})}</div>
          {filters.some(rule => rule.field === CATALOG_FIELD) && <p className="mt-2 text-xs text-text-subtle">{t('dashboard_catalog_hint')}</p>}
          <div className="mt-4 rounded-lg border border-border p-3"><div className="flex flex-wrap items-center justify-between gap-2"><div><h3 className="text-sm font-medium text-text-base">List columns</h3><p className="text-xs text-text-subtle">Select up to 20 inventory columns to show beside every matching device.</p></div><label className="text-sm text-text-muted">Results <select value={limit} onChange={e => setLimit(Number(e.target.value))} className="ml-2 rounded-md border border-border bg-surface px-2 py-1"><option value={100}>100</option><option value={500}>500</option><option value={1000}>1,000</option><option value={5000}>5,000</option></select></label></div><div className="mt-3 flex flex-wrap gap-x-4 gap-y-2">{FIELDS.map(([key, label]) => <label key={key} className="inline-flex items-center gap-1.5 text-xs text-text-muted"><input type="checkbox" checked={columns.includes(key)} disabled={columns.length >= 20 && !columns.includes(key)} onChange={e => setColumns(current => e.target.checked ? [...current, key] : current.filter(column => column !== key))} />{fieldLabel(key, label)}</label>)}</div></div>
          <div className="mt-4 flex flex-wrap gap-2"><Button onClick={() => void runPreview()}>Run filter</Button><Button onClick={() => void saveDashboard()} loading={saving} disabled={!dirty}>Save dashboard</Button>{selected && <button onClick={() => void deleteSelected()} className="rounded-lg px-3 py-2 text-sm text-danger hover:bg-danger/10">Delete</button>}<div className="ml-auto flex gap-2"><Input value={queryName} onChange={e => setQueryName(e.target.value)} placeholder="Save filter as…" className="w-44" /><button onClick={() => void saveQuery()} className="rounded-lg border border-border px-3 py-2 text-sm text-text-muted hover:bg-surface2">Save filter</button></div></div>
        </Card>
      {preview && <><div className="grid grid-cols-2 gap-3 sm:grid-cols-4">{[['Matches', preview.total, 'text-text-base'], ['Online', preview.online, 'text-success'], ['Offline', preview.offline, 'text-danger'], ['Registered', preview.registered, 'text-primary']].map(([label, value, color]) => <Card key={String(label)} className="py-4"><p className="text-xs text-text-subtle">{label}</p><p className={`mt-1 text-2xl font-bold ${color}`}>{value}</p></Card>)}</div><Card><div className="flex items-center justify-between"><h2 className="font-semibold text-text-base">Filtered devices</h2><span className="text-xs text-text-subtle">Showing {preview.devices.length.toLocaleString()} of {preview.total.toLocaleString()}</span></div><div className="mt-3 overflow-x-auto overscroll-x-contain"><table className="min-w-max w-full text-left text-sm"><thead className="border-b border-border text-xs uppercase text-text-subtle"><tr><SortTh sort={sort} sortKey="name" className="px-2 py-2">Device</SortTh><SortTh sort={sort} sortKey="ip_address" className="px-2 py-2">IP</SortTh><SortTh sort={sort} sortKey="device_class" className="px-2 py-2">Class</SortTh>{preview.columns.map(column => <SortTh key={column} sort={sort} sortKey={`value:${column}`} className="px-2 py-2">{fieldLabel(column, FIELDS.find(([key]) => key === column)?.[1] || column)}</SortTh>)}<SortTh sort={sort} sortKey="is_online" className="px-2 py-2">Status</SortTh></tr></thead><tbody>{sort.apply(preview.devices, Object.fromEntries(preview.columns.map(column => [`value:${column}`, (device: DashboardPreview['devices'][number]) => columnValue(device.values[column])]))).map(device => <tr key={device.id} className="border-b border-border/60 hover:bg-surface2"><td className="px-2 py-2"><Link to={`/devices/${device.id}`} className="font-medium text-primary hover:underline">{device.name}</Link><span className="ml-2 text-xs text-text-subtle">{device.mac_address}</span></td><td className="px-2 py-2 text-text-muted">{device.ip_address || '—'}</td><td className="px-2 py-2 text-text-muted">{device.device_class}</td>{preview.columns.map(column => <td key={column} className={column === CATALOG_FIELD ? 'min-w-52 px-2 py-2 text-text-muted' : 'max-w-xs truncate px-2 py-2 text-text-muted'} title={column === CATALOG_FIELD ? undefined : String(device.values[column] ?? '')}>{column === CATALOG_FIELD ? <ApplicationCatalogSummary counts={device.values[column] as ApplicationCatalogCounts | undefined} /> : typeof device.values[column] === 'boolean' ? (device.values[column] ? 'Yes' : 'No') : String(device.values[column] ?? '—')}</td>)}<td className={`px-2 py-2 font-medium ${device.is_online ? 'text-success' : 'text-danger'}`}>{device.is_online ? 'Online' : 'Offline'}</td></tr>)}{preview.devices.length === 0 && <tr><td colSpan={4 + preview.columns.length} className="px-2 py-6 text-center text-text-subtle">No devices match this filter.</td></tr>}</tbody></table></div></Card></>}
    </div>
  </div>
}
