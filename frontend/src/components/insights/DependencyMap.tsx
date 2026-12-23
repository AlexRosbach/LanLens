import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import type { TrafficMap, TrafficNode } from '../../api/insights'
import { useI18n } from '../../i18n'
import { linkClass } from '../ui/kit'
import { formatBytes, Note } from './shared'

const ROW = 46, WIDTH = 1000, BOX = 230

/** Clients on the left, systems that are both in the middle, servers on the right. */
export default function DependencyMap({ data, focus, onFocus }: { data: TrafficMap; focus: string | null; onFocus: (id: string | null) => void }) {
  const { t, lang } = useI18n()
  const edges = useMemo(() => focus ? data.edges.filter((edge) => edge.source === focus || edge.target === focus) : data.edges, [data, focus])
  const layout = useMemo(() => {
    const sent = new Map<string, number>(), served = new Map<string, number>()
    const add = (totals: Map<string, number>, id: string, bytes: number) => totals.set(id, (totals.get(id) ?? 0) + bytes)
    for (const edge of edges) { add(sent, edge.source, edge.bytes); add(served, edge.target, edge.bytes) }
    const groups: TrafficNode[][] = [[], [], []]
    for (const node of data.nodes) {
      const asClient = sent.get(node.id), asServer = served.get(node.id)
      if (asClient === undefined && asServer === undefined) continue
      // With one system selected, its clients and servers are what matters.
      if (focus) { groups[node.id === focus ? 1 : asClient !== undefined ? 0 : 2].push(node); continue }
      // Hosts that do both stand where most of their traffic is.
      const share = (asServer ?? 0) / Math.max((asClient ?? 0) + (asServer ?? 0), 1)
      groups[share <= 0.2 ? 0 : share >= 0.8 ? 2 : 1].push(node)
    }
    const columns = groups.filter((column) => column.length > 0)
    const step = (WIDTH - BOX) / Math.max(columns.length - 1, 1)
    const height = Math.max(...columns.map((column) => column.length), 1) * ROW
    const places = new Map<string, { x: number; y: number; node: TrafficNode }>()
    columns.forEach((column, index) => {
      column.sort((a, b) => b.bytes - a.bytes)
      const gap = height / Math.max(column.length, 1)
      column.forEach((node, row) => places.set(node.id, { x: index * step, y: gap * row + gap / 2, node }))
    })
    return { height, places }
  }, [data, edges, focus])
  if (data.edges.length === 0) return <Note>{t('in_none')}</Note>
  const largest = Math.max(...edges.map((edge) => edge.bytes), 1)
  const name = (node: TrafficNode) => node.internet ? t('tr_internet') : node.name
  const selected = focus ? layout.places.get(focus)?.node : undefined
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-text-muted">
        <p>{t('tr_map_hint')}{data.omitted > 0 && ` ${t('tr_map_omitted', { count: data.omitted.toLocaleString(lang) })}`}</p>
        {selected && <p className="flex gap-4">{selected.device_id && <Link className={linkClass} to={`/devices/${selected.device_id}`}>{t('pt_open_device')}</Link>}<button type="button" className={linkClass} onClick={() => onFocus(null)}>{t('tr_map_all')}</button></p>}
      </div>
      <div className="overflow-x-auto rounded-xl border border-border bg-surface p-4">
        <div className="relative min-w-[820px]" style={{ height: layout.height }} data-testid="traffic-map">
          <svg className="absolute inset-0 h-full w-full" viewBox={`0 0 ${WIDTH} ${layout.height}`} preserveAspectRatio="none" aria-hidden="true">
            {edges.map((edge) => {
              const from = layout.places.get(edge.source), to = layout.places.get(edge.target)
              if (!from || !to) return null
              const same = from.x === to.x, start = from.x + BOX, end = same ? to.x + BOX : to.x > from.x ? to.x : to.x + BOX
              const bend = same ? 60 : (end - start) / 2
              return <path key={`${edge.source}-${edge.target}`} d={`M${start},${from.y} C${start + bend},${from.y} ${same ? end + bend : end - bend},${to.y} ${end},${to.y}`} fill="none" vectorEffect="non-scaling-stroke"
                className={edge.is_new ? 'stroke-warning' : 'stroke-primary'} strokeOpacity={0.45} strokeWidth={1 + 5 * Math.sqrt(edge.bytes / largest)}><title>{edge.services.join(', ')}</title></path>
            })}
          </svg>
          {[...layout.places.values()].map(({ x, y, node }) => (
            <button type="button" key={node.id} aria-pressed={focus === node.id} onClick={() => onFocus(focus === node.id ? null : node.id)} title={`${name(node)} · ${formatBytes(node.bytes, lang)}`}
              className={`absolute flex h-9 -translate-y-1/2 flex-col justify-center rounded-lg border bg-background px-3 text-left leading-tight hover:border-primary ${focus === node.id ? 'border-primary' : 'border-border'}`}
              style={{ left: `${(x / WIDTH) * 100}%`, top: y, width: `${(BOX / WIDTH) * 100}%` }}>
              <span className="truncate text-[13px] font-semibold text-text-base">{name(node)}</span>
              {node.serves.length > 0 && <span className="truncate text-[11px] text-text-muted">{node.serves.join(', ')}</span>}
            </button>
          ))}
        </div>
      </div>
      <ul className="sr-only">{edges.map((edge) => <li key={`${edge.source}-${edge.target}`}>{[layout.places.get(edge.source), layout.places.get(edge.target)].map((item) => item ? name(item.node) : '').join(' → ')}: {edge.services.join(', ')}</li>)}</ul>
    </div>
  )
}
