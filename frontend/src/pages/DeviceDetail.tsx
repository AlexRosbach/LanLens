import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { devicesApi, type Device } from '../api/devices'
import DeviceClassIcon from '../components/devices/DeviceClassIcon'
import EditDrawer from '../components/devices/detail/EditDrawer'
import CertificatesTab from '../components/devices/detail/CertificatesTab'
import FindingsTab from '../components/devices/detail/FindingsTab'
import HistoryTab from '../components/devices/detail/HistoryTab'
import NetworkTab from '../components/devices/detail/NetworkTab'
import OverviewTab from '../components/devices/detail/OverviewTab'
import PatchesTab from '../components/devices/detail/PatchesTab'
import SourcesTab from '../components/devices/detail/SourcesTab'
import { useDeviceScan } from '../components/devices/detail/useDeviceScan'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import { buttonLink, Icon } from '../components/ui/kit'
import Spinner from '../components/ui/Spinner'
import { useI18n } from '../i18n'
import { buildSshUri, buildWebLinks } from '../utils/connectionUtils'
import { formatDeviceLabel } from '../utils/formatters'

const TABS = ['overview', 'hardware', 'software', 'patches', 'certificates', 'network', 'history', 'sources'] as const

export default function DeviceDetail() {
  const { id } = useParams()
  const { t } = useI18n()
  const [device, setDevice] = useState<Device | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!id) return
    let active = true
    setLoading(true); setDevice(null)
    devicesApi.get(Number(id)).then(async (loaded) => {
      let current = loaded
      try {
        await devicesApi.markViewed(loaded.id)
        if (!loaded.is_registered) current = await devicesApi.update(loaded.id, { is_registered: true })
      } catch {
        // best effort
      }
      if (active) setDevice(current)
    }).catch(() => {}).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [id])

  if (loading) return <div className="flex justify-center py-16"><Spinner size="lg" /></div>
  if (!device) return <p className="text-text-muted">{t('device_not_found')}</p>
  return <DevicePage key={device.id} device={device} onDevice={setDevice} />
}

function DevicePage({ device, onDevice }: { device: Device; onDevice: (device: Device) => void }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const tab = TABS.find((name) => name === params.get('tab')) ?? 'overview'
  const [editing, setEditing] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const reload = useCallback(async () => { onDevice(await devicesApi.get(device.id)) }, [device.id, onDevice])
  const scan = useDeviceScan(device.id, device.vsphere_inventory ?? [], reload)

  async function refresh() {
    setRefreshing(true)
    try {
      const updated = await devicesApi.refreshStatus(device.id)
      onDevice(updated)
      toast.success(t(updated.is_online ? 'device_status_online' : 'device_status_offline'))
    } catch { toast.error(t('device_status_refresh_failed')) } finally { setRefreshing(false) }
  }
  async function archive() {
    if (device.is_archived || !window.confirm(t('device_archive_confirm'))) return
    try { onDevice(await devicesApi.archive(device.id)); toast.success(t('device_archived')) } catch { toast.error(t('device_archive_failed')) }
  }
  async function remove() {
    if (!window.confirm(t('device_delete_confirm'))) return
    try { await devicesApi.delete(device.id); toast.success(t('device_removed')); navigate('/') } catch { toast.error(t('device_delete_failed')) }
  }

  const labels = { overview: t('dv_tab_overview'), hardware: t('dv_tab_hardware'), software: t('dv_tab_software'), patches: t('dv_tab_patches'), certificates: t('ce_tab_list'), network: t('dv_tab_network'), history: t('dv_tab_history'), sources: t('dv_tab_sources') }
  const os = 'effective_os_info' in device ? device.effective_os_info : device.os_info
  const viaVmwareOnly = device.is_online && device.reachability_sources?.includes('vmware') && !device.reachability_sources.includes('network')
  return (
    <div className="mx-auto max-w-[1280px] space-y-5">
      <header className="space-y-3.5">
        <Link to="/" className="text-sm text-accent hover:underline">{t('dv_all_devices')}</Link>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 items-start gap-4">
            <span className="hidden h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-border bg-surface sm:flex"><DeviceClassIcon deviceClass={device.device_class} className="h-6 w-6" /></span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="min-w-0 break-words text-2xl font-bold leading-tight tracking-tight text-text-base">{formatDeviceLabel(device, t('ip_only_host'))}</h1>
                <Badge variant={device.is_online ? 'success' : 'danger'}>{t(device.is_online ? 'badge_online' : 'badge_offline')}</Badge>
                {device.is_archived && <Badge>{t('device_archived')}</Badge>}
                {device.is_dhcp && <Badge variant="primary">{t('badge_dhcp')}</Badge>}
              </div>
              <p className="mt-1 break-words text-sm text-text-muted">{[device.device_class, os, device.ip_address ?? t('no_ip'), device.segment_name].filter(Boolean).join(' · ')}</p>
              {viaVmwareOnly && <p className="mt-0.5 text-[13px] text-text-muted">{t('online_via_vmware')}</p>}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <MainConnection device={device} />
            <Button variant="outline" onClick={() => setEditing(true)}>{t('edit')}</Button>
            <Button variant="outline" loading={refreshing} onClick={refresh}><Icon name="refresh" />{t('refresh_status')}</Button>
            <MoreMenu items={[
              { label: t(device.is_archived ? 'device_already_archived' : 'archive_device'), hint: t('archive_device_warning'), disabled: Boolean(device.is_archived), run: archive },
              { label: t('delete_device'), hint: t('delete_device_warning'), danger: true, run: remove },
            ]} />
          </div>
        </div>
        <nav aria-label={t('dv_tabs')} className="flex gap-6 overflow-x-auto border-b border-border">
          {TABS.filter((name) => name !== 'certificates' || tab === name || scan.findings.some((item) => item.finding_type === 'certificate')).map((name) => (
            <Link key={name} to={`/devices/${device.id}${name === 'overview' ? '' : `?tab=${name}`}`} replace aria-current={tab === name ? 'page' : undefined}
              className={`-mb-px whitespace-nowrap border-b-2 px-0.5 py-2.5 text-[15px] font-semibold ${tab === name ? 'border-primary text-text-base' : 'border-transparent text-text-muted hover:text-text-base'}`}>{labels[name]}</Link>
          ))}
        </nav>
      </header>
      {tab === 'overview' && <OverviewTab device={device} scan={scan} onDevice={onDevice} onEdit={() => setEditing(true)} />}
      {tab === 'network' && <NetworkTab device={device} onDevice={onDevice} />}
      {tab === 'history' && <HistoryTab deviceId={device.id} />}
      {tab !== 'overview' && tab !== 'network' && tab !== 'history' && (scan.loading ? <p className="text-sm text-text-muted">{t('loading')}</p> : <>
        {(tab === 'hardware' || tab === 'software') && <FindingsTab key={tab} kind={tab} scan={scan} device={device} />}
        {tab === 'patches' && <PatchesTab scan={scan} />}
        {tab === 'certificates' && <CertificatesTab scan={scan} />}
        {tab === 'sources' && <SourcesTab scan={scan} />}
      </>)}
      {editing && <EditDrawer device={device} onClose={() => setEditing(false)} onSaved={(updated) => { onDevice(updated); setEditing(false) }} />}
    </div>
  )
}

/** The most direct way into the device; all others are listed in the overview. */
function MainConnection({ device }: { device: Device }) {
  const { t } = useI18n()
  const { ip_address: ip, latest_scan: scan } = device
  if (ip && scan?.ssh_available) return <a className={buttonLink.primary} href={buildSshUri(ip)}>{t('dv_connect', { name: 'SSH' })}</a>
  if (ip && scan?.rdp_available) return <a className={buttonLink.primary} href={devicesApi.getRdpUrl(device.id)} download>{t('dv_connect', { name: 'RDP' })}</a>
  const web = ip && scan ? buildWebLinks(ip, scan.open_ports)[0] : undefined
  return web ? <a className={buttonLink.primary} href={web.url} target="_blank" rel="noopener noreferrer">{t('dv_open', { name: web.label })}</a> : null
}

function MoreMenu({ items }: { items: { label: string; hint: string; danger?: boolean; disabled?: boolean; run: () => void }[] }) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const outside = (event: Event) => { if (!box.current?.contains(event.target as Node)) setOpen(false) }
    const escape = (event: globalThis.KeyboardEvent) => { if (event.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', outside); document.addEventListener('keydown', escape)
    return () => { document.removeEventListener('mousedown', outside); document.removeEventListener('keydown', escape) }
  }, [open])
  return (
    <div ref={box} className="relative">
      <Button variant="outline" aria-label={t('dv_more')} aria-expanded={open} onClick={() => setOpen((value) => !value)}>
        <svg className="h-5 w-5" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.7" /><circle cx="12" cy="12" r="1.7" /><circle cx="19" cy="12" r="1.7" /></svg>
      </Button>
      {open && (
        <div className="absolute right-0 z-30 mt-2 w-72 max-w-[calc(100vw-2rem)] rounded-xl border border-border bg-surface p-1.5 shadow-2xl">
          {items.map((item) => (
            <button key={item.label} type="button" disabled={item.disabled} aria-label={item.label} onClick={() => { setOpen(false); item.run() }} className="block w-full rounded-lg px-3 py-2.5 text-left hover:bg-surface2 disabled:opacity-60">
              <span className={`block text-sm font-medium ${item.danger ? 'text-danger' : 'text-text-base'}`}>{item.label}</span>
              <span className="mt-0.5 block text-[13px] text-text-muted">{item.hint}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
