import { useState } from 'react'
import toast from 'react-hot-toast'
import { devicesApi, type Device, type DeviceUpdate } from '../../../api/devices'
import { useI18n } from '../../../i18n'
import { useUiSettingsStore } from '../../../store/uiSettingsStore'
import { formatDeviceLabel } from '../../../utils/formatters'
import Button from '../../ui/Button'
import Drawer from '../../ui/Drawer'
import { CheckField, SelectField, TextField } from '../../ui/kit'
import { DEVICE_CLASSES } from '../DeviceClassIcon'

const TEXTS = ['label', 'purpose', 'description', 'location', 'responsible', 'password_location', 'os_info', 'kernel_version', 'asset_tag', 'notes', 'cmdb_id', 'idoit_sysid', 'vendor_override'] as const
type Texts = Record<typeof TEXTS[number], string>
const OWN = '__own__'

const texts = (device: Device) => Object.fromEntries(TEXTS.map((key) => [key, device[key] ?? ''])) as Texts

export default function EditDrawer({ device, onClose, onSaved }: { device: Device; onClose: () => void; onSaved: (device: Device) => void }) {
  const { t } = useI18n()
  const showCmdbIntegrations = useUiSettingsStore((state) => state.showCmdbIntegrations)
  const [form, setForm] = useState<Texts>(() => texts(device))
  const [deviceClass, setDeviceClass] = useState(device.device_class)
  const [own, setOwn] = useState(!DEVICE_CLASSES.includes(device.device_class))
  const [muted, setMuted] = useState(Boolean(device.notifications_muted))
  const [saving, setSaving] = useState(false)
  const set = (change: Partial<Texts>) => setForm((current) => ({ ...current, ...change }))
  const field = (key: keyof Texts) => ({ value: form[key], onChange: (event: { target: { value: string } }) => set({ [key]: event.target.value }) })
  const area = (key: 'description' | 'notes', placeholder: string) => (
    <label className="flex flex-col gap-1.5 text-[13px] font-medium text-text-base">{t(key)}
      <textarea rows={3} placeholder={placeholder} {...field(key)} className="resize-y rounded-lg border border-border bg-background px-3 py-2 text-sm font-normal text-text-base placeholder-text-subtle focus:border-primary focus:outline-none" />
    </label>
  )

  async function save() {
    setSaving(true)
    const clean = (value: string) => value.trim() || null
    const { kernel_version, ...rest } = form
    const data: DeviceUpdate = {
      ...Object.fromEntries(Object.entries(rest).map(([key, value]) => [key, clean(value)])), device_class: deviceClass.trim() || 'Unknown', is_registered: true,
      // A scan may have updated the kernel while this panel was open.
      ...(clean(kernel_version) !== (device.kernel_version || null) ? { kernel_version: clean(kernel_version) } : {}),
      ...(muted !== Boolean(device.notifications_muted) ? { notifications_muted: muted } : {}),
    }
    try {
      onSaved(await devicesApi.update(device.id, data))
      toast.success(t('device_updated'))
    } catch {
      toast.error(t('save_failed'))
      setSaving(false)
    }
  }
  async function generate() {
    try {
      const updated = await devicesApi.generateCmdbId(device.id)
      set({ cmdb_id: updated.cmdb_id ?? '' })
      toast.success(t('cmdb_id_generated', { id: updated.cmdb_id ?? '' }))
    } catch { toast.error(t('failed_generate_cmdb_id')) }
  }

  return (
    <Drawer title={t('dv_edit_title', { name: formatDeviceLabel(device, t('ip_only_host')) })} subtitle={t('dv_edit_hint')} onClose={onClose} footer={<>
      <Button variant="outline" onClick={onClose}>{t('cancel')}</Button><Button onClick={save} loading={saving}>{t('save')}</Button>
    </>}>
      <TextField label={t('label')} placeholder={t('device_label_placeholder')} {...field('label')} />
      <SelectField label={t('device_class')} value={own ? OWN : deviceClass} onChange={(event) => { const value = event.target.value; setOwn(value === OWN); setDeviceClass(value === OWN ? '' : value) }}>
        {DEVICE_CLASSES.map((name) => <option key={name} value={name}>{name}</option>)}
        <option value={OWN}>{t('dv_edit_custom')}</option>
      </SelectField>
      {own && <TextField label={t('custom_device_class')} placeholder={t('custom_device_class_placeholder')} value={deviceClass} onChange={(event) => setDeviceClass(event.target.value)} />}
      <TextField label={t('purpose')} placeholder={t('purpose_placeholder')} {...field('purpose')} />
      <div className="grid gap-4 sm:grid-cols-2">
        <TextField label={t('responsible')} placeholder={t('responsible_placeholder')} {...field('responsible')} />
        <TextField label={t('location')} placeholder={t('location_placeholder')} {...field('location')} />
        <TextField label={t('asset_tag')} placeholder={t('asset_tag_placeholder')} {...field('asset_tag')} />
        <TextField label={t('password_location')} placeholder={t('password_location_placeholder')} {...field('password_location')} />
      </div>
      <div className="flex items-end gap-2">
        <TextField label={t('cmdb_id')} placeholder="DEV-0001" wrapper="flex-1" {...field('cmdb_id')} />
        <Button variant="outline" onClick={generate}>{t('generate')}</Button>
      </div>
      {showCmdbIntegrations && device.idoit_enabled && <TextField label={t('idoit_sysid')} placeholder="SYSID_12345" {...field('idoit_sysid')} />}
      <TextField label={t('manufacturer_override')} placeholder={device.vendor_detected ?? t('vendor_unknown')} hint={t('manufacturer_override_hint')} {...field('vendor_override')} />
      <div className="grid gap-4 sm:grid-cols-2">
        <TextField label={t('os_info')} placeholder={t('os_info_placeholder')} {...field('os_info')} />
        <TextField label={t('kernel_version')} placeholder={t('kernel_version_placeholder')} {...field('kernel_version')} />
      </div>
      {area('description', t('description_placeholder'))}
      {area('notes', t('notes_placeholder'))}
      <CheckField label={t('dv_muted')} checked={muted} onChange={setMuted} />
    </Drawer>
  )
}
