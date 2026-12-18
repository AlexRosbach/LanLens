import type { VsphereDeviceObservation } from '../api/devices'
import type { TranslationKey } from '../i18n'

type Translate = (key: TranslationKey, values?: Record<string, string | number>) => string
interface Adapter { label?: string; type?: string; mac?: string; network?: string; driver?: string; speed_mbit?: number }

/** Facts VMware reports about a VM or an ESXi host. Absent values were not reported. */
export interface VmwareHardware {
  vendor?: string; model?: string; serial?: string; asset_tag?: string
  cpu_model?: string; cpu_sockets?: number; cpu_threads?: number; cpu_mhz?: number; cores_per_socket?: number
  bios_version?: string; bios_date?: string; os_version?: string; os_build?: string
  firmware?: string; secure_boot?: boolean; tpm?: boolean; hardware_version?: string; tools_version?: string
  nics?: Adapter[]; controllers?: string[]; passthrough?: string[]
}

export function vmwareHardware(fields: Record<string, unknown>): VmwareHardware {
  const value = fields.hardware
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as VmwareHardware : {}
}

export const systemName = (hardware: VmwareHardware) => [hardware.vendor, hardware.model].filter(Boolean).join(' ')

/** "2 × Example CPU 6338", without repeating what the model name already says. */
export const hostProcessor = (hardware: VmwareHardware) => hardware.cpu_model
  ? `${hardware.cpu_sockets ? `${hardware.cpu_sockets} × ` : ''}${hardware.cpu_model}` : ''

function adapter(nic: Adapter, lang: string): string {
  const speed = nic.speed_mbit ? `${(nic.speed_mbit / 1000).toLocaleString(lang, { maximumFractionDigits: 1 })} Gbit/s` : ''
  return [nic.label, nic.type, nic.network, nic.mac, nic.driver, speed].filter(Boolean).join(' · ')
}

/** Labelled lines for the hardware view, in reading order. */
export function hardwareLines({ kind, fields }: VsphereDeviceObservation, t: Translate, lang: string): [string, string[]][] {
  const hardware = vmwareHardware(fields)
  const yesNo = (value?: boolean) => value === undefined ? '' : t(value ? 'vh_yes' : 'vh_no')
  const lines: [string, (string | undefined)[]][] = kind === 'host' ? [
    [t('vh_system'), [systemName(hardware)]],
    [t('vh_serial'), [hardware.serial]],
    [t('vh_asset_tag'), [hardware.asset_tag]],
    [t('dv_processor'), [hostProcessor(hardware), hardware.cpu_threads ? t('vh_threads', { count: hardware.cpu_threads }) : '']],
    [t('vh_bios'), [[hardware.bios_version, hardware.bios_date].filter(Boolean).join(' · ')]],
    [t('vh_hypervisor'), [[hardware.os_version, hardware.os_build && `Build ${hardware.os_build}`].filter(Boolean).join(' · ')]],
  ] : [
    [t('vh_topology'), [hardware.cpu_sockets && hardware.cores_per_socket ? `${hardware.cpu_sockets} × ${hardware.cores_per_socket}` : '']],
    [t('vh_firmware'), [[hardware.firmware, hardware.tpm && 'vTPM'].filter(Boolean).join(' · ')]],
    [t('vh_secure_boot'), [yesNo(hardware.secure_boot)]],
    [t('vh_hardware_version'), [hardware.hardware_version]],
    [t('vh_tools'), [hardware.tools_version]],
  ]
  lines.push([t('vh_nics'), (hardware.nics ?? []).map((nic) => adapter(nic, lang))], [t('vh_controllers'), hardware.controllers ?? []], [t('vh_passthrough'), hardware.passthrough ?? []])
  return lines.map(([label, values]): [string, string[]] => [label, values.filter((value): value is string => Boolean(value))]).filter(([, values]) => values.length > 0)
}
