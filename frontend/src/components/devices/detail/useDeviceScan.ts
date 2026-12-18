import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { credentialsApi, type Credential } from '../../../api/credentials'
import {
  deepScanApi, type AgentStatus, type DeepScanConfig, type DeepScanFinding, type DeepScanRun, type DeviceHostRelationship,
} from '../../../api/deepScan'
import type { VsphereDeviceObservation } from '../../../api/devices'
import { useI18n } from '../../../i18n'
import { hardwareFallbackFindings, preferredVmwareHardware } from '../../../utils/hardwareInventory'

export const SOURCE_LABELS: Record<string, string> = { windows_agent: 'Windows Agent', linux_agent: 'Linux Agent', winrm: 'WinRM', ssh: 'SSH', vsphere: 'VMware / vSphere', unknown: 'Unknown' }
export const sourceOf = (f: DeepScanFinding) => f.collection_source || (f.source === 'lanlens_windows_agent' ? 'windows_agent' : f.source === 'lanlens_linux_agent' ? 'linux_agent' : f.source === 'winrm/ps' ? 'winrm' : 'unknown')

function preserveRevocation(previous: AgentStatus | null, incoming: AgentStatus | null): AgentStatus | null {
  // Revocation is permanent for an identity; recovery always gets a new ID.
  // A poll started before the action must not restore its stale active state.
  return previous?.agent_id && incoming && previous.agent_id === incoming.agent_id && previous.revoked
    ? { ...incoming, revoked: true } : incoming
}

/**
 * Everything agents, scans and VMware reported about one device, and the
 * actions on them. Shared by all tabs of the device page.
 */
export function useDeviceScan(deviceId: number, vmware: VsphereDeviceObservation[], onScanCompleted?: () => void | Promise<void>) {
  const { t, lang } = useI18n()
  const [config, setConfig] = useState<DeepScanConfig | null>(null)
  const [agentStatus, setAgentStatus] = useState<AgentStatus | null>(null)
  const [agentInterval, setAgentInterval] = useState<number | null>(null)
  const [agentScheduleMode, setAgentScheduleMode] = useState<'interval' | 'weekly'>('interval')
  const [agentScheduleDays, setAgentScheduleDays] = useState<number[]>([])
  const [agentScheduleTime, setAgentScheduleTime] = useState('09:00')
  const [savingAgentInterval, setSavingAgentInterval] = useState(false)
  const [revokingAgent, setRevokingAgent] = useState(false)
  const [loadError, setLoadError] = useState(false)
  const [latestRun, setLatestRun] = useState<DeepScanRun | null>(null)
  const [findings, setFindings] = useState<DeepScanFinding[]>([])
  const [relationships, setRelationships] = useState<DeviceHostRelationship[]>([])
  const [credentials, setCredentials] = useState<Credential[]>([])
  const [triggering, setTriggering] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = async () => {
    try {
      const [cfgResp, runsResp, findingsResp, relsResp, credsResp, agentResp] = await Promise.all([
        deepScanApi.getConfig(deviceId),
        deepScanApi.listRuns(deviceId, 1),
        deepScanApi.getFindings(deviceId),
        deepScanApi.getRelationships(deviceId),
        credentialsApi.list(),
        deepScanApi.getAgentStatus(deviceId),
      ])
      setLoadError(false)
      setAgentStatus(current => preserveRevocation(current, agentResp.data))
      if (agentResp.data) {
        setAgentInterval(agentResp.data.report_interval_minutes ?? 60)
        setAgentScheduleMode(agentResp.data.schedule_mode ?? 'interval')
        setAgentScheduleDays(agentResp.data.schedule_days ?? [])
        setAgentScheduleTime(agentResp.data.schedule_time ?? '09:00')
      }
      setConfig(cfgResp.data)
      setLatestRun(runsResp.data[0] ?? null)
      setFindings(findingsResp.data)
      setRelationships(relsResp.data)
      setCredentials(credsResp.data)
    } catch {
      setLoadError(true)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    setAgentStatus(null)
    setFindings([])
    load()
  }, [deviceId])

  // Outbound reports can arrive without a credential scan running.
  useEffect(() => {
    let active = true
    const refresh = async () => {
      try {
        const [runs, data, agent] = await Promise.all([deepScanApi.listRuns(deviceId, 1), deepScanApi.getFindings(deviceId), deepScanApi.getAgentStatus(deviceId)])
        if (!active) return
        setLatestRun(runs.data[0] ?? null)
        setFindings(data.data)
        setAgentStatus(current => preserveRevocation(current, agent.data))
        setLoadError(false)
      } catch { if (active) setLoadError(true) }
    }
    const timer = window.setInterval(refresh, 15000)
    window.addEventListener('focus', refresh)
    return () => { active = false; window.clearInterval(timer); window.removeEventListener('focus', refresh) }
  }, [deviceId])

  // Poll if a scan is running
  useEffect(() => {
    if (latestRun?.status !== 'running') return

    let lastSeenRunId = latestRun.id
    let lastSeenStatus: DeepScanRun['status'] = latestRun.status

    const timer = setInterval(() => {
      deepScanApi.listRuns(deviceId, 1).then((r) => {
        const run = r.data[0] ?? null
        setLatestRun(run)

        if (!run) return

        const statusChanged = run.id === lastSeenRunId && run.status !== lastSeenStatus
        lastSeenRunId = run.id
        lastSeenStatus = run.status

        if (run.status === 'done') {
          deepScanApi.getFindings(deviceId).then((fr) => setFindings(fr.data))
          deepScanApi.getRelationships(deviceId).then((rr) => setRelationships(rr.data))
          if (statusChanged) {
            Promise.resolve(onScanCompleted?.()).catch(() => {})
          }
        }

        if (statusChanged && run.status === 'error') {
          toast.error(run.error_message || t('deep_scan_status_error'))
        }
      }).catch(() => {
        // ignore transient polling failures
      })
    }, 3000)
    return () => clearInterval(timer)
  }, [deviceId, latestRun?.id, latestRun?.status, onScanCompleted, t])

  const handleTrigger = async () => {
    setTriggering(true)
    try {
      await deepScanApi.triggerScan(deviceId)
      toast.success(t('deep_scan_running'))
      // Refresh runs immediately to show the running state
      const runsResp = await deepScanApi.listRuns(deviceId, 1)
      setLatestRun(runsResp.data[0] ?? null)
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail
      toast.error(msg || t('failed_to_start_deep_scan'))
    } finally {
      setTriggering(false)
    }
  }

  const saveAgentInterval = async () => {
    if (agentStatus?.schedule_owner === 'local' || agentInterval === null || !Number.isInteger(agentInterval) || agentInterval < 5 || agentInterval > 1440) return
    setSavingAgentInterval(true)
    try {
      if (agentScheduleMode === 'weekly' && (agentScheduleDays.length === 0 || !/^([01]\d|2[0-3]):[0-5]\d$/.test(agentScheduleTime))) return
      const response = await deepScanApi.updateAgentReportInterval(deviceId, { report_interval_minutes: agentInterval, schedule_mode: agentScheduleMode, schedule_days: agentScheduleDays, schedule_time: agentScheduleMode === 'weekly' ? agentScheduleTime : null })
      setAgentStatus((current) => current ? { ...current, ...response.data } : current)
      setAgentInterval(response.data.report_interval_minutes)
      toast.success(german ? 'Agent-Zeitplan gespeichert' : 'Agent schedule saved')
    } catch (error: any) {
      toast.error(error.response?.data?.detail || (german ? 'Agent-Zeitplan konnte nicht gespeichert werden' : 'Could not save agent schedule'))
    } finally {
      setSavingAgentInterval(false)
    }
  }

  const revokeAgent = async () => {
    if (!agentStatus?.agent_id || agentStatus.revoked || revokingAgent) return
    if (!window.confirm(german
      ? 'Diesen Agenten sperren? Weitere Berichte und Updateabfragen werden abgewiesen. Das Inventar und andere Agents bleiben erhalten. Zur erneuten Registrierung ist ein neuer Installationstoken erforderlich.'
      : 'Disable this agent? Further reports and update checks will be rejected. Inventory and other agents are retained. Re-enrollment requires a new installation token.')) return
    const agentId = agentStatus.agent_id
    setRevokingAgent(true)
    try {
      const { data } = await deepScanApi.revokeAgent(deviceId, agentId)
      setAgentStatus(current => current?.agent_id === data.agent_id ? { ...current, revoked: data.revoked } : current)
      toast.success(german ? 'Agent gesperrt; Inventar bleibt erhalten' : 'Agent disabled; inventory retained')
    } catch (error: any) {
      toast.error(error.response?.data?.detail || (german ? 'Agent konnte nicht gesperrt werden' : 'Could not disable agent'))
    } finally {
      setRevokingAgent(false)
    }
  }

  const preferredHardware = preferredVmwareHardware(vmware)
  const combinedFindings = hardwareFallbackFindings(findings, preferredHardware)
  const sourceGroups = [...new Set(findings.map(sourceOf))].sort()
  const activeSources = new Set<string>()
  const credential = credentials.find(c => c.id === config?.credential_id)
  if (config?.enabled && credential) {
    if (credential.credential_type === 'windows_winrm') activeSources.add('winrm')
    if (credential.credential_type === 'linux_ssh') activeSources.add('ssh')
  }
  if (agentStatus && !agentStatus.revoked) activeSources.add(agentStatus.platform === 'linux' ? 'linux_agent' : 'windows_agent')
  if (vmware.length) activeSources.add('vsphere')
  const sources = [...new Set([...activeSources, ...sourceGroups, ...(vmware.length ? ['vsphere'] : [])])].sort()
  const sourceCount = (source: string) => source === 'vsphere' ? vmware.length : findings.filter(f=>sourceOf(f)===source).length
  const german = lang === 'de'
  const agentRecoveryRunHint = agentStatus?.platform === 'linux'
    ? (german ? 'Führe den neuen Befehl auf diesem Gerät als root oder mit sudo aus.' : 'Run the new command on this device as root or with sudo.')
    : (german ? 'Führe den neuen Befehl auf diesem Gerät als Administrator in PowerShell aus.' : 'Run the new command on this device as administrator in PowerShell.')

  return {
    deviceId, vmware, config, setConfig, agentStatus, setAgentStatus, agentInterval, setAgentInterval, agentScheduleMode, setAgentScheduleMode,
    agentScheduleDays, setAgentScheduleDays, agentScheduleTime, setAgentScheduleTime, savingAgentInterval, saveAgentInterval, revokingAgent, revokeAgent,
    loadError, loading, latestRun, findings, combinedFindings, preferredHardware, relationships, credentials, triggering, handleTrigger, load,
    sources, activeSources, sourceCount, german, agentRecoveryRunHint,
  }
}

export type DeviceScan = ReturnType<typeof useDeviceScan>
