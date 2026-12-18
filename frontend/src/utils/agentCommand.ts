import type { ScheduleValue } from '../components/deep-scan/parts'

export interface AgentCommandOptions {
  platform: 'windows' | 'linux'
  serverUrl: string
  trustCertificate: boolean
  schedule: ScheduleValue
  /** Without a token, the command updates or repairs an existing installation. */
  token: string | null
}

export const isServerUrl = (value: string) => /^https:\/\/[a-zA-Z0-9.\-[\]:]+(?:\/[a-zA-Z0-9._~/-]*)?$/.test(value)

export function agentCommand({ platform, serverUrl, trustCertificate, schedule, token }: AgentCommandOptions): string {
  if (!isServerUrl(serverUrl)) return ''
  const url = serverUrl.replace(/\/$/, '')
  const weekly = schedule.mode === 'weekly'
  if (platform === 'linux') {
    const scheduleArgs = weekly
      ? `--schedule-mode weekly --schedule-days '${schedule.days.join(',')}' --schedule-time '${schedule.time}'`
      : `--schedule-mode interval --interval-minutes ${schedule.minutes}`
    const args = token === null ? '--update-existing' : `--enrollment-token '${token}' ${scheduleArgs}`
    const trust = trustCertificate ? ' --trust-untrusted-certificate' : ''
    return `curl${trustCertificate ? ' -k' : ''} --proto '=https' --proto-redir '=https' -fsS '${url}/api/agents/linux/install.sh' | sudo bash -s -- --server-url '${url}' ${args}${trust}`
  }
  const scheduleArgs = weekly
    ? `-ScheduleMode weekly -ScheduleDays '${schedule.days.join(',')}' -ScheduleTime '${schedule.time}'`
    : `-ScheduleMode interval -IntervalMinutes ${schedule.minutes}`
  const args = token === null ? '-UpdateExisting' : `-EnrollmentToken '${token}' ${scheduleArgs}`
  if (!trustCertificate) {
    return `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([ScriptBlock]::Create((iwr -UseBasicParsing -MaximumRedirection 0 '${url}/api/agents/windows/install.ps1').Content)) -ServerUrl '${url}' ${args}"`
  }
  const bootstrap = `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class LanLensBootstrapTls {
    public static RemoteCertificateValidationCallback ForUntrustedCertificate() {
        return delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
            return cert != null;
        };
    }
}
'@
$request = [Net.HttpWebRequest][Net.WebRequest]::Create('${url}/api/agents/windows/install.ps1')
$request.AllowAutoRedirect = $false
$request.Timeout = 30000
$request.ServerCertificateValidationCallback = [LanLensBootstrapTls]::ForUntrustedCertificate()
$response = $request.GetResponse()
try {
    if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
    $reader = New-Object IO.StreamReader($response.GetResponseStream())
    try { $script = $reader.ReadToEnd() } finally { $reader.Dispose() }
} finally { $response.Dispose() }
& ([ScriptBlock]::Create($script)) -ServerUrl '${url}' ${args} -TrustUntrustedCertificate`
  // Windows PowerShell expects UTF-16LE for EncodedCommand; avoids shell quoting issues.
  const bytes = Array.from(bootstrap, (char) => String.fromCharCode(char.charCodeAt(0) & 255, char.charCodeAt(0) >> 8)).join('')
  return `powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ${btoa(bytes)}`
}

/** The command for the screen. An encoded command contains the token as well. */
export const maskToken = (command: string, token: string) =>
  command.split(token).join('••••••••').replace(/(-EncodedCommand )\S+/, '$1••••••••')
