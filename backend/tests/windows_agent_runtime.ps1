param([Parameter(Mandatory = $true)][string]$InstallDirectory)
$ErrorActionPreference = 'Stop'

function Assert-Runtime([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Schedule-Values([string]$Mode = 'interval', [int]$Interval = 60, [string]$Days = '', [string]$Time = '') {
    $value = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    $value['interval_minutes'] = $Interval
    $value['schedule_mode'] = $Mode
    $value['schedule_days'] = $Days
    $value['schedule_time'] = $Time
    return ,$value
}

# These assemblies are compiled from the production sources by PR validation.
[Reflection.Assembly]::LoadFrom((Join-Path $env:RUNNER_TEMP 'LanLensAgent.exe')) | Out-Null
[Reflection.Assembly]::LoadFrom((Join-Path $env:RUNNER_TEMP 'LanLensAgentTray.exe')) | Out-Null
$json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$cfg = Schedule-Values
$ack = $json.DeserializeObject('{"report_interval_minutes":60,"schedule_mode":"interval","schedule_days":[],"schedule_time":null}')
Assert-Runtime ([LanLensAgent]::ApplyServerSchedule($cfg, $ack)) 'Initial server schedule was not recorded.'
$ack = $json.DeserializeObject('{"report_interval_minutes":60,"schedule_mode":"weekly","schedule_days":[0,2],"schedule_time":"09:15"}')
Assert-Runtime ([LanLensAgent]::ApplyServerSchedule($cfg, $ack)) 'Weekly schedule with unchanged interval was ignored.'
Assert-Runtime ($cfg['schedule_mode'] -eq 'weekly' -and $cfg['schedule_days'] -eq '0,2' -and $cfg['schedule_time'] -eq '09:15') 'Weekdays/time were not applied.'
$delay = [LanLensAgent]::CalculateNextDelay($cfg, 60, [datetime]'2026-12-07T08:15:00')
Assert-Runtime ($delay.TotalMinutes -eq 60) 'Weekly next-run calculation is incorrect.'
$local = Schedule-Values -Interval 23
Assert-Runtime ([LanLensAgent]::ApplyLocalSchedule($cfg, $local)) 'Changed local schedule was not applied.'
Assert-Runtime (-not [LanLensAgent]::ApplyServerSchedule($cfg, $ack)) 'An unchanged remote schedule overwrote local settings.'
Assert-Runtime ($cfg['interval_minutes'] -eq 23 -and $cfg['schedule_mode'] -eq 'interval') 'Local schedule was lost.'
$ack = $json.DeserializeObject('{"report_interval_minutes":60,"schedule_mode":"weekly","schedule_days":[4],"schedule_time":"17:00"}')
Assert-Runtime ([LanLensAgent]::ApplyServerSchedule($cfg, $ack)) 'Changed central schedule was not applied.'
Assert-Runtime (-not [LanLensAgent]::ApplyLocalSchedule($cfg, $local)) 'An unchanged local file overwrote a newer central schedule.'
Assert-Runtime ($cfg['schedule_days'] -eq '4' -and $cfg['schedule_time'] -eq '17:00') 'Central schedule was lost.'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LanLensRuntimeLogon {
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
$user = 'lltest' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$password = 'Aa1!' + [Guid]::NewGuid().ToString('N')
$created = $false
$token = [IntPtr]::Zero
try {
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    New-LocalUser -Name $user -Password $secure -AccountNeverExpires -PasswordNeverExpires | Out-Null
    $created = $true
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    Add-LocalGroupMember -Group $usersGroup -Member $user
    if (-not [LanLensRuntimeLogon]::LogonUser($user, '.', $password, 2, 0, [ref]$token)) {
        throw 'Could not obtain an isolated standard-user token for the ACL regression.'
    }
    $identity = New-Object Security.Principal.WindowsIdentity -ArgumentList $token
    $context = $identity.Impersonate()
    try {
        $readable = [IO.File]::OpenRead((Join-Path $InstallDirectory 'LanLensAgentTray.exe'))
        $readable.Dispose()
        $secretAccessible = $false
        try {
            $secret = [IO.File]::OpenRead((Join-Path $InstallDirectory 'agent.json'))
            $secret.Dispose()
            $secretAccessible = $true
        } catch { }
        Assert-Runtime (-not $secretAccessible) 'A standard user can read agent credentials.'
        $settings = Join-Path $InstallDirectory 'UserSettings\tray-settings.json'
        [LanLensAgentTray]::SaveSchedule((Schedule-Values -Mode 'weekly' -Days '0,2,4' -Time '10:30'), $settings)
        $saved = [IO.File]::ReadAllText($settings) | ConvertFrom-Json
        Assert-Runtime ($saved.schedule_days -eq '0,2,4' -and $saved.schedule_time -eq '10:30') 'A standard user cannot save complete tray settings.'
        Assert-Runtime (@([IO.Directory]::GetFiles((Split-Path $settings), '*.tmp')).Count -eq 0) 'Atomic tray settings left temporary files.'
    } finally {
        $context.Undo()
        $context.Dispose()
        $identity.Dispose()
    }
} finally {
    if ($token -ne [IntPtr]::Zero) { [LanLensRuntimeLogon]::CloseHandle($token) | Out-Null }
    if ($created) { Remove-LocalUser -Name $user }
    $password = $null
}

# Execute the production process-stop and owned-file cleanup helpers against a
# real running fixture process. Never create a service or contact a server.
$root = Join-Path ([IO.Path]::GetTempPath()) ('LanLens-tray-runtime-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$process = $null
try {
    $installDir = $root
    $trayExeFile = Join-Path $root 'LanLensAgentTray.exe'
    $loopSource = Join-Path $root 'fixture.cs'
    [IO.File]::WriteAllText($loopSource, 'public static class TrayFixture { public static void Main() { System.Threading.Thread.Sleep(300000); } }')
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /target:exe /out:$trayExeFile $loopSource
    if ($LASTEXITCODE -ne 0) { throw 'Could not compile the tray process fixture.' }
    $installer = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\assets\windows_agent\install.ps1'))
    $uninstaller = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\assets\windows_agent\uninstall.ps1'))
    foreach ($pair in @(@($installer, 'Stop-LanLensTray'), @($uninstaller, 'Remove-LanLensOwnedFiles'))) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($pair[0], [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw 'Production lifecycle script did not parse.' }
        $name = $pair[1]
        $function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        if (-not $function) { throw 'Lifecycle helper not found.' }
        . ([ScriptBlock]::Create($function.Extent.Text))
    }
    $process = Start-Process -FilePath $trayExeFile -PassThru
    Stop-LanLensTray
    Assert-Runtime ($process.WaitForExit(10000)) 'The previous tray process is still locking its executable.'
    foreach ($name in @('LanLensAgentTray.cs', 'LanLensAgentTray.new.exe', 'LanLensAgentTray.exe.bak', 'tray-settings.json', 'agent.json')) {
        [IO.File]::WriteAllText((Join-Path $root $name), 'fixture')
    }
    New-Item -ItemType Directory -Path (Join-Path $root 'UserSettings') | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'UserSettings\tray-settings.json'), '{}')
    [IO.File]::WriteAllText((Join-Path $root 'unrelated.txt'), 'retain')
    Remove-LanLensOwnedFiles
    Assert-Runtime (-not (Test-Path -LiteralPath $trayExeFile)) 'Uninstall left the owned tray executable.'
    Assert-Runtime (-not (Test-Path -LiteralPath (Join-Path $root 'UserSettings'))) 'Uninstall left the owned tray settings.'
    Assert-Runtime (Test-Path -LiteralPath (Join-Path $root 'unrelated.txt')) 'Uninstall removed unrelated files.'
} finally {
    if ($process) { if (-not $process.HasExited) { $process.Kill() }; $process.Dispose() }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'PASS: actual C# schedule handling, standard-user ACL/settings access, running tray stop and owned-file cleanup.'
