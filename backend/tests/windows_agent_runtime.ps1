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

$zone = [TimeZoneInfo]::FindSystemTimeZoneById('W. Europe Standard Time')
$weekly = Schedule-Values -Mode 'weekly' -Days '6' -Time '09:00'
Assert-Runtime ([LanLensAgent]::CalculateNextDelay($weekly, 60, [DateTimeOffset]'2026-03-28T09:00:00+01:00', $zone).TotalHours -eq 23) 'Spring DST changed the requested 09:00 wall-clock time.'
Assert-Runtime ([LanLensAgent]::CalculateNextDelay($weekly, 60, [DateTimeOffset]'2026-10-24T09:00:00+02:00', $zone).TotalHours -eq 25) 'Autumn DST changed the requested 09:00 wall-clock time.'
$weekly['schedule_time'] = '02:30'
Assert-Runtime ([LanLensAgent]::CalculateNextDelay($weekly, 60, [DateTimeOffset]'2026-03-29T01:55:00+01:00', $zone).TotalMinutes -eq 35) 'A nonexistent time was not shifted forward by the DST gap.'
Assert-Runtime ([LanLensAgent]::CalculateNextDelay($weekly, 60, [DateTimeOffset]'2026-10-25T01:55:00+02:00', $zone).TotalMinutes -eq 35) 'An ambiguous time did not select its first occurrence.'
Assert-Runtime ([LanLensAgent]::CalculateNextDelay($weekly, 60, [DateTimeOffset]'2026-10-25T02:15:00+01:00', $zone).TotalMinutes -eq (7 * 24 * 60 + 15)) 'The repeated autumn hour would run a second weekly report.'

# Exercise the same registry collector against disposable HKCU keys. Never
# alter the machine's installed-application keys to test snapshot limits.
$softwareKeyName = 'Software\LanLensAgentRuntime-' + [Guid]::NewGuid().ToString('N')
$softwareRoot = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($softwareKeyName)
try {
    for ($index = 0; $index -lt 2000; $index++) {
        $application = $softwareRoot.CreateSubKey('app-' + $index)
        try { $application.SetValue('DisplayName', 'Fixture application ' + $index) } finally { $application.Dispose() }
    }
    $applications = [LanLensAgent]::CollectInstalledSoftware([Microsoft.Win32.RegistryKey[]]@($softwareRoot))
    Assert-Runtime ($applications.Count -eq 2000) 'A complete inventory at the supported application limit was lost.'
    $application = $softwareRoot.CreateSubKey('app-over-limit')
    try { $application.SetValue('DisplayName', 'Overflow fixture') } finally { $application.Dispose() }
    $rejected = $false
    try { $null = [LanLensAgent]::CollectInstalledSoftware([Microsoft.Win32.RegistryKey[]]@($softwareRoot)) } catch { $rejected = $_.Exception.GetBaseException().Message.Contains('exceeds the report limit') }
    Assert-Runtime $rejected 'An incomplete application snapshot was returned as successful.'
    $rejected = $false
    try { $null = [LanLensAgent]::CollectInstalledSoftware([Microsoft.Win32.RegistryKey[]]@()) } catch { $rejected = $_.Exception.GetBaseException().Message.Contains('sources unavailable') }
    Assert-Runtime $rejected 'Missing registry sources became an empty successful application snapshot.'
} finally {
    $softwareRoot.Dispose()
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($softwareKeyName, $false)
}

# Load the actual production helpers; do not mock Windows filesystem security.
$installer = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\assets\windows_agent\install.ps1'))
$uninstaller = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\assets\windows_agent\uninstall.ps1'))
foreach ($pair in @(@($installer, 'Protect-LanLensOwnedPath'), @($installer, 'Protect-LanLensInstallation'), @($installer, 'Stop-LanLensTray'), @($uninstaller, 'Remove-LanLensOwnedFiles'))) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($pair[0], [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'Production lifecycle script did not parse.' }
    $name = $pair[1]
    $function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if (-not $function) { throw 'Lifecycle helper not found.' }
    . ([ScriptBlock]::Create($function.Extent.Text))
}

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
$unsafeParent = Join-Path ([IO.Path]::GetTempPath()) ('LanLens-acl-runtime-' + [Guid]::NewGuid().ToString('N'))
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
    # Reproduce a pre-created root and owned files belonging to a standard user,
    # with explicit FullControl ACEs. The installer must remove both the owner
    # and direct-file bypass, not only stop inheritance on the parent directory.
    $userSid = (Get-LocalUser -Name $user).SID
    New-Item -ItemType Directory -Path $unsafeParent | Out-Null
    $parentAcl = Get-Acl -LiteralPath $unsafeParent
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $userRule = [Security.AccessControl.FileSystemAccessRule]::new($userSid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    $parentAcl.AddAccessRule($userRule)
    Set-Acl -LiteralPath $unsafeParent -AclObject $parentAcl
    $unsafeRoot = Join-Path $unsafeParent 'LanLensAgent'
    $context = $identity.Impersonate()
    try {
        [IO.Directory]::CreateDirectory($unsafeRoot) | Out-Null
        [IO.File]::WriteAllText((Join-Path $unsafeRoot 'agent.json'), 'private-fixture')
        [IO.File]::WriteAllText((Join-Path $unsafeRoot 'LanLensAgent.exe'), 'executable-fixture')
        [IO.File]::WriteAllText((Join-Path $unsafeRoot 'unrelated.txt'), 'retain')
        foreach ($path in @($unsafeRoot, (Join-Path $unsafeRoot 'agent.json'), (Join-Path $unsafeRoot 'LanLensAgent.exe'))) {
            $acl = Get-Acl -LiteralPath $path
            $flags = if ($path -eq $unsafeRoot) { $inherit } else { [Security.AccessControl.InheritanceFlags]::None }
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($userSid, [Security.AccessControl.FileSystemRights]::FullControl, $flags, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
            Set-Acl -LiteralPath $path -AclObject $acl
        }
    } finally { $context.Undo(); $context.Dispose() }
    Assert-Runtime ((Get-Acl -LiteralPath $unsafeRoot).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $userSid.Value) 'The unsafe-root fixture was not owned by the standard user.'
    $installDir = $unsafeRoot
    Protect-LanLensInstallation
    foreach ($path in @($unsafeRoot, (Join-Path $unsafeRoot 'agent.json'), (Join-Path $unsafeRoot 'LanLensAgent.exe'))) {
        $acl = Get-Acl -LiteralPath $path
        Assert-Runtime ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'A previous user retained ownership of an installed path.'
        Assert-Runtime (@($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $userSid.Value }).Count -eq 0) 'A foreign explicit ACL survived installation repair.'
    }
    Assert-Runtime ([IO.File]::ReadAllText((Join-Path $unsafeRoot 'unrelated.txt')) -eq 'retain') 'ACL repair changed unrelated file contents.'
    $context = $identity.Impersonate()
    try {
        foreach ($path in @((Join-Path $unsafeRoot 'agent.json'), (Join-Path $unsafeRoot 'LanLensAgent.exe'))) {
            $accessible = $false
            try { $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite); $stream.Dispose(); $accessible = $true } catch { }
            Assert-Runtime (-not $accessible) 'The former owner retained direct access to private agent files.'
        }
        $writable = $false
        try { [IO.File]::WriteAllText((Join-Path $unsafeRoot 'injected.exe'), 'fixture'); $writable = $true } catch { }
        Assert-Runtime (-not $writable) 'The former owner can still create executable files in the agent directory.'
        $readable = [IO.File]::OpenRead((Join-Path $InstallDirectory 'LanLensAgentTray.exe'))
        $readable.Dispose()
        $readable = [IO.File]::OpenRead((Join-Path $InstallDirectory 'uninstall.ps1'))
        $readable.Dispose()
        $writable = $false
        try { $stream = [IO.File]::OpenWrite((Join-Path $InstallDirectory 'uninstall.ps1')); $stream.Dispose(); $writable = $true } catch { }
        Assert-Runtime (-not $writable) 'A standard user can modify the uninstall launcher.'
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
    if (Test-Path -LiteralPath $unsafeParent) { Remove-Item -LiteralPath $unsafeParent -Recurse -Force }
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
Write-Host 'PASS: actual C# schedules/DST/registry limits, standard-user ACL/settings access, foreign-owner ACL repair, tray stop and owned-file cleanup.'
