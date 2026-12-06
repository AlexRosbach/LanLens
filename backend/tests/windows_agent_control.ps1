$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$assembly = Join-Path $env:RUNNER_TEMP 'LanLensAgent.exe'
[Reflection.Assembly]::LoadFrom($assembly) | Out-Null
$testAssembly = Join-Path $env:RUNNER_TEMP 'LanLensAgentControlTests.dll'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:library /out:$testAssembly /reference:$assembly /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:System.ServiceProcess.dll (Join-Path $PSScriptRoot 'windows_agent_control.cs')
if ($LASTEXITCODE -ne 0) { throw 'The native agent control regression harness did not compile.' }
[Reflection.Assembly]::LoadFrom($testAssembly) | Out-Null
$root = Join-Path ([IO.Path]::GetTempPath()) ('LanLens-control-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$certificate = New-SelfSignedCertificate -DnsName localhost -CertStoreLocation Cert:\CurrentUser\My
$user = 'llctrl' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$password = 'Aa1!' + [Guid]::NewGuid().ToString('N')
$created = $false
$fixture = $null
$originalProgramData = $env:ProgramData
try {
    New-LocalUser -Name $user -Password (ConvertTo-SecureString $password -AsPlainText -Force) -AccountNeverExpires -PasswordNeverExpires | Out-Null
    $created = $true
    Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-545') -Member $user
    [LanLensControlTests]::Run($root, $certificate, $repository, $user, $password)

    # Real installer, real HTTPS manifest/assets and real csc. Only SCM,
    # hardware queries and machine app registration are isolated boundaries.
    $fixture = New-Object LanLensControlFixtureServer -ArgumentList $certificate, $repository
    $source = [IO.File]::ReadAllText((Join-Path $repository 'backend\assets\windows_agent\install.ps1'))
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'Installer did not parse.' }
    $replacements = @{
        'Register-LanLensUninstaller' = 'function Register-LanLensUninstaller { }'
        'Register-LanLensTray' = 'function Register-LanLensTray { }'
        'Grant-LanLensTrayServiceAccess' = 'function Grant-LanLensTrayServiceAccess { }'
        'Get-LanLensAgentProcess' = 'function Get-LanLensAgentProcess { return $null }'
        'Confirm-LanLensServiceStart' = 'function Confirm-LanLensServiceStart { if ($global:LanLensHttpsFixture.FailReadiness) { $global:LanLensHttpsFixture.FailReadiness = $false; throw "Fixture readiness failure" }; if (-not $global:LanLensHttpsFixture.Running) { throw "Fixture service not running" } }'
    }
    $functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $replacements.ContainsKey($node.Name) }, $true))
    if ($functions.Count -ne $replacements.Count) { throw 'Installer fixture boundaries missing.' }
    foreach ($function in ($functions | Sort-Object { $_.Extent.StartOffset } -Descending)) {
        $source = $source.Remove($function.Extent.StartOffset, $function.Extent.EndOffset - $function.Extent.StartOffset).Insert($function.Extent.StartOffset, $replacements[$function.Name])
    }
    $installer = [ScriptBlock]::Create($source)
    $global:LanLensHttpsFixture = @{ HasService = $false; Running = $false; FailReadiness = $false }
    function Get-Service { [CmdletBinding()]param([string]$Name) if ($global:LanLensHttpsFixture.HasService) { [pscustomobject]@{ Name = $Name } } }
    function Stop-Service { [CmdletBinding()]param([string]$Name, [switch]$Force) $global:LanLensHttpsFixture.Running = $false }
    function Start-Service { [CmdletBinding()]param([string]$Name) $global:LanLensHttpsFixture.Running = $true }
    function sc.exe {
        param([string]$Operation, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Remaining)
        if ($Operation -eq 'create') { $global:LanLensHttpsFixture.HasService = $true }
        elseif ($Operation -notin @('description','failure')) { throw 'Unexpected SCM fixture command.' }
        $global:LASTEXITCODE = 0
    }
    function Get-CimInstance {
        param([string]$ClassName)
        if ($ClassName -eq 'Win32_NetworkAdapterConfiguration') { return [pscustomobject]@{ IPEnabled = $true; MACAddress = '02:00:00:00:00:01'; IPAddress = @('127.0.0.1') } }
        if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{ Caption = 'Fixture'; Version = '1'; BuildNumber = '1' } }
        throw 'Unexpected CIM fixture class.'
    }
    $env:ProgramData = Join-Path $root 'installer'
    New-Item -ItemType Directory -Path $env:ProgramData | Out-Null
    $arguments = @{ ServerUrl = $fixture.Address; EnrollmentToken = 'fixture-token-at-least-twenty-characters'; TrustUntrustedCertificate = $true; IntervalMinutes = 23 }
    & $installer @arguments
    $installDirectory = Join-Path $env:ProgramData 'LanLensAgent'
    $config = Join-Path $installDirectory 'agent.json'
    $release = Join-Path $installDirectory 'release.json'
    $savedConfig = [IO.File]::ReadAllText($config)
    $savedRelease = [IO.File]::ReadAllText($release)
    $savedExe = (Get-FileHash -LiteralPath (Join-Path $installDirectory 'LanLensAgent.exe')).Hash
    [LanLensControlTests]::Check($global:LanLensHttpsFixture.Running -and ((Get-Content -Raw $release | ConvertFrom-Json).release_id -eq $fixture.Manifest['release_id']), 'Initial HTTPS install did not verify and persist its actual release.')
    $fixture.CorruptAsset = 'LanLensAgent.cs'
    $rejected = $false
    try { & $installer @arguments } catch { $rejected = $_.Exception.Message.Contains('SHA256 verification') }
    [LanLensControlTests]::Check($rejected -and $global:LanLensHttpsFixture.Running -and [IO.File]::ReadAllText($config) -ceq $savedConfig -and [IO.File]::ReadAllText($release) -ceq $savedRelease, 'Corrupt asset download replaced the existing installation.')
    $fixture.CorruptAsset = $null
    $global:LanLensHttpsFixture.FailReadiness = $true
    $rejected = $false
    try { & $installer @arguments } catch { $rejected = $_.Exception.Message.Contains('Fixture readiness failure') }
    [LanLensControlTests]::Check($rejected -and $global:LanLensHttpsFixture.Running -and (Get-FileHash -LiteralPath (Join-Path $installDirectory 'LanLensAgent.exe')).Hash -ceq $savedExe -and [IO.File]::ReadAllText($release) -ceq $savedRelease, 'Failed readiness did not restore the previous executable/release.')

    $stage = [LanLensControlTests]::StageUpdate($installDirectory, $fixture)
    $updateArguments = @{ ServerUrl = $fixture.Address; UpdateExisting = $true; AssetDirectory = $stage; ExpectedReleaseId = $fixture.Manifest['release_id']; UpdateRequestId = $fixture.Update['request_id'] }
    & $installer @updateArguments
    $update = Get-Content -Raw (Join-Path $installDirectory 'update-state.json') | ConvertFrom-Json
    [LanLensControlTests]::Check($update.status -eq 'succeeded' -and $update.published -and (Get-Content -Raw $config | ConvertFrom-Json).agent_id -eq ($savedConfig | ConvertFrom-Json).agent_id, 'Verified staged update did not preserve enrollment and report actual completion.')

    # Exercise the actual Start-menu shortcut helper in an isolated folder.
    $installDir = $installDirectory; $trayExeFile = Join-Path $installDirectory 'LanLensAgentTray.exe'
    foreach ($name in @('Protect-LanLensOwnedPath','Install-LanLensStartMenuShortcut')) {
        $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        . ([ScriptBlock]::Create($definition.Extent.Text))
    }
    $shortcutDirectory = Join-Path $root 'shortcuts'; New-Item -ItemType Directory -Path $shortcutDirectory | Out-Null
    Install-LanLensStartMenuShortcut -ShortcutDirectory $shortcutDirectory
    $shell = New-Object -ComObject WScript.Shell
    try {
        $shortcut = $shell.CreateShortcut((Join-Path $shortcutDirectory 'LanLens Agent.lnk'))
        [LanLensControlTests]::Check($shortcut.TargetPath -eq $trayExeFile -and $shortcut.Arguments -eq '--show', 'Start-menu shortcut does not reopen the tray window.')
    } finally { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) | Out-Null }
    Write-Host 'PASS: actual HTTPS manifest/assets, native installer/compiler, corruption rejection, readiness rollback, staged update completion, preserved enrollment and discoverable tray shortcut.'
} finally {
    $env:ProgramData = $originalProgramData
    if ($fixture) { $fixture.Dispose() }
    if ($created) { Remove-LocalUser -Name $user }
    Remove-Item "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue
    Remove-Variable LanLensHttpsFixture -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    $password = $null
}
