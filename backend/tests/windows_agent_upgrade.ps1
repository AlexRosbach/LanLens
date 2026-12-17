# Update from the released Windows agent to the one in this source tree.
param([string]$ReleasedTag = 'v1.7.0')
$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$assets = Join-Path $repository 'backend\assets\windows_agent'
$root = Join-Path ([IO.Path]::GetTempPath()) ('LanLens-upgrade-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$references = @('/r:System.dll', '/r:System.Core.dll', '/r:System.ServiceProcess.dll', '/r:System.Management.dll', '/r:System.Web.Extensions.dll', '/r:System.Net.Http.dll')
try {
    Push-Location $repository
    try {
        & git fetch --quiet --depth 1 origin "refs/tags/${ReleasedTag}:refs/tags/${ReleasedTag}"
        if ($LASTEXITCODE -ne 0) { throw 'The released version could not be fetched.' }
        # cmd keeps the bytes; PowerShell redirection would re-encode the file.
        & cmd /c "git show ${ReleasedTag}:backend/assets/windows_agent/LanLensAgent.cs > `"$root\released.cs`""
        if ($LASTEXITCODE -ne 0) { throw 'The released agent source is missing.' }
    } finally { Pop-Location }
    foreach ($variant in @(@{ Name = 'released'; Source = "$root\released.cs"; Call = 'Stage' }, @{ Name = 'current'; Source = (Join-Path $assets 'LanLensAgent.cs'); Call = 'Confirm' })) {
        $folder = Join-Path $root $variant.Name
        New-Item -ItemType Directory -Path $folder | Out-Null
        & $compiler /nologo /target:exe "/out:$folder\LanLensAgent.exe" $references $variant.Source
        if ($LASTEXITCODE -ne 0) { throw "The $($variant.Name) agent did not compile." }
        & $compiler /nologo /target:library "/out:$folder\Upgrade.dll" "/reference:$folder\LanLensAgent.exe" $references (Join-Path $PSScriptRoot 'windows_agent_upgrade.cs')
        if ($LASTEXITCODE -ne 0) { throw "The upgrade check for the $($variant.Name) agent did not compile." }
        # A process of its own: both agents use the same assembly name.
        $command = "`$ErrorActionPreference='Stop'; [Reflection.Assembly]::LoadFrom('$folder\LanLensAgent.exe') | Out-Null; [Reflection.Assembly]::LoadFrom('$folder\Upgrade.dll') | Out-Null; [LanLensUpgradeFixture]::$($variant.Call)('$root\installation', '$assets')"
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $command
        if ($LASTEXITCODE -ne 0) { throw "Upgrade step $($variant.Call) failed." }
    }
    Write-Host "PASS: the released agent $ReleasedTag verifies and stages the new package; the new agent confirms the update and keeps registration, sequence and schedule."
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
