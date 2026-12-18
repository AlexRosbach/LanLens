# Windows Agent collectors must deliver umlauts unchanged whatever console code
# page the machine uses. German systems default to 850.
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Join-Path $env:RUNNER_TEMP 'LanLensAgent.exe'))
$type = $assembly.GetType('LanLensAgent', $true)
$agent = [Activator]::CreateInstance($type)
$method = $type.GetMethod('PowerShellJson', [Reflection.BindingFlags]'Instance,NonPublic')
if (-not $method) { throw 'Collector method not found.' }
# This file stays ASCII: "Kumulatives Update fuer Aeoe" with real umlauts and a Euro sign.
$expected = 'Kumulatives Update f' + [char]0xFC + 'r ' + [char]0xC4 + [char]0xD6 + [char]0xDF + ' ' + [char]0x20AC + " 'x'"
$collector = '[pscustomobject]@{Title=(''Kumulatives Update f''+[char]0xFC+''r ''+[char]0xC4+[char]0xD6+[char]0xDF+'' ''+[char]0x20AC+'' ''+[char]39+''x''+[char]39); Count=2} | ConvertTo-Json -Compress'
foreach ($codePage in 850, 437, 65001) {
    & chcp.com $codePage | Out-Null
    $value = $method.Invoke($agent, @($collector))
    if ($null -eq $value) { throw "Code page ${codePage}: the collector returned nothing." }
    if ($value['Title'] -cne $expected) { throw "Code page ${codePage}: unexpected text $($value['Title'])" }
    if ($value['Count'] -ne 2) { throw "Code page ${codePage}: JSON structure changed." }
}
# Collectors without output, such as a missing IIS module, are still omitted.
if ($null -ne $method.Invoke($agent, @('if($false){1}'))) { throw 'Empty output must be omitted.' }
$multi = $method.Invoke($agent, @('@([pscustomobject]@{A=1},[pscustomobject]@{A=2}) | ConvertTo-Json'))
if (@($multi).Count -ne 2) { throw 'Formatted JSON with several lines must stay valid.' }
Write-Output 'Windows Agent encoding verified.'
