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
# The certificate collector against the real store: the public part and a flag, nothing else.
$command = $type.GetField('CertificateCommand').GetValue($null)
$certificate = New-SelfSignedCertificate -DnsName 'lanlens-collector.example.test' -CertStoreLocation 'Cert:\LocalMachine\My' -FriendlyName $expected
try {
    $value = $method.Invoke($agent, @($command))
    if ($null -eq $value -or $value['Format'] -cne 'lanlens-certificates') { throw 'The certificate collector returned nothing.' }
    $der = [Convert]::ToBase64String($certificate.RawData)
    $found = @($value['Certificates'] | Where-Object { $_['Der'] -ceq $der })
    if ($found.Count -ne 1) { throw "The new certificate was found $($found.Count) times." }
    if ($found[0]['Store'] -cne 'My' -or $found[0]['PrivateKey'] -ne $true) { throw 'Store or key flag is wrong.' }
    if ($found[0]['Name'] -cne $expected) { throw "Unexpected friendly name $($found[0]['Name'])" }
    if (($found[0].Keys | Sort-Object) -join ',' -cne 'Der,Name,PrivateKey,Store') { throw 'The collector sends other fields.' }
} finally {
    Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($certificate.Thumbprint)" -DeleteKey
}
Write-Output 'Windows Agent encoding verified.'
