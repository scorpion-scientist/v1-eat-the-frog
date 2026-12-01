param(
    [Parameter(Mandatory)][ValidateSet('Inspect','Set','Probe','Flush')][string]$Action,
    [int]$Index, [string]$Guid, [ValidateSet('ipv4','ipv6')][string]$Family,
    [ValidateSet('dhcp','static')][string]$Mode, [string]$Addresses
)
$ErrorActionPreference = 'Stop'
function Netsh([string[]]$Arguments) {
    $result = & "$env:SystemRoot\System32\netsh.exe" @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Windows DNS command failed' }
    return ($result -join "`n")
}

if ($Action -eq 'Inspect') {
    $active = @(Get-NetIPInterface | Where-Object {
        $_.ConnectionState -eq 'Connected' -and $_.InterfaceIndex -ne 1
    } | Select-Object -ExpandProperty InterfaceIndex -Unique)
    if ($Index -eq 0) {
        # A single connected, ordinary adapter avoids split DNS and fallback
        # through adapters that this prototype cannot safely take ownership of.
        if ($active.Count -ne 1 -or (Get-DnsClientNrptPolicy -Effective)) { throw 'Unsupported network topology' }
        $Index = $active[0]
        $adapter = Get-NetAdapter -InterfaceIndex $Index
        if (!$adapter.HardwareInterface) { throw 'A physical Ethernet or Wi-Fi adapter is required' }
    } else {
        $adapter = Get-NetAdapter -InterfaceIndex $Index
        if ([string]$adapter.InterfaceGuid -ne $Guid) { throw 'Adapter identity changed' }
    }
    $families = foreach ($f in 'ipv4','ipv6') {
        $dns = Netsh @('interface', $f, 'show', 'dnsservers', "name=$Index")
        if ($dns -match 'configured through DHCP') { $source = 'dhcp' }
        elseif ($dns -match 'Statically Configured DNS Servers') { $source = 'static' }
        else { throw 'DNS source unavailable. English Windows output is required.' }
        $list = @((Get-DnsClientServerAddress -InterfaceIndex $Index -AddressFamily $f).ServerAddresses |
            Where-Object { $_ })
        [ordered]@{family=$f; mode=$source; addresses=$list}
    }
    $routes = if (!$Guid) { @(Get-NetRoute -InterfaceIndex $Index | Where-Object {
        $_.DestinationPrefix -in '0.0.0.0/0','::/0'
    } | Sort-Object NextHop | Select-Object -ExpandProperty NextHop) }
    $prefixes = if (!$Guid) { @(Get-NetIPAddress -InterfaceIndex $Index | Where-Object {
        $_.AddressState -eq 'Preferred' -and $_.SuffixOrigin -ne 'Random'
    } | Sort-Object IPAddress | Select-Object -ExpandProperty IPAddress) }
    [ordered]@{index=$Index; guid=[string]$adapter.InterfaceGuid; signature=(@($routes)+@($prefixes) -join ','); families=@($families)} | ConvertTo-Json -Depth 5 -Compress
} elseif ($Action -eq 'Set') {
    if ([string](Get-NetAdapter -InterfaceIndex $Index).InterfaceGuid -ne $Guid) { throw 'Adapter identity changed' }
    if ($Mode -eq 'dhcp') {
        $null = Netsh @('interface', $Family, 'set', 'dnsservers', "name=$Index", 'source=dhcp')
    } else {
        $list = @($Addresses -split ',' | Where-Object { $_ })
        $first = if ($list.Count) { $list[0] } else { 'none' }
        $null = Netsh @('interface', $Family, 'set', 'dnsservers', "name=$Index", 'source=static', "address=$first", 'validate=no')
        for ($i = 1; $i -lt $list.Count; $i++) {
            $null = Netsh @('interface', $Family, 'add', 'dnsservers', "name=$Index", "address=$($list[$i])", "index=$($i + 1)", 'validate=no')
        }
    }
} elseif ($Action -eq 'Probe') {
    $answer = Resolve-DnsName -Name 'focus-local-health.invalid.' -Type TXT -DnsOnly -NoHostsFile -QuickTimeout
    if ('focus-local' -notin @($answer.Strings)) { throw 'System DNS did not reach the local filter' }
} else {
    Clear-DnsClientCache
}
