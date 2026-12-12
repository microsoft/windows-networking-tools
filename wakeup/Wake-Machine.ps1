<#
.SYNOPSIS
    Sends a Wake-on-LAN magic packet to an on-link machine and optionally waits for it to come up.

.DESCRIPTION
    Builds a magic packet (6 x 0xFF followed by the target MAC repeated 16 times) and sends it as a
    UDP broadcast out of every active local IPv4 interface - both to 255.255.255.255 and to that
    interface's subnet broadcast address - on each requested port. Broadcast is used because a
    sleeping machine's ARP entry and the switch's MAC-table entry expire, so unicast may never arrive.

    If -ComputerName is given, the script then polls a TCP port (RDP 3389 by default) until the
    machine responds or -TimeoutSeconds elapses.

    If -MacAddress is omitted, the MAC is found by trying, in order:
      1. The MAC previously saved for -ComputerName (see -KnownHostsPath).
      2. The local neighbor (ARP/ND) cache for the addresses -ComputerName resolves to. Windows keeps
         the last-known MAC even after the entry becomes Unreachable, so this often works while
         the target sleeps.
      3. A ping to trigger ARP, then the neighbor cache again (only works if the target is awake).
      4. Prompting for it.
    A MAC found by steps 2-4 is saved for -ComputerName so later runs work after the neighbor
    cache has aged out (e.g. after a reboot).

.PARAMETER KnownHostsPath
    JSON file mapping computer names to MAC addresses.
    Defaults to %LOCALAPPDATA%\Wake-Machine\known-hosts.json.

.EXAMPLE
    .\Wake-Machine.ps1 -ComputerName MYDESKTOP
    Finds MYDESKTOP's MAC, wakes it, and waits until RDP (3389) answers.

.EXAMPLE
    .\Wake-Machine.ps1 -MacAddress 00-11-22-33-44-55
    Wakes the machine with that MAC and returns immediately.

.EXAMPLE
    .\Wake-Machine.ps1 -ComputerName MYDESKTOP -WhatIf
    Shows the MAC that would be used and the interfaces/addresses the packet would be sent to.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^([0-9A-Fa-f]{2}[-:]?){5}[0-9A-Fa-f]{2}$')]
    [string]$MacAddress,

    [string]$ComputerName,

    [int[]]$Port = @(9, 7),

    [ValidateRange(1, 20)]
    [int]$Repeat = 3,

    [int]$WaitPort = 3389,

    [ValidateRange(1, 3600)]
    [int]$TimeoutSeconds = 120,

    [string]$KnownHostsPath = (Join-Path $env:LOCALAPPDATA 'Wake-Machine\known-hosts.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$macPattern = '^([0-9A-Fa-f]{2}[-:]?){5}[0-9A-Fa-f]{2}$'

function ConvertTo-NormalizedMac([string]$Mac) {
    (($Mac -replace '[-:]', '').ToUpper()) -replace '(..)(?!$)', '$1-'
}

function Read-KnownHosts {
    $map = @{}
    if (Test-Path -LiteralPath $KnownHostsPath) {
        $json = Get-Content -LiteralPath $KnownHostsPath -Raw | ConvertFrom-Json
        if ($json) { foreach ($p in $json.PSObject.Properties) { $map[$p.Name.ToLowerInvariant()] = [string]$p.Value } }
    }
    $map
}

function Save-KnownHost([string]$Name, [string]$Mac) {
    $map = Read-KnownHosts
    if ($map[$Name.ToLowerInvariant()] -eq $Mac) { return }
    $map[$Name.ToLowerInvariant()] = $Mac
    $dir = Split-Path -Parent $KnownHostsPath
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -WhatIf:$false | Out-Null }
    $map | ConvertTo-Json | Set-Content -LiteralPath $KnownHostsPath -Encoding UTF8 -WhatIf:$false
    Write-Verbose "Saved $Name = $Mac to $KnownHostsPath"
}

function Get-NeighborMac([System.Net.IPAddress[]]$Addresses) {
    $entries = foreach ($a in $Addresses) {
        Get-NetNeighbor -IPAddress $a.ToString() -ErrorAction SilentlyContinue
    }
    $valid = @($entries | Where-Object {
        $_.LinkLayerAddress -match $macPattern -and
        $_.LinkLayerAddress -notmatch '^(00-?){5}00$' -and
        $_.LinkLayerAddress -notmatch '^(FF-?){5}FF$'
    })
    # Prefer entries that recently answered over Unreachable ones.
    $best = $valid | Sort-Object { if ($_.State -eq 'Unreachable') { 1 } else { 0 } } | Select-Object -First 1
    if ($best) { ConvertTo-NormalizedMac $best.LinkLayerAddress }
}

function Resolve-TargetMac([string]$Name) {
    if ($Name) {
        $known = (Read-KnownHosts)[$Name.ToLowerInvariant()]
        if ($known) {
            Write-Verbose "Using saved MAC for ${Name}: $known"
            return $known
        }

        $addresses = @()
        try { $addresses = @([System.Net.Dns]::GetHostAddresses($Name)) } catch { Write-Verbose "Could not resolve ${Name}: $($_.Exception.Message)" }
        if ($addresses.Count -gt 0) {
            $mac = Get-NeighborMac $addresses
            if (-not $mac) {
                Write-Verbose "No neighbor entry for $Name; pinging to trigger ARP/ND."
                $ping = [System.Net.NetworkInformation.Ping]::new()
                try {
                    foreach ($a in $addresses) { try { [void]$ping.Send($a, 1000) } catch { } }
                } finally { $ping.Dispose() }
                $mac = Get-NeighborMac $addresses
            }
            if ($mac) {
                Write-Host "Found MAC for $Name in neighbor cache: $mac"
                if (-not $WhatIfPreference) { Save-KnownHost $Name $mac }
                return $mac
            }
        }
        Write-Host "Could not determine the MAC address for $Name. (Run once with -ComputerName while it is awake, or pass -MacAddress, and it will be remembered.)"
    }

    [string]$entered = Read-Host 'Enter the MAC address of the machine to wake (e.g. 00-11-22-33-44-55)'
    if ([string]::IsNullOrWhiteSpace($entered) -or $entered -notmatch $macPattern) { throw "'$entered' is not a valid MAC address." }
    $mac = ConvertTo-NormalizedMac $entered
    if ($Name -and -not $WhatIfPreference) { Save-KnownHost $Name $mac }
    $mac
}

function New-MagicPacket([string]$Mac) {
    $hex = $Mac -replace '[-:]', ''
    $macBytes = [byte[]]::new(6)
    for ($i = 0; $i -lt 6; $i++) { $macBytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    $packet = [byte[]]::new(102)
    for ($i = 0; $i -lt 6; $i++) { $packet[$i] = 0xFF }
    for ($r = 0; $r -lt 16; $r++) { [Array]::Copy($macBytes, 0, $packet, 6 + $r * 6, 6) }
    , $packet
}

function Get-SubnetBroadcast([System.Net.IPAddress]$Address, [int]$PrefixLength) {
    $ip = $Address.GetAddressBytes()
    [array]::Reverse($ip)
    $ipInt = [BitConverter]::ToUInt32($ip, 0)
    $hostMask = if ($PrefixLength -ge 32) { [uint32]0 } else { [uint32]([math]::Pow(2, 32 - $PrefixLength) - 1) }
    $bcast = [BitConverter]::GetBytes([uint32]($ipInt -bor $hostMask))
    [array]::Reverse($bcast)
    [System.Net.IPAddress]::new($bcast)
}

function Get-LocalIPv4Interfaces {
    $upIfIndexes = (Get-NetAdapter | Where-Object Status -eq 'Up').ifIndex
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.InterfaceIndex -in $upIfIndexes -and
            $_.InterfaceAlias -ne 'vEthernet (Default Switch)' -and
            $_.IPAddress -notlike '127.*' -and
            $_.IPAddress -notlike '169.254.*' -and
            $_.AddressState -eq 'Preferred'
        }
}

if ($MacAddress) {
    $MacAddress = ConvertTo-NormalizedMac $MacAddress
    if ($ComputerName -and -not $WhatIfPreference) { Save-KnownHost $ComputerName $MacAddress }
} else {
    $MacAddress = Resolve-TargetMac $ComputerName
}

$packet = New-MagicPacket $MacAddress
$interfaces = @(Get-LocalIPv4Interfaces)
if ($interfaces.Count -eq 0) { throw 'No active IPv4 interfaces found to send the magic packet from.' }

$sent = 0
foreach ($if in $interfaces) {
    $local = [System.Net.IPAddress]::Parse($if.IPAddress)
    $targets = @(
        [System.Net.IPAddress]::Broadcast,
        (Get-SubnetBroadcast $local $if.PrefixLength)
    ) | Select-Object -Unique

    $desc = "$($if.InterfaceAlias) [$($if.IPAddress)/$($if.PrefixLength)] -> $($targets -join ', ') ports $($Port -join ',')"
    if (-not $PSCmdlet.ShouldProcess($desc, "Send magic packet for $MacAddress")) { continue }

    $udp = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new($local, 0))
    try {
        $udp.EnableBroadcast = $true
        for ($r = 0; $r -lt $Repeat; $r++) {
            foreach ($t in $targets) {
                foreach ($p in $Port) {
                    try {
                        [void]$udp.Send($packet, $packet.Length, [System.Net.IPEndPoint]::new($t, $p))
                        $sent++
                    } catch {
                        Write-Verbose "Send failed on $desc to ${t}:${p}: $($_.Exception.Message)"
                    }
                }
            }
            Start-Sleep -Milliseconds 100
        }
        Write-Verbose "Sent via $desc"
    } finally {
        $udp.Dispose()
    }
}

if ($WhatIfPreference) { return }
if ($sent -eq 0) { throw 'Failed to send any magic packets.' }
Write-Host "Sent $sent magic packet(s) for $MacAddress."

if (-not $ComputerName) { return }

Write-Host "Waiting up to $TimeoutSeconds s for ${ComputerName}:$WaitPort ..." -NoNewline
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    $tcp = [System.Net.Sockets.TcpClient]::new()
    try {
        $connect = $tcp.ConnectAsync($ComputerName, $WaitPort)
        if ($connect.Wait(2000) -and $tcp.Connected) {
            Write-Host ' up.'
            return
        }
    } catch {
        # Name resolution or connection refused while the machine is still resuming.
    } finally {
        $tcp.Dispose()
    }
    Write-Host '.' -NoNewline
    Start-Sleep -Seconds 2
}
Write-Host ''
Write-Error "${ComputerName}:$WaitPort did not respond within $TimeoutSeconds seconds."
exit 1
