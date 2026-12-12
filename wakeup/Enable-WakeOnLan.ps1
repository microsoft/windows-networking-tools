#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Configures the machine to be woken from S3 sleep by a Wake-on-LAN magic packet.

.DESCRIPTION
    Run elevated on the machine to be woken. Settings are applied to the PHYSICAL adapter that
    carries the given MAC, even when it is bound to an external Hyper-V vSwitch, because the
    physical NIC matches magic packets in hardware while the OS (and the vSwitch) are asleep.

    - Enables wake on magic packet; disables wake on pattern match (avoids spurious wakes).
    - Lets the OS power the device down (required for the wake options to be armed).
    - Disables Realtek/NIC power-saving features that can drop the link during sleep.
    - Arms the device for wake via powercfg and reports the result.

    NOTE: changing advanced NIC properties resets the adapter, causing a brief network drop.
    Run this from the console or be prepared to reconnect if you are remoted in.

    BIOS/UEFI settings must be done separately: enable Wake on LAN / "Power On by PCI-E" and
    disable ErP / Deep Sleep.

.PARAMETER MacAddress
    MAC of the physical adapter to configure. If omitted, the only physical adapter that is Up is
    used; the script stops if there is not exactly one.

.EXAMPLE
    .\Enable-WakeOnLan.ps1 -WhatIf
.EXAMPLE
    .\Enable-WakeOnLan.ps1 -MacAddress 00-11-22-33-44-55
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^([0-9A-Fa-f]{2}[-:]?){5}[0-9A-Fa-f]{2}$')]
    [string]$MacAddress
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($MacAddress) {
    $normalizedMac = ($MacAddress -replace '[-:]', '').ToUpper() -replace '(..)(?!$)', '$1-'
    $nic = Get-NetAdapter -Physical | Where-Object MacAddress -eq $normalizedMac
    if (-not $nic) { throw "No physical adapter found with MAC $normalizedMac." }
    if (@($nic).Count -gt 1) { throw "Multiple physical adapters have MAC ${normalizedMac}: $($nic.Name -join ', ')" }
} else {
    $nic = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($nic.Count -ne 1) {
        throw "Found $($nic.Count) physical adapters that are Up ($($nic.Name -join ', ')). Specify -MacAddress."
    }
    $nic = $nic[0]
}
Write-Host "Physical adapter: $($nic.Name) ($($nic.InterfaceDescription))"

Write-Host "`n== Sleep states (powercfg /a) =="
$sleepStates = powercfg /a | Out-String
Write-Host $sleepStates
$available = ($sleepStates -split 'not available')[0]
if ($available -notmatch 'Standby \(S3\)') {
    Write-Warning 'S3 is not listed as available. If this machine uses Modern Standby (S0 Low Power Idle), WoL behaviour differs.'
}

function Invoke-Step([string]$Description, [scriptblock]$Action) {
    try { & $Action } catch { Write-Warning "$Description failed: $($_.Exception.Message)" }
}

# "Allow the computer to turn off this device" is read-only via the NetAdapter cmdlets; it is stored
# as PnPCapabilities in the adapter's driver key. Bits 0x08/0x10 disable it (and therefore wake).
$driverKey = (Get-PnpDeviceProperty -InstanceId $nic.PnPDeviceID -KeyName DEVPKEY_Device_Driver -WhatIf:$false).Data
$classKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$driverKey"
$classItem = Get-ItemProperty -Path $classKey -ErrorAction SilentlyContinue
$pnpCaps = if ($classItem -and $classItem.PSObject.Properties['PnPCapabilities']) { $classItem.PnPCapabilities } else { $null }
$needsRestart = $false
if ($null -ne $pnpCaps -and ($pnpCaps -band 0x18)) {
    $newCaps = $pnpCaps -band (-bnot 0x18)
    if ($PSCmdlet.ShouldProcess("$classKey PnPCapabilities", "Set $pnpCaps -> $newCaps (allow device power-off/wake)")) {
        Invoke-Step 'Setting PnPCapabilities' {
            Set-ItemProperty -Path $classKey -Name PnPCapabilities -Value $newCaps -Type DWord
            $script:needsRestart = $true
        }
    }
}

$pmSettings = [ordered]@{
    WakeOnMagicPacket       = 'Enabled'
    WakeOnPattern           = 'Disabled'
    DeviceSleepOnDisconnect = 'Disabled'
}
$pmCurrent = Get-NetAdapterPowerManagement -Name $nic.Name
foreach ($setting in $pmSettings.Keys) {
    $value = "$($pmCurrent.$setting)"
    if ($value -eq $pmSettings[$setting] -or $value -eq 'Unsupported') { continue }
    if ($PSCmdlet.ShouldProcess("$($nic.Name): $setting", "Set $value -> $($pmSettings[$setting])")) {
        Invoke-Step "Setting $setting" {
            $params = @{ Name = $nic.Name; NoRestart = $true; $setting = $pmSettings[$setting] }
            Set-NetAdapterPowerManagement @params
            $script:needsRestart = $true
        }
    }
}

# Registry keyword -> desired value. Only keywords the driver exposes are changed.
$desired = [ordered]@{
    '*WakeOnMagicPacket' = '1'   # Wake on Magic Packet
    '*WakeOnPattern'     = '0'   # Wake on pattern match (off: prevents spurious wakes)
    'S5WakeOnLan'        = '1'   # Shutdown Wake-On-Lan (harmless; also helps from S5)
    '*EEE'               = '0'   # Energy-Efficient Ethernet
    'AdvancedEEE'        = '0'   # Advanced EEE
    'EnableGreenEthernet'= '0'   # Green Ethernet
    'PowerSavingMode'    = '0'   # Power Saving Mode
    'GigaLite'           = '0'   # Gigabit Lite (link downshift)
    '*SelectiveSuspend'  = '0'   # Selective suspend
}

$current = Get-NetAdapterAdvancedProperty -Name $nic.Name -AllProperties -ErrorAction SilentlyContinue
foreach ($kw in $desired.Keys) {
    $prop = $current | Where-Object RegistryKeyword -eq $kw
    if (-not $prop) { Write-Verbose "Driver does not expose '$kw'; skipping."; continue }
    $value = @($prop.RegistryValue)[0]
    if ("$value" -eq $desired[$kw]) { continue }
    if ($prop.ValidRegistryValues -and $desired[$kw] -notin $prop.ValidRegistryValues) {
        Write-Verbose "'$kw' does not accept '$($desired[$kw])'; skipping."
        continue
    }
    if ($PSCmdlet.ShouldProcess("$($nic.Name): $($prop.DisplayName) ($kw)", "Set $value -> $($desired[$kw])")) {
        Invoke-Step "Setting $($prop.DisplayName)" {
            Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword $kw -RegistryValue $desired[$kw] -NoRestart
            $script:needsRestart = $true
        }
    }
}

# Keyword -> desired display value, for settings whose registry encoding varies by driver.
# Realtek defaults WolShutdownLinkSpeed to "10 Mbps First"; many enterprise switch ports won't
# link at 10 Mbps, so the link drops in S3 and the magic packet never arrives.
$desiredDisplay = [ordered]@{
    'WolShutdownLinkSpeed' = 'Not Speed Down'
}
foreach ($kw in $desiredDisplay.Keys) {
    $prop = $current | Where-Object RegistryKeyword -eq $kw
    if (-not $prop) { Write-Verbose "Driver does not expose '$kw'; skipping."; continue }
    $want = $desiredDisplay[$kw]
    if ($prop.DisplayValue -eq $want) { continue }
    if ($prop.ValidDisplayValues -and $want -notin $prop.ValidDisplayValues) {
        Write-Verbose "'$kw' does not accept '$want'; skipping."
        continue
    }
    if ($PSCmdlet.ShouldProcess("$($nic.Name): $($prop.DisplayName) ($kw)", "Set '$($prop.DisplayValue)' -> '$want'")) {
        Invoke-Step "Setting $($prop.DisplayName)" {
            Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword $kw -DisplayValue $want -NoRestart
            $script:needsRestart = $true
        }
    }
}

if ($needsRestart -and $PSCmdlet.ShouldProcess($nic.Name, 'Restart adapter to apply changes')) {
    Invoke-Step 'Restarting adapter' { Restart-NetAdapter -Name $nic.Name }
}

if ($PSCmdlet.ShouldProcess($nic.InterfaceDescription, 'powercfg /deviceenablewake')) {
    powercfg /deviceenablewake "$($nic.InterfaceDescription)" | Out-Null
}

Write-Host "`n== Power management =="
Get-NetAdapterPowerManagement -Name $nic.Name |
    Format-List AllowComputerToTurnOffDevice, WakeOnMagicPacket, WakeOnPattern, DeviceSleepOnDisconnect

Write-Host "== Wake/power advanced properties =="
Get-NetAdapterAdvancedProperty -Name $nic.Name |
    Where-Object { $_.RegistryKeyword -in @($desired.Keys) + @($desiredDisplay.Keys) } |
    Format-Table DisplayName, DisplayValue, RegistryKeyword -AutoSize

Write-Host "== Wake-armed devices (powercfg /devicequery wake_armed) =="
$armed = powercfg /devicequery wake_armed
$armed | ForEach-Object { Write-Host "  $_" }
if ($armed -notcontains $nic.InterfaceDescription) {
    Write-Warning "$($nic.InterfaceDescription) is not wake-armed. Check Device Manager > Power Management."
}

Write-Host "`nAfter a test wake, run 'powercfg /lastwake' to confirm the NIC was the wake source."
