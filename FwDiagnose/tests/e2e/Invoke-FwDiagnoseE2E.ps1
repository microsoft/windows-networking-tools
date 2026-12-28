#Requires -Version 7.4

<#
.SYNOPSIS
Host-side orchestrator for running FwDiagnose E2E suites on the isolated Hyper-V VM FwDiagnose-E2E.

.DESCRIPTION
Purpose:
    Standalone host-side runner (not intended to be dot-sourced) that orchestrates Step 9 E2E validation
    against the disposable Hyper-V VM FwDiagnose-E2E. Verifies host/VM/switch/IP identity guards and guest
    $env:COMPUTERNAME via PowerShell Direct before any file copy, network change, or snapshot restore; optionally
    builds the Gate 5 base commit (49fb247) in a temporary git worktree; deploys binaries/schemas/scripts via
    Copy-VMFile; drives Core scenarios over PowerShell Direct; collects artifacts via
    Copy-Item -FromSession in finally even on failure; and unconditionally restores the baseline snapshot in
    finally whenever the verified guest was touched.

Preconditions:
    - PowerShell 7.4 or later on Windows; elevated Administrator on the Hyper-V host.
    - -VmName must be 'FwDiagnose-E2E', -ApprovedGuestName must be 'DESKTOP-JROJQ1U', and -SwitchName must be
      an Internal switch not matching ^ctsRel|^Wesp|^Default.
    - Isolated Hyper-V VM -VmName exists with switch -SwitchName and checkpoint -BaselineSnapshotName.
    - DPAPI-protected guest Administrator credential XML exists at -CredentialPath
      (default: %LOCALAPPDATA%\FwDiagnoseE2E\admin.cred.xml; never stored in repo or logs).
    - Freshly built host binaries exist under the repository root (x64\Debug\FwDiagnose.exe,
      x64\Debug\New-FwRuleAtSchemaVersion.exe, x64\Debug\Wow64Probe.exe, Debug\FwDiagnose.exe,
      Debug\Wow64Probe.exe).
    - No forbidden callout flags exist anywhere under FwDiagnose\tests\e2e\.

Post-conditions:
    - Writes manifest.json (including A2..A8 approvals with UTC timestamps and guestCoreArgList) and collects guest
      artifacts under <ArtifactsRoot>\<RunGuid>\ on the host in finally before restoring the VM snapshot.
    - Removes any temporary git worktree (deleting the packages junction non-recursively and verifying its
      removal before git worktree remove).
    - Closes the PowerShell Direct session and unconditionally restores -BaselineSnapshotName on -VmName in
      finally whenever the verified guest received files or executed guest actions.
    - Exits 0 when all enabled scenarios and cleanup pass; exits 1 on any guard, scenario, validation, or cleanup
      failure.
#>
[CmdletBinding()]
param(
    [string]$VmName = 'FwDiagnose-E2E',
    [string]$ApprovedGuestName = 'DESKTOP-JROJQ1U',
    [string]$SwitchName = 'FwdE2E-Internal',
    [string]$BaselineSnapshotName = 'fwd-e2e-baseline',
    [string]$CredentialPath = (Join-Path $env:LOCALAPPDATA 'FwDiagnoseE2E\admin.cred.xml'),
    [string]$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path,
    [string]$ArtifactsRoot = (Join-Path $PSScriptRoot 'artifacts'),
    [string]$BaseCommit = '49fb247',
    [switch]$SkipBaseBuild,
    [hashtable]$Approvals = @{},
    [switch]$AllowA2,
    [switch]$AllowA3,
    [switch]$AllowA4,
    [switch]$AllowA5,
    [switch]$AllowA6,
    [switch]$AllowA8
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'FwDiagnoseE2E.Fixtures.psm1'
Import-Module -Name $modulePath -Force

$guardResult = Test-E2EHarnessNoForbiddenFlags -E2eRoot $PSScriptRoot
if (-not $guardResult.Passed)
{
    Write-Error "REFUSED: Forbidden callout flag detected in tests\e2e: $($guardResult.Hits | ConvertTo-Json -Compress)"
    exit 1
}

if (-not (Test-Path -LiteralPath $CredentialPath -PathType Leaf))
{
    Write-Error "Credential file not found at '$CredentialPath'. Provision via Export-Clixml before running."
    exit 1
}

if ($VmName -cne 'FwDiagnose-E2E')
{
    Write-Error "REFUSED: Host target VmName '$VmName' must be exact 'FwDiagnose-E2E'."
    exit 1
}

if ($ApprovedGuestName -cne 'DESKTOP-JROJQ1U')
{
    Write-Error "REFUSED: ApprovedGuestName '$ApprovedGuestName' must be exact 'DESKTOP-JROJQ1U'."
    exit 1
}

if ($SwitchName -match '^(?:ctsRel|Wesp|Default)')
{
    Write-Error "REFUSED: SwitchName '$SwitchName' matches a protected host switch prefix."
    exit 1
}

$vmSwitch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if (-not $vmSwitch -or $vmSwitch.SwitchType -ne 'Internal')
{
    Write-Error "REFUSED: Hyper-V switch '$SwitchName' must exist and have SwitchType 'Internal'."
    exit 1
}

$snap = Get-VMSnapshot -VMName $VmName -Name $BaselineSnapshotName -ErrorAction SilentlyContinue
if (-not $snap)
{
    Write-Error "Baseline snapshot '$BaselineSnapshotName' not found on VM '$VmName'."
    exit 1
}

$runGuid = ([guid]::NewGuid()).ToString('D')
$hostArtifactDir = Join-Path $ArtifactsRoot $runGuid
$null = New-Item -ItemType Directory -Path $hostArtifactDir -Force

$headCommit = (& git -C $RepoRoot rev-parse HEAD).Trim()
$tempWorktree = $null
$session = $null
$verifiedTargetVm = $false
$guestMutated = $false
$overallPassed = $true
$binaryHashes = [ordered]@{}

function Copy-FileToGuest
{
    param(
        [string]$SourcePath,
        [string]$DestPath
    )

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf))
    {
        throw "Required deployment file missing: $SourcePath"
    }
    Copy-VMFile -VMName $VmName -SourcePath $SourcePath -DestinationPath $DestPath -CreateFullPath -FileSource Host -Force
}

function Send-UdpStimulus
{
    param(
        [string]$SourceAddress,
        [string]$TargetAddress,
        [int]$TargetPort,
        [int]$Count = 5
    )

    $localEp = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($SourceAddress), 0)
    $udp = [System.Net.Sockets.UdpClient]::new($localEp)
    try
    {
        $payload = [System.Text.Encoding]::ASCII.GetBytes('FwDiagnose-E2E-Probe')
        for ($i = 0; $i -lt $Count; $i++)
        {
            $null = $udp.Send($payload, $payload.Length, $TargetAddress, $TargetPort)
            Start-Sleep -Milliseconds 100
        }
    }
    finally
    {
        $udp.Dispose()
    }
}

try
{
    $cred = Import-Clixml -LiteralPath $CredentialPath
    $guestRoot = 'C:\fwd-e2e'

    # Ensure VM is running and verify guest identity via PowerShell Direct BEFORE any Copy-VMFile, IP change, or restore
    $vm = Get-VM -Name $VmName
    if ($vm.State -ne 'Running')
    {
        Start-VM -Name $VmName | Out-Null
    }

    $sessionDeadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $sessionDeadline)
    {
        try
        {
            $session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop
            break
        }
        catch
        {
            Start-Sleep -Seconds 2
        }
    }
    if (-not $session) { throw "Could not open PowerShell Direct session to $VmName." }

    $guestOsInfo = Invoke-Command -Session $session -ScriptBlock {
        $ci = Get-ComputerInfo -Property CsName, OsBuildNumber, WindowsVersion
        [pscustomobject]@{
            ComputerName   = $env:COMPUTERNAME
            OsBuildNumber  = $ci.OsBuildNumber
            WindowsVersion = $ci.WindowsVersion
        }
    }
    if ($guestOsInfo.ComputerName -cne $ApprovedGuestName)
    {
        throw "REFUSED: Guest computer '$($guestOsInfo.ComputerName)' does not match approved VM '$ApprovedGuestName'."
    }
    $verifiedTargetVm = $true

    $baseBinExe = $null
    if (-not $SkipBaseBuild -and $BaseCommit)
    {
        $tempWorktree = Join-Path $env:LOCALAPPDATA "FwDiagnoseE2E\base-$BaseCommit-$runGuid"
        & git -C $RepoRoot worktree add --detach $tempWorktree $BaseCommit
        if ($LASTEXITCODE -ne 0) { throw "git worktree add failed for $BaseCommit" }

        $msbuild = 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\MSBuild\Current\Bin\amd64\MSBuild.exe'
        if (-not (Test-Path -LiteralPath $msbuild)) { $msbuild = 'msbuild.exe' }

        $solDirWithSlash = "$tempWorktree\"
        $baseProj = Join-Path $tempWorktree 'FwDiagnose\FwDiagnose.vcxproj'
        # Reuse existing restored packages folder from primary repo if packages absent in worktree
        $wtPackages = Join-Path $tempWorktree 'packages'
        if (-not (Test-Path -LiteralPath $wtPackages))
        {
            New-Item -ItemType Junction -Path $wtPackages -Target (Join-Path $RepoRoot 'packages') | Out-Null
        }
        & $msbuild $baseProj /m /p:Configuration=Debug /p:Platform=x64 /p:SolutionDir=$solDirWithSlash /v:minimal
        if ($LASTEXITCODE -ne 0) { throw "Base commit $BaseCommit build failed." }
        $baseBinExe = Join-Path $tempWorktree 'x64\Debug\FwDiagnose.exe'
    }

    if ($AllowA2)
    {
        $guestMutated = $true
        $filesToDeploy = @(
            @{ Src = (Join-Path $RepoRoot 'x64\Debug\FwDiagnose.exe'); Dst = "$guestRoot\bin\Debug\FwDiagnose.exe" },
            @{ Src = (Join-Path $RepoRoot 'x64\Debug\FwDiagnose.pdb'); Dst = "$guestRoot\bin\Debug\FwDiagnose.pdb" },
            @{ Src = (Join-Path $RepoRoot 'x64\Debug\New-FwRuleAtSchemaVersion.exe'); Dst = "$guestRoot\bin\Debug\New-FwRuleAtSchemaVersion.exe" },
            @{ Src = (Join-Path $RepoRoot 'x64\Debug\Wow64Probe.exe'); Dst = "$guestRoot\bin\Debug\Wow64Probe.exe" },
            @{ Src = (Join-Path $RepoRoot 'Debug\FwDiagnose.exe'); Dst = "$guestRoot\bin\x86\Debug\FwDiagnose.exe" },
            @{ Src = (Join-Path $RepoRoot 'Debug\Wow64Probe.exe'); Dst = "$guestRoot\bin\x86\Debug\Wow64Probe.exe" },
            @{ Src = (Join-Path $RepoRoot 'x64\Release\FwDiagnose.exe'); Dst = "$guestRoot\bin\Release\FwDiagnose.exe" },
            @{ Src = (Join-Path $RepoRoot 'x64\Release\New-FwRuleAtSchemaVersion.exe'); Dst = "$guestRoot\bin\Release\New-FwRuleAtSchemaVersion.exe" },
            @{ Src = (Join-Path $RepoRoot 'FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1'); Dst = "$guestRoot\tests\Test-FwDiagnoseJsonSchemas.ps1" },
            @{ Src = (Join-Path $RepoRoot 'FwDiagnose\tests\Compare-JsonCaptures.ps1'); Dst = "$guestRoot\tests\Compare-JsonCaptures.ps1" },
            @{ Src = (Join-Path $RepoRoot 'FwDiagnose\tests\schema-coverage.json'); Dst = "$guestRoot\tests\schema-coverage.json" }
        )

        if ($baseBinExe -and (Test-Path -LiteralPath $baseBinExe))
        {
            $filesToDeploy += @{ Src = $baseBinExe; Dst = "$guestRoot\base\Debug\FwDiagnose.exe" }
        }
        foreach ($sFile in (Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'FwDiagnose\schemas') -Filter '*.schema.json' -File))
        {
            $filesToDeploy += @{ Src = $sFile.FullName; Dst = "$guestRoot\schemas\$($sFile.Name)" }
        }
        foreach ($e2eFile in @(
            'FwDiagnoseE2E.Fixtures.psm1',
            'FwDiagnoseE2E.Guest.ps1',
            'expected\schema-version-findings.json'
        ))
        {
            $filesToDeploy += @{ Src = (Join-Path $PSScriptRoot $e2eFile); Dst = "$guestRoot\tests\e2e\$e2eFile" }
        }

        foreach ($item in $filesToDeploy)
        {
            Copy-FileToGuest -SourcePath $item.Src -DestPath $item.Dst
            $relKey = $item.Dst.Replace("$guestRoot\", '')
            $binaryHashes[$relKey] = (Get-FileHash -LiteralPath $item.Src -Algorithm SHA256).Hash
        }
    }

    # Write approval marker
    $guestMutated = $true
    Invoke-Command -Session $session -ScriptBlock {
        param($Root, $Guid)
        $null = New-Item -ItemType Directory -Path $Root -Force
        "approved" | Set-Content -LiteralPath (Join-Path $Root ".approved-$Guid") -Encoding ascii
    } -ArgumentList $guestRoot, $runGuid

    $coreFlags = [ordered]@{
        AllowA3 = $AllowA3.IsPresent
        AllowA4 = $AllowA4.IsPresent
        AllowA5 = $AllowA5.IsPresent
        AllowA6 = $AllowA6.IsPresent
    }
    $coreFlagsJson = $coreFlags | ConvertTo-Json -Compress
    $guestScriptPath = "$guestRoot\tests\e2e\FwDiagnoseE2E.Guest.ps1"
    $guestCoreArgList = @(
        '-NoProfile', '-File', $guestScriptPath,
        '-RunGuid', $runGuid,
        '-ApprovedVmName', $ApprovedGuestName,
        '-RootDir', $guestRoot,
        '-Mode', 'Core'
    )
    foreach ($flagName in @('AllowA3', 'AllowA4', 'AllowA5', 'AllowA6'))
    {
        if ($coreFlags[$flagName])
        {
            $guestCoreArgList += "-$flagName"
        }
    }

    $resolvedApprovals = New-E2EManifestApprovals -Approvals $Approvals -SwitchStates @{
        A2 = $AllowA2.IsPresent
        A3 = $AllowA3.IsPresent
        A4 = $AllowA4.IsPresent
        A5 = $AllowA5.IsPresent
        A6 = $AllowA6.IsPresent
        A8 = $AllowA8.IsPresent
    }

    $manifest = [ordered]@{
        runGuid            = $runGuid
        vmName             = $VmName
        guestComputerName  = $guestOsInfo.ComputerName
        guestOsBuild       = $guestOsInfo.OsBuildNumber
        hostComputerName   = $env:COMPUTERNAME
        checkpointName     = $BaselineSnapshotName
        checkpointId       = $snap.Id.ToString()
        headCommit         = $headCommit
        baseCommit         = $BaseCommit
        binaryHashes       = $binaryHashes
        approvals          = $resolvedApprovals
        guestCoreArgList   = @($guestCoreArgList)
    }
    $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $hostArtifactDir 'manifest.json') -Encoding utf8NoBOM

    # Run Core scenarios
    $coreExit = Invoke-Command -Session $session -ScriptBlock {
        param($GuestScript, $RunGuid, $VmComputer, $Root, $FlagsJson)
        $flags = $FlagsJson | ConvertFrom-Json
        $argList = @(
            '-NoProfile', '-File', $GuestScript,
            '-RunGuid', $RunGuid,
            '-ApprovedVmName', $VmComputer,
            '-RootDir', $Root,
            '-Mode', 'Core'
        )
        if ($flags.AllowA3) { $argList += '-AllowA3' }
        if ($flags.AllowA4) { $argList += '-AllowA4' }
        if ($flags.AllowA5) { $argList += '-AllowA5' }
        if ($flags.AllowA6) { $argList += '-AllowA6' }
        & pwsh @argList 2>&1 | ForEach-Object { Write-Host "$_" }
        return [int]$LASTEXITCODE
    } -ArgumentList $guestScriptPath, $runGuid, $ApprovedGuestName, $guestRoot, $coreFlagsJson
    if ($null -eq $coreExit -or [int]$coreExit -ne 0) { $overallPassed = $false }

}
finally
{
    if ($session -and $verifiedTargetVm)
    {
        try
        {
            $hasArtifacts = Invoke-Command -Session $session -ScriptBlock {
                param($Path)
                Test-Path -LiteralPath $Path -PathType Container
            } -ArgumentList "$guestRoot\artifacts\$runGuid"
            if ($hasArtifacts)
            {
                Copy-Item -FromSession $session -Path "$guestRoot\artifacts\$runGuid\*" -Destination $hostArtifactDir -Recurse -Force
            }
        }
        catch
        {
            Write-Warning "Failed collecting guest artifacts in finally: $_"
        }
    }
    if ($session)
    {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
    if ($tempWorktree -and (Test-Path -LiteralPath $tempWorktree))
    {
        $wtPkg = Join-Path $tempWorktree 'packages'
        if (Test-Path -LiteralPath $wtPkg)
        {
            [System.IO.Directory]::Delete($wtPkg)
            if (Test-Path -LiteralPath $wtPkg)
            {
                throw "Refusing git worktree remove because junction '$wtPkg' still exists."
            }
        }
        & git -C $RepoRoot worktree remove --force $tempWorktree 2>$null
    }
    if ($verifiedTargetVm -and $guestMutated)
    {
        Restore-VMSnapshot -VMName $VmName -Name $BaselineSnapshotName -Confirm:$false
    }
}

if (-not $overallPassed)
{
    exit 1
}
exit 0
