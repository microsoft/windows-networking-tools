#Requires -Version 7.4

<#
.SYNOPSIS
Guest-side end-to-end test runner for FwDiagnose inside the isolated E2E Hyper-V VM.

.DESCRIPTION
Purpose:
    Standalone guest-side E2E runner invoked inside the disposable FwDiagnose-E2E VM by Invoke-FwDiagnoseE2E.ps1
    over PowerShell Direct. Executes approved scenarios across read-only (S-H1, S-P1, S-C1, S-R1..S-R3, S-W1,
    Gate 5 base/head comparison with diff summary, Wow64Probe x64/x86) and mutating phases (S-M1 with F-AC
    probe using a temporary non-interactive Scheduled Task for fwde2e-ac2, S-M2 Shields Up, S-EV1..S-EV4 live
    event capture coordination with Filtering Platform Packet Drop auditing enabled in EventSetup), validates
    JSON/JSONL via Test-FwDiagnoseJsonSchemas.ps1, runs Compare-ConsoleJson agreement checks, and removes all
    test fixtures in try/finally.

Preconditions:
    - PowerShell 7.4 or later on Windows, elevated Administrator session inside the approved E2E VM.
    - $env:COMPUTERNAME equals -ApprovedVmName (default 'DESKTOP-JROJQ1U').
    - Approval marker file C:\fwd-e2e\.approved-<RunGuid> exists.
    - FwDiagnoseE2E.Fixtures.psm1 passes Test-E2EHarnessNoForbiddenFlags with zero forbidden callout flags.
    - Deployed binaries under -RootDir (bin\Debug\FwDiagnose.exe, bin\Debug\New-FwRuleAtSchemaVersion.exe,
      bin\Debug\Wow64Probe.exe, bin\x86\Debug\FwDiagnose.exe, bin\x86\Debug\Wow64Probe.exe,
      base\Debug\FwDiagnose.exe, schemas\, tests\).

Post-conditions:
    - Writes per-scenario outputs, validation logs, validation\gate5-diff.txt, fixtures.json, cleanup.json
      (including inboxAppxAutoProvisionedDiffs), results.json (recording activeSwitches per scenario and merging
      S-EV1..S-EV4 after Core), and summary.md under <RootDir>\artifacts\<RunGuid>\, and logs Core switches to stdout.
    - Removes test firewall rules (by group + rule-ID prefix), test WFP provider/sublayer/filters, temporary local
      users (fwde2e-<short>, fwde2e-ac2), temporary Scheduled Tasks, and AppContainers, and restores exact
      pre-test Shields Up state in finally.
    - Exits 0 when all executed scenarios and cleanup pass; exits 1 on any guard, scenario, validation, or cleanup
      failure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RunGuid,
    [string]$ApprovedVmName = 'DESKTOP-JROJQ1U',
    [string]$RootDir = 'C:\fwd-e2e',
    [ValidateSet('Core', 'EventSetup', 'StartEventCapture', 'FinishEventCapture', 'EventTeardown')]
    [string]$Mode = 'Core',
    [string]$EventScenarioId = '',
    [string[]]$EventArguments = @(),
    [string]$EventArgumentsJson = '',
    [string]$EventArgumentsBase64 = '',
    [ValidateSet('ctrl-c', 'ctrl-break', 'wm-close')]
    [string]$EventSignal = 'ctrl-c',
    [string]$EventReadyToken = 'capture_started',
    [string]$EventReadyFile = '',
    [ValidateSet('wfp_events', 'tcpip_events')]
    [string]$EventCommand = 'wfp_events',
    [string]$EventOutputPath = '',
    [switch]$EventIsJsonLines,
    [string]$ExpectedStopReason = '',
    [string]$GuestTrafficIP = '192.168.251.2',
    [switch]$AllowA3,
    [switch]$AllowA4,
    [switch]$AllowA5,
    [switch]$AllowA6,
    [switch]$AllowA7
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 1. Strict VM isolation & approval guards before any other action
if ($env:COMPUTERNAME -cne $ApprovedVmName)
{
    Write-Error "REFUSED: Guest computer '$env:COMPUTERNAME' does not match approved VM '$ApprovedVmName'."
    exit 1
}

$parsedGuid = [guid]::Empty
if (-not [guid]::TryParseExact($RunGuid, 'D', [ref]$parsedGuid))
{
    Write-Error "REFUSED: RunGuid '$RunGuid' is not a canonical D-format GUID."
    exit 1
}
$RunGuid = $parsedGuid.ToString('D')

$approvalMarker = Join-Path $RootDir ".approved-$RunGuid"
if (-not (Test-Path -LiteralPath $approvalMarker -PathType Leaf))
{
    Write-Error "REFUSED: Approval marker '$approvalMarker' does not exist."
    exit 1
}

$modulePath = Join-Path $PSScriptRoot 'FwDiagnoseE2E.Fixtures.psm1'
Import-Module -Name $modulePath -Force

$guardResult = Test-E2EHarnessNoForbiddenFlags -E2eRoot $PSScriptRoot
if (-not $guardResult.Passed)
{
    Write-Error "REFUSED: Forbidden callout flag found in E2E harness: $($guardResult.Hits | ConvertTo-Json -Compress)"
    exit 1
}

if (-not [string]::IsNullOrWhiteSpace($EventArgumentsBase64))
{
    $EventArgumentsJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EventArgumentsBase64))
}

if (-not [string]::IsNullOrWhiteSpace($EventArgumentsJson))
{
    $decodedEventArgs = $EventArgumentsJson | ConvertFrom-Json
    if ($null -eq $decodedEventArgs)
    {
        $EventArguments = @()
    }
    else
    {
        $EventArguments = @($decodedEventArgs | ForEach-Object { [string]$_ })
    }
}

$binDebug = Join-Path $RootDir 'bin\Debug'
$binRelease = Join-Path $RootDir 'bin\Release'
$binX86Debug = Join-Path $RootDir 'bin\x86\Debug'
$baseDebug = Join-Path $RootDir 'base\Debug'
$schemasDir = Join-Path $RootDir 'schemas'
$testsDir = Join-Path $RootDir 'tests'
$schemaValidator = Join-Path $testsDir 'Test-FwDiagnoseJsonSchemas.ps1'
$manifestPath = Join-Path $testsDir 'schema-coverage.json'
$expectedSpecPath = Join-Path $PSScriptRoot 'expected\schema-version-findings.json'

$fwExe = Join-Path $binDebug 'FwDiagnose.exe'
$fwX86Exe = Join-Path $binX86Debug 'FwDiagnose.exe'
$fwReleaseExe = Join-Path $binRelease 'FwDiagnose.exe'
$baseFwExe = Join-Path $baseDebug 'FwDiagnose.exe'
$fixtureExe = Join-Path $binDebug 'New-FwRuleAtSchemaVersion.exe'
$probeX64Exe = Join-Path $binDebug 'Wow64Probe.exe'
$probeX86Exe = Join-Path $binX86Debug 'Wow64Probe.exe'

$artifactDir = Join-Path $RootDir "artifacts\$RunGuid"
$jsonDir = Join-Path $artifactDir 'json'
$jsonlDir = Join-Path $artifactDir 'jsonl'
$valDir = Join-Path $artifactDir 'validation'
$null = New-Item -ItemType Directory -Path $artifactDir, $jsonDir, $jsonlDir, $valDir -Force

$testGroup = "FwDiagnoseE2E-$RunGuid"
$shortGuid = $RunGuid.Substring(0, 8)
$deletedUserName = "fwde2e-$shortGuid"
$ac2UserName = 'fwde2e-ac2'
$currentAcName = "FwdE2E.User1$($shortGuid)_1234567890abc"
$secondAcName = "FwdE2E.User2$($shortGuid)_1234567890abc"

function Invoke-CapturedProcess
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 180
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSeconds * 1000))
    {
        try { $p.Kill($true) } catch {}
        throw "Process timed out after ${TimeoutSeconds}s: $FilePath $($Arguments -join ' ')"
    }
    $sw.Stop()
    return [pscustomobject]@{
        ExitCode   = $p.ExitCode
        Stdout     = $outTask.GetAwaiter().GetResult()
        Stderr     = $errTask.GetAwaiter().GetResult()
        DurationMs = [int]$sw.ElapsedMilliseconds
    }
}

function Invoke-SchemaValidateReport
{
    param([string]$ReportFile)
    $out = & pwsh -NoProfile -File $schemaValidator -ReportsOnly -ReportPath $ReportFile -SchemaPath $schemasDir -ManifestPath $manifestPath 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{
        Passed = ($LASTEXITCODE -eq 0)
        Output = ($out -join "`n")
    }
}

function Invoke-SchemaValidateJsonl
{
    param([string]$JsonlFile)
    $out = & pwsh -NoProfile -File $schemaValidator -JsonLinesPath $JsonlFile -SchemaPath $schemasDir -ManifestPath $manifestPath 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{
        Passed = ($LASTEXITCODE -eq 0)
        Output = ($out -join "`n")
    }
}

function New-RandomInMemoryPassword
{
    $bytes = [byte[]]::new(24)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $raw = [Convert]::ToBase64String($bytes) + '!aA1'
    return (ConvertTo-SecureString -String $raw -AsPlainText -Force)
}

function Grant-AccountModifyAcl
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [string]$AccountSid
    )

    $null = New-Item -ItemType File -Path $FilePath -Force
    $acl = Get-Acl -LiteralPath $FilePath
    $targetSid = [System.Security.Principal.SecurityIdentifier]::new($AccountSid)
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($targetSid, 'Modify', 'Allow'))
    Set-Acl -LiteralPath $FilePath -AclObject $acl
}

function Format-Win32CommandLine
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments
    )

    $parts = foreach ($arg in $Arguments)
    {
        if ([string]::IsNullOrEmpty($arg) -or $arg -match '[\s"]')
        {
            $sb = [System.Text.StringBuilder]::new('"')
            $bs = 0
            foreach ($ch in $arg.ToCharArray())
            {
                if ($ch -eq '\')
                {
                    $bs++
                }
                elseif ($ch -eq '"')
                {
                    [void]$sb.Append('\', $bs * 2 + 1)
                    [void]$sb.Append('"')
                    $bs = 0
                }
                else
                {
                    [void]$sb.Append('\', $bs)
                    [void]$sb.Append($ch)
                    $bs = 0
                }
            }
            [void]$sb.Append('\', $bs * 2)
            [void]$sb.Append('"')
            $sb.ToString()
        }
        else
        {
            $arg
        }
    }
    return ($parts -join ' ')
}

function Grant-BatchLogonRight
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SidString
    )

    if (-not ('FwdE2ELsaBatchHelper' -as [type]))
    {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class FwdE2ELsaBatchHelper
{
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [DllImport("advapi32.dll")]
    private static extern uint LsaOpenPolicy(
        IntPtr SystemName,
        ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
        uint DesiredAccess,
        out IntPtr PolicyHandle);

    [DllImport("advapi32.dll")]
    private static extern uint LsaAddAccountRights(
        IntPtr PolicyHandle,
        byte[] AccountSid,
        LSA_UNICODE_STRING[] UserRights,
        uint CountOfRights);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint Status);

    public static void GrantBatchLogon(string sidStr)
    {
        var sid = new SecurityIdentifier(sidStr);
        var sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        var oa = new LSA_OBJECT_ATTRIBUTES();
        IntPtr policy;
        uint st = LsaOpenPolicy(IntPtr.Zero, ref oa, 0x00000810, out policy);
        if (st != 0)
        {
            throw new Win32Exception((int)LsaNtStatusToWinError(st));
        }
        try
        {
            const string right = "SeBatchLogonRight";
            var us = new LSA_UNICODE_STRING
            {
                Length = (ushort)(right.Length * 2),
                MaximumLength = (ushort)((right.Length + 1) * 2),
                Buffer = Marshal.StringToHGlobalUni(right)
            };
            try
            {
                st = LsaAddAccountRights(policy, sidBytes, new[] { us }, 1);
                if (st != 0)
                {
                    throw new Win32Exception((int)LsaNtStatusToWinError(st));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(us.Buffer);
            }
        }
        finally
        {
            LsaClose(policy);
        }
    }
}
'@
    }

    [FwdE2ELsaBatchHelper]::GrantBatchLogon($SidString)
}

function Invoke-GuestScheduledTaskAsUser
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TaskName,
        [Parameter(Mandatory)]
        [string]$UserName,
        [Parameter(Mandatory)]
        [SecureString]$Password,
        [Parameter(Mandatory)]
        [string]$AccountSid,
        [Parameter(Mandatory)]
        [string]$FixtureExePath,
        [Parameter(Mandatory)]
        [string[]]$AppContainerArguments,
        [Parameter(Mandatory)]
        [string]$OutPath,
        [Parameter(Mandatory)]
        [string]$DonePath,
        [int]$TimeoutSeconds = 30
    )

    Grant-AccountModifyAcl -FilePath $OutPath -AccountSid $AccountSid
    Grant-AccountModifyAcl -FilePath $DonePath -AccountSid $AccountSid

    $pwshExe = Join-Path $PSHOME 'pwsh.exe'
    $escapedExe = "'" + $FixtureExePath.Replace("'", "''") + "'"
    $escapedArgs = @($AppContainerArguments | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ' '
    $escapedDone = "'" + $DonePath.Replace("'", "''") + "'"
    $psCommand = "& $escapedExe $escapedArgs; [string]`$LASTEXITCODE | Set-Content -LiteralPath $escapedDone -Encoding ascii"
    $encodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($psCommand))
    $action = New-ScheduledTaskAction -Execute $pwshExe -Argument "-NoProfile -NonInteractive -EncodedCommand $encodedCmd"
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

    $bstr = [IntPtr]::Zero
    $plainPwd = $null
    $registered = $false
    try
    {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $null = Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $action `
            -Settings $settings `
            -User $UserName `
            -Password $plainPwd `
            -RunLevel Limited `
            -Force
        $registered = $true
    }
    finally
    {
        if ($bstr -ne [IntPtr]::Zero)
        {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $bstr = [IntPtr]::Zero
        }
        $plainPwd = $null
    }

    $exitCode = $null
    $done = $false
    try
    {
        Start-ScheduledTask -TaskName $TaskName
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $deadline)
        {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            $taskState = if ($task) { $task.State.ToString() } else { 'Unknown' }
            if (Test-Path -LiteralPath $DonePath -PathType Leaf)
            {
                $doneText = Get-Content -LiteralPath $DonePath -Raw -ErrorAction SilentlyContinue
                if ($null -ne $doneText -and $doneText.Trim() -match '^-?\d+$' -and $taskState -ne 'Running')
                {
                    $exitCode = [int]$doneText.Trim()
                    $done = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 250
        }
        if (-not $done)
        {
            $taskInfo = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
            $lastResult = if ($taskInfo) { $taskInfo.LastTaskResult } else { 'unknown' }
            throw "Scheduled task '$TaskName' did not complete within ${TimeoutSeconds}s (LastTaskResult=$lastResult)."
        }
    }
    finally
    {
        if ($registered)
        {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        OutPath  = $OutPath
        DonePath = $DonePath
    }
}

$activeSwitches = @(
    if ($AllowA3) { 'AllowA3' }
    if ($AllowA4) { 'AllowA4' }
    if ($AllowA5) { 'AllowA5' }
    if ($AllowA6) { 'AllowA6' }
    if ($AllowA7) { 'AllowA7' }
)

function Update-E2EResultsAndSummary
{
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$UpsertRecords = @()
    )

    return (Merge-E2EResultsAndSummary -ArtifactDir $artifactDir -RunGuid $RunGuid -UpsertRecords $UpsertRecords)
}

if ($Mode -eq 'EventSetup')
{
    if (-not $AllowA7) { throw 'EventSetup requires -AllowA7.' }
    $auditOut = & auditpol /set /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed ($LASTEXITCODE): $($auditOut -join ' ')" }
    $wfpOptOut = & netsh wfp set options netevents=on 2>&1
    if ($LASTEXITCODE -ne 0) { throw "netsh wfp set options failed ($LASTEXITCODE): $($wfpOptOut -join ' ')" }

    $evRuleSpec = [ordered]@{
        runGuid = $RunGuid
        group   = $testGroup
        rules   = @(
            [ordered]@{
                idSuffix      = 'ev-block-udp-only'
                schemaVersion = '2.33'
                name          = "FwdE2E-$RunGuid-EventBlockUdp45678"
                profiles      = 'all'
                direction     = 'in'
                action        = 'block'
                active        = $true
                protocol      = 'udp'
                localPorts    = @{ ranges = @(45678) }
            },
            [ordered]@{
                idSuffix      = 'ev-allow-udp-45679'
                schemaVersion = '2.33'
                name          = "FwdE2E-$RunGuid-EventAllowUdp45679"
                profiles      = 'all'
                direction     = 'in'
                action        = 'allow'
                active        = $true
                protocol      = 'udp'
                localPorts    = @{ ranges = @(45679) }
            }
        )
    }
    $evRulePath = Join-Path $artifactDir 'ev-rules.spec.json'
    $evRuleSpec | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $evRulePath -Encoding utf8NoBOM
    $null = & $fixtureExe rules -add --run-guid $RunGuid --spec $evRulePath
    if ($LASTEXITCODE -ne 0) { throw "EventSetup rules -add failed ($LASTEXITCODE)." }

    $evWfpSpec = New-E2EWfpFixtureSpec -RunGuid $RunGuid -BlockUdpPort 45678 -PermitUdpPort 45679
    $evWfpPath = Join-Path $artifactDir 'ev-wfp.spec.json'
    $evWfpSpec | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $evWfpPath -Encoding utf8NoBOM
    $null = & $fixtureExe wfp -add $evWfpPath
    if ($LASTEXITCODE -ne 0) { throw "EventSetup wfp -add failed ($LASTEXITCODE)." }
    $evWfpSpec.providerKey | Set-Content -LiteralPath (Join-Path $artifactDir 'ev-wfp.key') -Encoding utf8NoBOM

    # Hold a UDP listener on port 45678 in a detached process so inbound packets reach ALE_AUTH_RECV_ACCEPT_V4
    $listenerReady = Join-Path $artifactDir 'ev-listener.ready'
    $listenerStop = Join-Path $artifactDir 'ev-listener.stop'
    $listenerPidFile = Join-Path $artifactDir 'ev-listener.pid'
    foreach ($lf in @($listenerReady, $listenerStop, $listenerPidFile))
    {
        if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force }
    }
    $escapedReady = "'" + $listenerReady.Replace("'", "''") + "'"
    $escapedStop = "'" + $listenerStop.Replace("'", "''") + "'"
    $listenerScript = "`$u = [System.Net.Sockets.UdpClient]::new(45678); try { 'ready' | Set-Content -LiteralPath $escapedReady -Encoding ascii; `$dl = (Get-Date).AddSeconds(180); while ((Get-Date) -lt `$dl -and -not (Test-Path -LiteralPath $escapedStop)) { Start-Sleep -Milliseconds 150 } } finally { `$u.Dispose() }"
    $listenerEnc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($listenerScript))
    $pwshExe = Join-Path $PSHOME 'pwsh.exe'
    $listenerCmd = Format-Win32CommandLine -Arguments @($pwshExe, '-NoProfile', '-NonInteractive', '-EncodedCommand', $listenerEnc)
    $cimListener = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $listenerCmd }
    if ($cimListener.ReturnValue -ne 0) { throw "EventSetup failed to launch UDP 45678 listener (ReturnValue=$($cimListener.ReturnValue))." }
    [string]$cimListener.ProcessId | Set-Content -LiteralPath $listenerPidFile -Encoding ascii
    $lDeadline = (Get-Date).AddSeconds(15)
    $lReady = $false
    while ((Get-Date) -lt $lDeadline)
    {
        if (Test-Path -LiteralPath $listenerReady -PathType Leaf) { $lReady = $true; break }
        Start-Sleep -Milliseconds 100
    }
    if (-not $lReady) { throw 'UDP 45678 listener did not become ready within 15s.' }
    exit 0
}

if ($Mode -eq 'EventTeardown')
{
    $listenerStop = Join-Path $artifactDir 'ev-listener.stop'
    $listenerPidFile = Join-Path $artifactDir 'ev-listener.pid'
    if (Test-Path -LiteralPath $listenerPidFile)
    {
        'stop' | Set-Content -LiteralPath $listenerStop -Encoding ascii
        $rawPid = (Get-Content -LiteralPath $listenerPidFile -Raw -ErrorAction SilentlyContinue).Trim()
        $lPid = 0
        if ([int]::TryParse($rawPid, [ref]$lPid))
        {
            $lProc = Get-Process -Id $lPid -ErrorAction SilentlyContinue
            if ($lProc)
            {
                if (-not $lProc.WaitForExit(5000))
                {
                    Stop-Process -Id $lPid -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    $evKeyFile = Join-Path $artifactDir 'ev-wfp.key'
    if (Test-Path -LiteralPath $evKeyFile)
    {
        $provKey = (Get-Content -LiteralPath $evKeyFile -Raw).Trim()
        if ($provKey) { $null = & $fixtureExe wfp -remove $provKey }
    }
    $null = & $fixtureExe rules -remove-group --run-guid $RunGuid
    exit $LASTEXITCODE
}

if ($Mode -eq 'StartEventCapture')
{
    if (-not $AllowA7) { throw 'StartEventCapture requires -AllowA7.' }
    $readyFile = Join-Path $artifactDir "$EventScenarioId.ready"
    $stopFile = Join-Path $artifactDir "$EventScenarioId.stop"
    $exitCodeFile = Join-Path $artifactDir "$EventScenarioId.exitcode.txt"
    $stdoutFile = Join-Path $artifactDir "$EventScenarioId.stdout.txt"
    $stderrFile = Join-Path $artifactDir "$EventScenarioId.stderr.txt"
    foreach ($f in @($readyFile, $stopFile, $exitCodeFile))
    {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }

    $readyStreamFile = $EventReadyFile
    if ([string]::IsNullOrWhiteSpace($readyStreamFile) -and -not [string]::IsNullOrWhiteSpace($EventOutputPath))
    {
        $readyStreamFile = if ($EventOutputPath.EndsWith('.jsonl', [System.StringComparison]::OrdinalIgnoreCase))
        {
            $EventOutputPath
        }
        else
        {
            "$EventOutputPath.spool.jsonl"
        }
    }
    if ([string]::IsNullOrWhiteSpace($readyStreamFile))
    {
        throw 'StartEventCapture requires -EventReadyFile or -EventOutputPath.'
    }

    $ctrlArgs = @(
        'run-with-ctrl',
        '--signal', $EventSignal,
        '--ready-token', '"capture_started"',
        '--ready-file', $readyStreamFile,
        '--ready-marker', $readyFile,
        '--ready-settle-ms', '1500',
        '--stop-file', $stopFile,
        '--exit-code-file', $exitCodeFile,
        '--stdout', $stdoutFile,
        '--stderr', $stderrFile,
        '--timeout-ms', '45000',
        '--exit-timeout-ms', '30000',
        '--',
        $fwExe
    ) + $EventArguments

    $cmdLine = Format-Win32CommandLine -Arguments (@($fixtureExe) + $ctrlArgs)
    $cimRes = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine }
    if ($cimRes.ReturnValue -ne 0)
    {
        throw "StartEventCapture Win32_Process.Create failed with ReturnValue=$($cimRes.ReturnValue)."
    }
    $childPid = [int]$cimRes.ProcessId
    @{ Pid = $childPid; ScenarioId = $EventScenarioId; Signal = $EventSignal; ExitCodeFile = $exitCodeFile } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $artifactDir "$EventScenarioId.proc.json") -Encoding utf8NoBOM
    exit 0
}

if ($Mode -eq 'FinishEventCapture')
{
    if (-not $AllowA7) { throw 'FinishEventCapture requires -AllowA7.' }
    $procInfo = Get-Content -LiteralPath (Join-Path $artifactDir "$EventScenarioId.proc.json") -Raw | ConvertFrom-Json
    $stopFile = Join-Path $artifactDir "$EventScenarioId.stop"
    $exitCodeFile = if ($procInfo.PSObject.Properties['ExitCodeFile']) { [string]$procInfo.ExitCodeFile } else { Join-Path $artifactDir "$EventScenarioId.exitcode.txt" }
    'stop' | Set-Content -LiteralPath $stopFile -Encoding utf8NoBOM

    if (-not (Get-Variable -Name 'FwdE2EEventProcesses' -Scope Global -ErrorAction SilentlyContinue))
    {
        $global:FwdE2EEventProcesses = @{}
    }
    $proc = $null
    if ($global:FwdE2EEventProcesses.ContainsKey($EventScenarioId))
    {
        $proc = $global:FwdE2EEventProcesses[$EventScenarioId]
    }
    if (-not $proc)
    {
        $proc = Get-Process -Id ([int]$procInfo.Pid) -ErrorAction SilentlyContinue
    }

    $exitCode = $null
    if ($proc)
    {
        if (-not $proc.WaitForExit(35000))
        {
            try { $proc.Kill($true) } catch {}
            throw "$EventScenarioId capture launcher did not exit within 35s."
        }
        try { $exitCode = [int]$proc.ExitCode } catch {}
    }
    if ($null -eq $exitCode)
    {
        $ecDeadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $ecDeadline -and -not (Test-Path -LiteralPath $exitCodeFile -PathType Leaf))
        {
            Start-Sleep -Milliseconds 100
        }
        if (Test-Path -LiteralPath $exitCodeFile -PathType Leaf)
        {
            $rawEc = (Get-Content -LiteralPath $exitCodeFile -Raw).Trim()
            $parsedEc = 0
            if ([int]::TryParse($rawEc, [ref]$parsedEc))
            {
                $exitCode = $parsedEc
            }
        }
    }

    $stdoutFile = Join-Path $artifactDir "$EventScenarioId.stdout.txt"
    $stdoutText = if (Test-Path -LiteralPath $stdoutFile) { Get-Content -LiteralPath $stdoutFile -Raw } else { '' }
    $valOk = $false
    $valMsg = ''
    $agrOk = $false
    $agrMsg = ''
    $stopReasonOk = $true
    $evAssertOk = $true
    $evNotes = [System.Collections.Generic.List[string]]::new()

    $effectiveSignal = if ($PSBoundParameters.ContainsKey('EventSignal'))
    {
        $EventSignal
    }
    elseif ($procInfo.PSObject.Properties['Signal'])
    {
        [string]$procInfo.Signal
    }
    else
    {
        $EventSignal
    }

    if ($null -eq $exitCode)
    {
        $evAssertOk = $false
        $evNotes.Add('Capture launcher exit code unavailable.')
        $exitCode = -1
    }
    elseif ($effectiveSignal -eq 'wm-close')
    {
        if ($exitCode -notin @(0, -1073741510))
        {
            $evAssertOk = $false
            $evNotes.Add("Unexpected wm-close launcher exitCode=$exitCode")
        }
    }
    elseif ($exitCode -ne 0)
    {
        $evAssertOk = $false
        $evNotes.Add("Non-zero launcher exitCode=$exitCode")
    }

    if ($EventOutputPath -and (Test-Path -LiteralPath $EventOutputPath -PathType Leaf))
    {
        $guestEpPattern = [regex]::Escape("${GuestTrafficIP}:45679")
        if ($EventIsJsonLines)
        {
            $val = Invoke-SchemaValidateJsonl -JsonlFile $EventOutputPath
            $valOk = $val.Passed
            $valMsg = if ($valOk) { 'PASS' } else { "FAIL: $($val.Output)" }
            $recs = @(Get-Content -LiteralPath $EventOutputPath | Where-Object { $_ } | ConvertFrom-Json)
            $agr = Compare-ConsoleJson -ConsoleText $stdoutText -JsonLinesRecords $recs -Command $EventCommand
            $agrOk = $agr.Passed
            $agrMsg = if ($agrOk) { 'PASS' } else { 'FAIL: ' + ($agr.Mismatches -join '; ') }
            $fin = @($recs | Where-Object { $_.recordType -eq 'capture_finished' }) | Select-Object -First 1
            if ($ExpectedStopReason)
            {
                if (-not $fin -or $fin.stopReason -ne $ExpectedStopReason)
                {
                    $stopReasonOk = $false
                    $evNotes.Add("stopReason=$($fin.stopReason) expected=$ExpectedStopReason")
                }
            }
            if ($EventScenarioId -eq 'S-EV1')
            {
                $wfpDrops = @(
                    $recs | Where-Object {
                        $_.recordType -eq 'event' -and
                        $_.source -eq 'wfp_events' -and
                        $_.event.eventType -eq 'classify_drop' -and
                        $_.event.header.ipProtocolNumber -eq 17
                    }
                )
                if (-not $fin -or $fin.eventCount -lt 1 -or $wfpDrops.Count -eq 0)
                {
                    $evAssertOk = $false
                    $evNotes.Add("S-EV1 missing wfp_events classify_drop UDP(17) event (eventCount=$($fin.eventCount)).")
                }
            }
            if ($EventScenarioId -in @('S-EV2', 'S-EV4'))
            {
                $tcpipDrops = @(
                    $recs | Where-Object {
                        $_.recordType -eq 'event' -and
                        $_.source -eq 'tcpip_events' -and
                        $_.event.eventKind -eq 'transport_drop' -and
                        $_.event.fields.protocol.code -eq 17 -and
                        $_.event.fields.protocol.name -ceq 'UDP' -and
                        (
                            ($null -ne $_.event.fields.localAddress.value -and $_.event.fields.localAddress.value -match $guestEpPattern) -or
                            ($null -ne $_.event.fields.remoteAddress.value -and $_.event.fields.remoteAddress.value -match $guestEpPattern)
                        )
                    }
                )
                if (-not $fin -or $fin.eventCount -lt 1 -or $tcpipDrops.Count -eq 0)
                {
                    $evAssertOk = $false
                    $evNotes.Add("$EventScenarioId missing transport_drop event with protocol=UDP(17) and ${GuestTrafficIP}:45679 (eventCount=$($fin.eventCount)).")
                }
            }
        }
        else
        {
            $val = Invoke-SchemaValidateReport -ReportFile $EventOutputPath
            $valOk = $val.Passed
            $valMsg = if ($valOk) { 'PASS' } else { "FAIL: $($val.Output)" }
            $rep = Get-Content -LiteralPath $EventOutputPath -Raw | ConvertFrom-Json
            $agrMismatches = [System.Collections.Generic.List[string]]::new()
            $agrCommands = @($rep.results | ForEach-Object { $_.command } | Where-Object { $_ -in @('wfp_events', 'tcpip_events') })
            if ($agrCommands.Count -eq 0)
            {
                $agrCommands = @($EventCommand)
            }
            foreach ($cmdName in $agrCommands)
            {
                $agrOne = Compare-ConsoleJson -ConsoleText $stdoutText -ReportJson $rep -Command $cmdName
                if (-not $agrOne.Passed)
                {
                    foreach ($mm in $agrOne.Mismatches) { $agrMismatches.Add($mm) }
                }
            }
            $agrOk = ($agrMismatches.Count -eq 0)
            $agrMsg = if ($agrOk) { 'PASS' } else { 'FAIL: ' + ($agrMismatches -join '; ') }
            if ($ExpectedStopReason)
            {
                foreach ($resItem in $rep.results)
                {
                    $cap = $resItem.data.capture
                    if (-not $cap -or $cap.stopReason -ne $ExpectedStopReason)
                    {
                        $stopReasonOk = $false
                        $evNotes.Add("$($resItem.command).stopReason=$($cap.stopReason) expected=$ExpectedStopReason")
                    }
                }
            }
            if ($EventScenarioId -eq 'S-EV3')
            {
                $wfpRes = @($rep.results | Where-Object { $_.command -eq 'wfp_events' }) | Select-Object -First 1
                $tcpipRes = @($rep.results | Where-Object { $_.command -eq 'tcpip_events' }) | Select-Object -First 1
                $wfpDropsJson = if ($wfpRes) { @($wfpRes.data.events | Where-Object { $_.eventType -eq 'classify_drop' -and $_.header.ipProtocolNumber -eq 17 }) } else { @() }
                $tcpipDropsJson = if ($tcpipRes)
                {
                    @(
                        $tcpipRes.data.events | Where-Object {
                            $_.eventKind -eq 'transport_drop' -and
                            $_.fields.protocol.code -eq 17 -and
                            $_.fields.protocol.name -ceq 'UDP' -and
                            (
                                ($null -ne $_.fields.localAddress.value -and $_.fields.localAddress.value -match $guestEpPattern) -or
                                ($null -ne $_.fields.remoteAddress.value -and $_.fields.remoteAddress.value -match $guestEpPattern)
                            )
                        }
                    )
                }
                else
                {
                    @()
                }
                if (-not $wfpRes -or $wfpRes.data.capture.eventCount -lt 1 -or $wfpDropsJson.Count -eq 0)
                {
                    $evAssertOk = $false
                    $evNotes.Add("S-EV3 missing wfp_events classify_drop UDP(17) event (eventCount=$($wfpRes.data.capture.eventCount)).")
                }
                if (-not $tcpipRes -or $tcpipRes.data.capture.eventCount -lt 1 -or $tcpipDropsJson.Count -eq 0)
                {
                    $evAssertOk = $false
                    $evNotes.Add("S-EV3 missing tcpip_events transport_drop UDP(17) event for ${GuestTrafficIP}:45679 (eventCount=$($tcpipRes.data.capture.eventCount)).")
                }
            }
        }
    }
    else
    {
        $valMsg = "FAIL: Output file missing: $EventOutputPath"
    }

    $passed = $valOk -and $agrOk -and $stopReasonOk -and $evAssertOk
    $rec = [ordered]@{
        id               = $EventScenarioId
        commandLine      = "FwDiagnose.exe $($EventArguments -join ' ')"
        status           = if ($passed) { 'PASS' } else { 'FAIL' }
        exitCode         = $exitCode
        stdoutPath       = $stdoutFile
        jsonPath         = $EventOutputPath
        validationResult = $valMsg
        agreementResult  = $agrMsg
        activeSwitches   = @($activeSwitches)
        notes            = ($evNotes -join '; ')
    }
    $rec | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $artifactDir "$EventScenarioId.result.json") -Encoding utf8NoBOM
    $null = Update-E2EResultsAndSummary -UpsertRecords @($rec)
    if (-not $passed) { exit 1 }
    exit 0
}

# Core mode
Write-Host ("Core switches: " + $(if ($activeSwitches.Count -gt 0) { $activeSwitches -join ', ' } else { 'none' }))
$results = [System.Collections.Generic.List[object]]::new()
$scenarioPassed = $true
$cleanupPassed = $true
$cleanupDetails = [ordered]@{}

function Record-Scenario
{
    param(
        [string]$Id,
        [string]$CommandLine,
        [string]$Status,
        [int]$ExitCode = 0,
        [string]$StdoutPath = '',
        [string]$JsonPath = '',
        [string]$ValidationResult = 'Not run',
        [string]$AgreementResult = 'Not run',
        [int]$DurationMs = 0,
        [string]$Notes = ''
    )

    if ($Status -eq 'FAIL') { $script:scenarioPassed = $false }
    $rec = [ordered]@{
        id               = $Id
        commandLine      = $CommandLine
        status           = $Status
        exitCode         = $ExitCode
        stdoutPath       = $StdoutPath
        jsonPath         = $JsonPath
        validationResult = $ValidationResult
        agreementResult  = $AgreementResult
        durationMs       = $DurationMs
        activeSwitches   = @($script:activeSwitches)
        notes            = $Notes
    }
    $script:results.Add($rec)
    $rec | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $artifactDir "$Id.result.json") -Encoding utf8NoBOM
}

$createdWfpProviderKey = $null
$createdCurrentAc = $false
$attemptedSecondAc = $false
$createdSecondAc = $false
$createdDeletedUser = $false
$createdAc2User = $false
$ac2SecurePassword = $null
$inboxBaselineCandidates = [System.Collections.Generic.List[hashtable]]::new()
$inboxBaselineKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$sm1BaselineError = $null
$shieldsBaseline = $null
$beforeWfwPath = Join-Path $artifactDir 'baseline.wfw'
$afterWfwPath = Join-Path $artifactDir 'after.wfw'
$beforeRuleKeys = @()
$fixturesManifest = [ordered]@{
    runGuid         = $RunGuid
    group           = $testGroup
    ruleIds         = @()
    wfpProviderKey  = $null
    deletedUserName = $deletedUserName
    deletedUserSid  = $null
    ac2UserName     = $ac2UserName
    ac2UserSid      = $null
    currentAcName   = $currentAcName
    secondAcName    = $secondAcName
    fAcProbe        = $null
}

try
{
    $expectedSpec = Get-Content -LiteralPath $expectedSpecPath -Raw | ConvertFrom-Json

    # Baseline firewall & Shields Up snapshot before any run
    $beforeWfwPath = Export-FirewallBaselineState -ExportPath $beforeWfwPath
    $beforeRuleKeys = Get-NonTestFirewallRuleKeys -TestGroup $testGroup
    $shieldsBaseline = Get-ShieldsUpBaseline
    $shieldsBaseline | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $artifactDir 'shields-baseline.json') -Encoding utf8NoBOM

    # Wow64Probe (read-only diagnostic baseline on x64 and x86)
    if (Test-Path -LiteralPath $probeX64Exe -PathType Leaf)
    {
        $p64Out = Join-Path $artifactDir 'wow64-probe-x64.json'
        try
        {
            $r64 = Invoke-CapturedProcess -FilePath $probeX64Exe -Arguments @('--out', $p64Out)
            $ok64 = ($r64.ExitCode -eq 0) -and (Test-Path -LiteralPath $p64Out)
            Record-Scenario -Id 'WOW64-x64' -CommandLine "$probeX64Exe --out $p64Out" -Status $(if ($ok64) { 'PASS' } else { 'FAIL' }) -ExitCode $r64.ExitCode -JsonPath $p64Out -DurationMs $r64.DurationMs
        }
        catch
        {
            Record-Scenario -Id 'WOW64-x64' -CommandLine "$probeX64Exe --out $p64Out" -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }
    }
    if (Test-Path -LiteralPath $probeX86Exe -PathType Leaf)
    {
        $p86Out = Join-Path $artifactDir 'wow64-probe-x86.json'
        try
        {
            $r86 = Invoke-CapturedProcess -FilePath $probeX86Exe -Arguments @('--out', $p86Out)
            $ok86 = ($r86.ExitCode -eq 0) -and (Test-Path -LiteralPath $p86Out)
            Record-Scenario -Id 'WOW64-x86' -CommandLine "$probeX86Exe --out $p86Out" -Status $(if ($ok86) { 'PASS' } else { 'FAIL' }) -ExitCode $r86.ExitCode -JsonPath $p86Out -DurationMs $r86.DurationMs
        }
        catch
        {
            Record-Scenario -Id 'WOW64-x86' -CommandLine "$probeX86Exe --out $p86Out" -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }
    }

    if ($AllowA3)
    {
        # S-H1: CLI help, no-args, removed flags, invalid -json combinations
        try
        {
            $h1Pass = $true
            $h1Notes = [System.Collections.Generic.List[string]]::new()
            $sentinelJson = Join-Path $jsonDir 'sh1-should-not-exist.json'
            if (Test-Path -LiteralPath $sentinelJson) { Remove-Item -LiteralPath $sentinelJson -Force }

            $rHelp = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-?')
            if ($rHelp.ExitCode -ne 0) { $h1Pass = $false; $h1Notes.Add("help exit=$($rHelp.ExitCode)") }

            $rJsonHelp = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-json', $sentinelJson, '-?')
            if ($rJsonHelp.ExitCode -ne 0 -or (Test-Path -LiteralPath $sentinelJson))
            {
                $h1Pass = $false; $h1Notes.Add("json-help exit=$($rJsonHelp.ExitCode) fileExists=$(Test-Path -LiteralPath $sentinelJson)")
            }

            $rRemoved = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-analyze-inbound-rules', '-json', $sentinelJson)
            if ($rRemoved.ExitCode -ne 160 -or ($rRemoved.Stdout -notmatch 'has been removed') -or (Test-Path -LiteralPath $sentinelJson))
            {
                $h1Pass = $false; $h1Notes.Add("removed-flag exit=$($rRemoved.ExitCode)")
            }

            $rBad = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-unknown-e2e-flag')
            if ($rBad.ExitCode -ne 160)
            {
                $h1Pass = $false; $h1Notes.Add("unknown-flag exit=$($rBad.ExitCode)")
            }

            $rBadJson = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-unknown-e2e-flag', '-json', $sentinelJson)
            if ($rBadJson.ExitCode -ne -2147024809 -or (Test-Path -LiteralPath $sentinelJson))
            {
                $h1Pass = $false; $h1Notes.Add("unknown-flag-json exit=$($rBadJson.ExitCode) fileExists=$(Test-Path -LiteralPath $sentinelJson)")
            }

            $sh1Log = Join-Path $artifactDir 'S-H1.stdout.txt'
            ($rHelp.Stdout + "`n---`n" + $rRemoved.Stdout + "`n---`n" + $rBad.Stdout + "`n---`n" + $rBadJson.Stdout) | Set-Content -LiteralPath $sh1Log -Encoding utf8NoBOM
            Record-Scenario -Id 'S-H1' -CommandLine 'FwDiagnose.exe -? / removed / unknown' -Status $(if ($h1Pass) { 'PASS' } else { 'FAIL' }) -ExitCode $rHelp.ExitCode -StdoutPath $sh1Log -Notes ($h1Notes -join '; ')
        }
        catch
        {
            Record-Scenario -Id 'S-H1' -CommandLine 'FwDiagnose.exe -? / removed / unknown' -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }

        # S-P1: -list-app-packages vs Get-AppxPackage -AllUsers
        $sp1Json = Join-Path $jsonDir 'S-P1.json'
        $sp1Out = Join-Path $artifactDir 'S-P1.stdout.txt'
        try
        {
            $rP1 = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-list-app-packages', '-json', $sp1Json)
            $rP1.Stdout | Set-Content -LiteralPath $sp1Out -Encoding utf8NoBOM
            $valP1 = Invoke-SchemaValidateReport -ReportFile $sp1Json
            $repP1 = Get-Content -LiteralPath $sp1Json -Raw | ConvertFrom-Json
            $agrP1 = Compare-ConsoleJson -ConsoleText $rP1.Stdout -ReportJson $repP1 -Command 'list_app_packages'
            $appxCount = @(Get-AppxPackage -AllUsers).Count
            $p1Pass = ($rP1.ExitCode -eq 0) -and $valP1.Passed -and $agrP1.Passed -and ($repP1.results[0].data.inventory.packageCount -eq $appxCount)
            Record-Scenario -Id 'S-P1' -CommandLine "FwDiagnose.exe -list-app-packages -json $sp1Json" -Status $(if ($p1Pass) { 'PASS' } else { 'FAIL' }) -ExitCode $rP1.ExitCode -StdoutPath $sp1Out -JsonPath $sp1Json -ValidationResult $(if ($valP1.Passed) { 'PASS' } else { 'FAIL: ' + $valP1.Output }) -AgreementResult $(if ($agrP1.Passed) { 'PASS' } else { 'FAIL: ' + ($agrP1.Mismatches -join '; ') }) -DurationMs $rP1.DurationMs -Notes "AppxCount=$appxCount JsonCount=$($repP1.results[0].data.inventory.packageCount)"
        }
        catch
        {
            Record-Scenario -Id 'S-P1' -CommandLine "FwDiagnose.exe -list-app-packages -json $sp1Json" -Status 'FAIL' -ExitCode 1 -StdoutPath $sp1Out -JsonPath $sp1Json -Notes $_.Exception.Message
        }

        # S-C1: -analyze-rules -verbose -json, -analyze-wfp -verbose -json, and negative combined rejection
        $sc1Json = Join-Path $jsonDir 'S-C1.json'
        $sc1Out = Join-Path $artifactDir 'S-C1.stdout.txt'
        $sc1WfpJson = Join-Path $jsonDir 'S-C1-wfp.json'
        $sc1WfpOut = Join-Path $artifactDir 'S-C1-wfp.stdout.txt'
        $sc1SentinelJson = Join-Path $jsonDir 'sc1-should-not-exist.json'
        try
        {
            if (Test-Path -LiteralPath $sc1SentinelJson) { Remove-Item -LiteralPath $sc1SentinelJson -Force }
            $c1Notes = [System.Collections.Generic.List[string]]::new()

            $rC1Rules = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-analyze-rules', '-verbose', '-json', $sc1Json)
            $rC1Rules.Stdout | Set-Content -LiteralPath $sc1Out -Encoding utf8NoBOM
            $valC1Rules = Invoke-SchemaValidateReport -ReportFile $sc1Json
            $repC1Rules = Get-Content -LiteralPath $sc1Json -Raw | ConvertFrom-Json
            $cmdC1RulesOk = (@($repC1Rules.results).Count -eq 1) -and ($repC1Rules.results[0].command -eq 'analyze_rules')
            $agrC1Rules = Compare-ConsoleJson -ConsoleText $rC1Rules.Stdout -ReportJson $repC1Rules -Command 'analyze_rules'
            if ($rC1Rules.ExitCode -ne 0) { $c1Notes.Add("rules-exit=$($rC1Rules.ExitCode)") }
            if (-not $valC1Rules.Passed) { $c1Notes.Add("rules-schema=$($valC1Rules.Output)") }
            if (-not $cmdC1RulesOk) { $c1Notes.Add("rules-cmd=$(($repC1Rules.results | ForEach-Object { $_.command }) -join ',')") }
            if (-not $agrC1Rules.Passed) { $c1Notes.Add("rules-agr=$($agrC1Rules.Mismatches -join ', ')") }

            $rC1Wfp = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-analyze-wfp', '-verbose', '-json', $sc1WfpJson)
            $rC1Wfp.Stdout | Set-Content -LiteralPath $sc1WfpOut -Encoding utf8NoBOM
            $valC1Wfp = Invoke-SchemaValidateReport -ReportFile $sc1WfpJson
            $repC1Wfp = Get-Content -LiteralPath $sc1WfpJson -Raw | ConvertFrom-Json
            $cmdC1WfpOk = (@($repC1Wfp.results).Count -eq 1) -and ($repC1Wfp.results[0].command -eq 'analyze_wfp')
            $agrC1Wfp = Compare-ConsoleJson -ConsoleText $rC1Wfp.Stdout -ReportJson $repC1Wfp -Command 'analyze_wfp'
            if ($rC1Wfp.ExitCode -ne 0) { $c1Notes.Add("wfp-exit=$($rC1Wfp.ExitCode)") }
            if (-not $valC1Wfp.Passed) { $c1Notes.Add("wfp-schema=$($valC1Wfp.Output)") }
            if (-not $cmdC1WfpOk) { $c1Notes.Add("wfp-cmd=$(($repC1Wfp.results | ForEach-Object { $_.command }) -join ',')") }
            if (-not $agrC1Wfp.Passed) { $c1Notes.Add("wfp-agr=$($agrC1Wfp.Mismatches -join ', ')") }

            $rC1Neg = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-analyze-rules', '-analyze-wfp', '-verbose', '-json', $sc1SentinelJson)
            $c1NegOk = ($rC1Neg.ExitCode -eq -2147024809) -and (-not (Test-Path -LiteralPath $sc1SentinelJson))
            if (-not $c1NegOk) { $c1Notes.Add("combined-neg exit=$($rC1Neg.ExitCode) fileExists=$(Test-Path -LiteralPath $sc1SentinelJson)") }

            $c1Pass = ($rC1Rules.ExitCode -eq 0) -and $valC1Rules.Passed -and $cmdC1RulesOk -and $agrC1Rules.Passed -and ($rC1Wfp.ExitCode -eq 0) -and $valC1Wfp.Passed -and $cmdC1WfpOk -and $agrC1Wfp.Passed -and $c1NegOk
            $c1Exit = if ($c1Pass) { 0 } elseif (-not $c1NegOk) { $rC1Neg.ExitCode } elseif ($rC1Wfp.ExitCode -ne 0) { $rC1Wfp.ExitCode } else { $rC1Rules.ExitCode }
            Record-Scenario -Id 'S-C1' -CommandLine "FwDiagnose.exe -analyze-rules / -analyze-wfp / combined-negative" -Status $(if ($c1Pass) { 'PASS' } else { 'FAIL' }) -ExitCode $c1Exit -StdoutPath $sc1Out -JsonPath $sc1Json -ValidationResult $(if ($valC1Rules.Passed -and $valC1Wfp.Passed) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($agrC1Rules.Passed -and $agrC1Wfp.Passed) { 'PASS' } else { 'FAIL' }) -DurationMs ($rC1Rules.DurationMs + $rC1Wfp.DurationMs + $rC1Neg.DurationMs) -Notes ($c1Notes -join '; ')
        }
        catch
        {
            Record-Scenario -Id 'S-C1' -CommandLine "FwDiagnose.exe -analyze-rules / -analyze-wfp / combined-negative" -Status 'FAIL' -ExitCode 1 -StdoutPath $sc1Out -JsonPath $sc1Json -Notes $_.Exception.Message
        }

        # Gate 5 base vs head read-only comparison
        if (Test-Path -LiteralPath $baseFwExe -PathType Leaf)
        {
            $g5DiffPath = Join-Path $valDir 'gate5-diff.txt'
            try
            {
                $g5Pass = $true
                $g5Notes = [System.Collections.Generic.List[string]]::new()
                $g5DiffLines = [System.Collections.Generic.List[string]]::new()
                $gate5Commands = @(
                    @{
                        Id       = 'list-app-packages'
                        Args     = @('-list-app-packages')
                        Headings = @('Packaged apps \(PackageManager\):', 'AppContainers \(NetworkIsolationEnumAppContainers\):')
                    },
                    @{
                        Id       = 'analyze-rules'
                        Args     = @('-analyze-rules')
                        Headings = @(
                            'Analyzing the Local Firewall Policy Store',
                            'Summary of status analysis of firewall rules:',
                            'Summary of user analysis of firewall rules:',
                            'Summary of inbound analysis of firewall rules:'
                        )
                    },
                    @{
                        Id       = 'analyze-rules-verbose'
                        Args     = @('-analyze-rules', '-verbose')
                        Headings = @(
                            'Analyzing the Local Firewall Policy Store',
                            'Summary of status analysis of firewall rules:',
                            'Summary of user analysis of firewall rules:',
                            'Summary of inbound analysis of firewall rules:'
                        )
                    },
                    @{
                        Id       = 'analyze-wfp'
                        Args     = @('-analyze-wfp')
                        Headings = @('WFP Callouts', 'Total 3rd party callouts:', 'WFP Sublayers', 'WFP Providers')
                    }
                )
                foreach ($g5 in $gate5Commands)
                {
                    $rBase = Invoke-CapturedProcess -FilePath $baseFwExe -Arguments $g5.Args
                    $rHead = Invoke-CapturedProcess -FilePath $fwExe -Arguments $g5.Args
                    $baseFile = Join-Path $artifactDir "gate5-base-$($g5.Id).stdout.txt"
                    $headFile = Join-Path $artifactDir "gate5-head-$($g5.Id).stdout.txt"
                    $rBase.Stdout | Set-Content -LiteralPath $baseFile -Encoding utf8NoBOM
                    $rHead.Stdout | Set-Content -LiteralPath $headFile -Encoding utf8NoBOM

                    $cmdOk = ($rHead.ExitCode -eq 0) -and (-not [string]::IsNullOrWhiteSpace($rHead.Stdout))
                    $missingHeadings = [System.Collections.Generic.List[string]]::new()
                    foreach ($headingRx in $g5.Headings)
                    {
                        if ($rHead.Stdout -notmatch $headingRx)
                        {
                            $missingHeadings.Add($headingRx)
                        }
                    }
                    if ($g5.Id -eq 'analyze-wfp' -and $rHead.Stdout -match 'Total 3rd party callouts:\s*([1-9]\d*)')
                    {
                        if ($rHead.Stdout -notmatch '(?m)^\s{7}(?:\(hidden\)|\\Driver\\|\S+)')
                        {
                            $missingHeadings.Add('third-party-callout-driver-group')
                        }
                    }
                    if ($missingHeadings.Count -gt 0)
                    {
                        $cmdOk = $false
                    }
                    if (-not $cmdOk)
                    {
                        $g5Pass = $false
                    }

                    $baseLines = @($rBase.Stdout -split "`r?`n")
                    $headLines = @($rHead.Stdout -split "`r?`n")
                    $lineDiff = @(Compare-Object -ReferenceObject $baseLines -DifferenceObject $headLines -IncludeEqual:$false)
                    $g5DiffLines.Add("=== $($g5.Id) (baseExit=$($rBase.ExitCode), headExit=$($rHead.ExitCode), diffLines=$($lineDiff.Count)) ===")
                    if ($missingHeadings.Count -gt 0)
                    {
                        $g5DiffLines.Add("MISSING HEADINGS: $($missingHeadings -join ', ')")
                    }
                    foreach ($d in ($lineDiff | Select-Object -First 200))
                    {
                        $prefix = if ($d.SideIndicator -eq '<=') { '-' } else { '+' }
                        $g5DiffLines.Add("$prefix $($d.InputObject)")
                    }
                    $g5DiffLines.Add('')
                    $g5Notes.Add("$($g5.Id):baseExit=$($rBase.ExitCode),headExit=$($rHead.ExitCode),diffs=$($lineDiff.Count)")
                }
                $g5DiffLines | Set-Content -LiteralPath $g5DiffPath -Encoding utf8NoBOM
                Record-Scenario -Id 'Gate5-BaseHead' -CommandLine 'base vs head (-list-app-packages, -analyze-rules, -analyze-rules -verbose, -analyze-wfp)' -Status $(if ($g5Pass) { 'PASS' } else { 'FAIL' }) -StdoutPath $g5DiffPath -Notes ($g5Notes -join '; ')
            }
            catch
            {
                Record-Scenario -Id 'Gate5-BaseHead' -CommandLine 'base vs head (-list-app-packages, -analyze-rules, -analyze-rules -verbose, -analyze-wfp)' -Status 'FAIL' -ExitCode 1 -StdoutPath $g5DiffPath -Notes $_.Exception.Message
            }
        }
        else
        {
            Record-Scenario -Id 'Gate5-BaseHead' -CommandLine 'base vs head' -Status 'NOT RUN' -Notes "Base binary not deployed at $baseFwExe"
        }
    }
    else
    {
        Record-Scenario -Id 'S-H1' -CommandLine 'FwDiagnose.exe -?' -Status 'NOT RUN' -Notes 'A3 not granted'
        Record-Scenario -Id 'S-P1' -CommandLine 'FwDiagnose.exe -list-app-packages' -Status 'NOT RUN' -Notes 'A3 not granted'
        Record-Scenario -Id 'S-C1' -CommandLine 'FwDiagnose.exe -analyze-rules / -analyze-wfp' -Status 'NOT RUN' -Notes 'A3 not granted'
    }

    if ($AllowA5 -and $AllowA4)
    {
        try
        {
            $sm1BaselineOut = Join-Path $artifactDir 'S-M1-baseline.stdout.txt'
            $baselineScan = Invoke-PromptController -ExecutablePath $fwExe -Arguments @('-clean-rules') -AnswerAllNo -TimeoutSeconds 30
            $baselineScan.Stdout | Set-Content -LiteralPath $sm1BaselineOut -Encoding utf8NoBOM
            if (-not $baselineScan.Passed -or ($baselineScan.ExitCode -ne 0))
            {
                $sm1BaselineError = "S-M1 baseline scan failed: passed=$($baselineScan.Passed) exit=$($baselineScan.ExitCode)"
            }
            else
            {
                $idRx = '\[(?:(?<kind>Rule Name)|\((?<kind>no Rule Name)\)\s+RuleId):\s{2}(?<val>.+?)\]'
                foreach ($candCtx in $baselineScan.ObservedCandidates)
                {
                    $ms = [regex]::Matches($candCtx, $idRx)
                    if ($ms.Count -eq 0)
                    {
                        $sm1BaselineError = "S-M1 baseline scan observed candidate without parseable identity: $candCtx"
                        break
                    }
                    $last = $ms[$ms.Count - 1]
                    $val = $last.Groups['val'].Value.Trim()
                    if ($last.Groups['kind'].Value -eq 'Rule Name')
                    {
                        if ($inboxBaselineKeys.Add("name:$val"))
                        {
                            $inboxBaselineCandidates.Add(@{ name = $val; decision = 'n' })
                        }
                    }
                    else
                    {
                        if ($inboxBaselineKeys.Add("ruleId:$val"))
                        {
                            $inboxBaselineCandidates.Add(@{ ruleId = $val; decision = 'n' })
                        }
                    }
                }
            }
        }
        catch
        {
            $sm1BaselineError = $_.Exception.Message
        }
    }

    if ($AllowA4)
    {
        $deletedUserSid = 'S-1-5-21-0-0-0-999999'
        $existingUser = Get-LocalUser | Where-Object { $_.Enabled } | Select-Object -First 1
        $existingUserSid = $existingUser.SID.Value
        $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $fixturesManifest.currentUserSid = $currentUserSid

        # Deleted-user SID + F-AC: non-packaged AppContainers for current user + logged-off second user fwde2e-ac2
        try
        {
            $tmpPwd = New-RandomInMemoryPassword
            $u = New-LocalUser -Name $deletedUserName -Password $tmpPwd -Description 'FwDiagnose E2E deleted-user SID fixture'
            $deletedUserSid = $u.SID.Value
            $fixturesManifest.deletedUserSid = $deletedUserSid
            Remove-LocalUser -Name $deletedUserName

            $ac1Json = (& $fixtureExe appcontainer -add $currentAcName) | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0) { throw "Failed creating current-user AppContainer $currentAcName" }
            $createdCurrentAc = $true

            $ac2SecurePassword = New-RandomInMemoryPassword
            $ac2User = New-LocalUser -Name $ac2UserName -Password $ac2SecurePassword -Description 'FwDiagnose E2E F-AC user'
            $createdAc2User = $true
            $fixturesManifest.ac2UserSid = $ac2User.SID.Value
            Add-LocalGroupMember -Group 'Users' -Member $ac2UserName
            Grant-BatchLogonRight -SidString $ac2User.SID.Value

            $ac2OutPath = Join-Path $artifactDir 'fac-user2-add.json'
            $ac2DonePath = Join-Path $artifactDir 'fac-user2-add.done'
            $attemptedSecondAc = $true
            $ac2AddRes = Invoke-GuestScheduledTaskAsUser `
                -TaskName "FwdE2E-AC2-Add-$shortGuid" `
                -UserName $ac2UserName `
                -Password $ac2SecurePassword `
                -AccountSid $ac2User.SID.Value `
                -FixtureExePath $fixtureExe `
                -AppContainerArguments @('appcontainer', '-add', $secondAcName, '--out', $ac2OutPath) `
                -OutPath $ac2OutPath `
                -DonePath $ac2DonePath
            if ($ac2AddRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $ac2OutPath))
            {
                throw "F-AC scheduled task add failed with exit $($ac2AddRes.ExitCode)."
            }
            $createdSecondAc = $true

            # Verify fwde2e-ac2 is NOT logged on during the elevated Admin probe
            Start-Sleep -Seconds 1
            $ac2LoggedOnSessions = @(
                Get-CimInstance Win32_LoggedOnUser -ErrorAction SilentlyContinue | Where-Object {
                    $_.Antecedent -and $_.Antecedent.Name -ieq $ac2UserName
                }
            )
            $quserOut = @(& quser 2>&1 | ForEach-Object { "$_" })
            $ac2QuserHits = @($quserOut | Where-Object { $_ -match "(?i)\b$([regex]::Escape($ac2UserName))\b" })
            if ($ac2LoggedOnSessions.Count -gt 0 -or $ac2QuserHits.Count -gt 0)
            {
                throw "F-AC precondition failed: $ac2UserName still has an active logon session (Win32_LoggedOnUser=$($ac2LoggedOnSessions.Count), quser=$($ac2QuserHits.Count))."
            }

            $activeSessions = @(Get-CimInstance Win32_LogonSession -ErrorAction SilentlyContinue | Where-Object { $_.LogonType -eq 2 })
            $probeRaw = (& $fixtureExe appcontainer -probe)
            if ($LASTEXITCODE -ne 0) { throw 'appcontainer -probe failed.' }
            $probeJson = $probeRaw | ConvertFrom-Json
            $probeRaw | Set-Content -LiteralPath (Join-Path $artifactDir 'fac-probe.json') -Encoding utf8NoBOM

            $inFlags0User1 = @($probeJson.flags0 | Where-Object { $_.appContainerName -eq $currentAcName }).Count -gt 0
            $inFlags0User2 = @($probeJson.flags0 | Where-Object { $_.appContainerName -eq $secondAcName }).Count -gt 0
            $inForceUser1 = @($probeJson.flagsForceCompute | Where-Object { $_.appContainerName -eq $currentAcName }).Count -gt 0
            $inForceUser2 = @($probeJson.flagsForceCompute | Where-Object { $_.appContainerName -eq $secondAcName }).Count -gt 0
            $fixturesManifest.fAcProbe = [ordered]@{
                flags0User1            = $inFlags0User1
                flags0User2            = $inFlags0User2
                flagsForceComputeUser1 = $inForceUser1
                flagsForceComputeUser2 = $inForceUser2
                interactiveLogonCount  = $activeSessions.Count
                ac2LoggedOnCount       = $ac2LoggedOnSessions.Count
            }
            Record-Scenario -Id 'F-AC' -CommandLine 'New-FwRuleAtSchemaVersion.exe appcontainer -probe' -Status 'PASS' -ExitCode 0 -JsonPath (Join-Path $artifactDir 'fac-probe.json') -Notes "flags0User2=$inFlags0User2; flagsForceComputeUser2=$inForceUser2; ac2LoggedOn=$($ac2LoggedOnSessions.Count)"
        }
        catch
        {
            Record-Scenario -Id 'F-AC' -CommandLine 'F-AC AppContainer fixture & probe' -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }

        # Create firewall rule fixtures (2.27, 2.31, 2.33) and WFP fixtures
        $wfpSpec = $null
        try
        {
            $ruleSpec = New-E2ERuleFixtureSpec `
                -RunGuid $RunGuid `
                -ExistingAppPath $fwExe `
                -MissingAppPath (Join-Path $RootDir "missing-$RunGuid\missing.exe") `
                -ExistingUserSid $existingUserSid `
                -DeletedUserSid $deletedUserSid `
                -CurrentUserAppContainerPfn $currentAcName `
                -SecondUserAppContainerPfn $secondAcName
            $ruleSpecPath = Join-Path $artifactDir 'rule-fixtures.spec.json'
            $ruleSpec | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $ruleSpecPath -Encoding utf8NoBOM

            $addRuleProc = Invoke-CapturedProcess -FilePath $fixtureExe -Arguments @('rules', '-add', '--run-guid', $RunGuid, '--spec', $ruleSpecPath)
            if ($addRuleProc.ExitCode -ne 0) { throw "rules -add failed ($($addRuleProc.ExitCode)): $($addRuleProc.Stderr.Trim())" }
            $addedRulesObj = $addRuleProc.Stdout | ConvertFrom-Json
            $fixturesManifest.ruleIds = @($addedRulesObj.rules | ForEach-Object { $_.ruleId })

            $wfpSpec = New-E2EWfpFixtureSpec -RunGuid $RunGuid -BlockUdpPort 45678 -PermitUdpPort 45679
            $wfpSpecPath = Join-Path $artifactDir 'wfp-fixtures.spec.json'
            $wfpSpec | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $wfpSpecPath -Encoding utf8NoBOM
            $addWfpProc = Invoke-CapturedProcess -FilePath $fixtureExe -Arguments @('wfp', '-add', $wfpSpecPath)
            if ($addWfpProc.ExitCode -ne 0) { throw "wfp -add failed ($($addWfpProc.ExitCode)): $($addWfpProc.Stderr.Trim())" }
            $createdWfpProviderKey = $wfpSpec.providerKey
            $fixturesManifest.wfpProviderKey = $createdWfpProviderKey
            $fixturesManifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $artifactDir 'fixtures.json') -Encoding utf8NoBOM
        }
        catch
        {
            $fixturesManifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $artifactDir 'fixtures.json') -Encoding utf8NoBOM
            Record-Scenario -Id 'A4-Fixtures' -CommandLine 'New-FwRuleAtSchemaVersion.exe rules/wfp -add' -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }

        # S-R1 / S-R2 / S-R3: -analyze-rules normal and -verbose
        foreach ($variant in @(
            @{ Id = 'S-R1-normal'; Args = @('-analyze-rules') },
            @{ Id = 'S-R1-verbose'; Args = @('-analyze-rules', '-verbose') }
        ))
        {
            $jPath = Join-Path $jsonDir "$($variant.Id).json"
            $oPath = Join-Path $artifactDir "$($variant.Id).stdout.txt"
            try
            {
                $res = Invoke-CapturedProcess -FilePath $fwExe -Arguments ($variant.Args + @('-json', $jPath))
                $res.Stdout | Set-Content -LiteralPath $oPath -Encoding utf8NoBOM
                $val = Invoke-SchemaValidateReport -ReportFile $jPath
                $rep = Get-Content -LiteralPath $jPath -Raw | ConvertFrom-Json
                $agr = Compare-ConsoleJson -ConsoleText $res.Stdout -ReportJson $rep -Command 'analyze_rules'
                $localStore = @($rep.results[0].data.stores | Where-Object { $_.store -eq 'local' }) | Select-Object -First 1
                $hasMissing = ($null -ne $localStore) -and ($localStore.applicationAnalysis.missingApplicationRuleCount -ge $expectedSpec.scenarios.'S-R1'.expectMinimumMissingAppRules)
                $hasInbound = ($null -ne $localStore) -and ($localStore.inboundRuleAnalysis.totalRuleCount -gt 0)
                $hasPkgRef = ($null -ne $localStore) -and ($localStore.packageAnalysis.missingPackageIdRuleCount -ge 1) -and ($localStore.packageAnalysis.missingPackageFamilyNameRuleCount -ge 1)
                $hasUnresolvedSids = ($null -ne $localStore) -and ($localStore.userOwnerAnalysis.unresolvedSidRuleCount -ge $expectedSpec.scenarios.'S-R1'.expectMinimumUnresolvedSidRules)
                $hasDuplicates = ($null -ne $localStore) -and ($localStore.duplicateAnalysis.duplicateSetCount -ge $expectedSpec.scenarios.'S-R1'.expectMinimumDuplicateSets)
                $r1Notes = [System.Collections.Generic.List[string]]::new()
                if (-not $hasMissing) { $r1Notes.Add('missingApplicationRuleCount below minimum') }
                if (-not $hasInbound) { $r1Notes.Add('inboundRuleAnalysis.totalRuleCount == 0') }
                if (-not $hasPkgRef) { $r1Notes.Add('missing package ID/PFN rules below minimum') }
                if (-not $hasUnresolvedSids) { $r1Notes.Add('unresolvedSidRuleCount below minimum') }
                if (-not $hasDuplicates) { $r1Notes.Add('duplicateSetCount below minimum') }
                $ok = ($res.ExitCode -eq 0) -and $val.Passed -and $agr.Passed -and $hasMissing -and $hasInbound -and $hasPkgRef -and $hasUnresolvedSids -and $hasDuplicates
                Record-Scenario -Id $variant.Id -CommandLine ("FwDiagnose.exe " + ($variant.Args -join ' ') + " -json $jPath") -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -ExitCode $res.ExitCode -StdoutPath $oPath -JsonPath $jPath -ValidationResult $(if ($val.Passed) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($agr.Passed) { 'PASS' } else { 'FAIL: ' + ($agr.Mismatches -join '; ') }) -DurationMs $res.DurationMs -Notes ($r1Notes -join '; ')
            }
            catch
            {
                Record-Scenario -Id $variant.Id -CommandLine ("FwDiagnose.exe " + ($variant.Args -join ' ') + " -json $jPath") -Status 'FAIL' -ExitCode 1 -StdoutPath $oPath -JsonPath $jPath -Notes $_.Exception.Message
            }
        }

        # WOW64-AnalyzeRulesParity: x64 vs x86 -analyze-rules -verbose parity (applicationAnalysis JSON + console counts)
        $parityX64Json = Join-Path $jsonDir 'WOW64-AnalyzeRulesParity-x64.json'
        $parityX64Out = Join-Path $artifactDir 'WOW64-AnalyzeRulesParity-x64.stdout.txt'
        $parityX86Json = Join-Path $jsonDir 'WOW64-AnalyzeRulesParity-x86.json'
        $parityX86Out = Join-Path $artifactDir 'WOW64-AnalyzeRulesParity-x86.stdout.txt'
        try
        {
            if (-not (Test-Path -LiteralPath $fwX86Exe -PathType Leaf))
            {
                throw "x86 binary not deployed at $fwX86Exe"
            }

            $resP64 = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-analyze-rules', '-verbose', '-json', $parityX64Json)
            $resP64.Stdout | Set-Content -LiteralPath $parityX64Out -Encoding utf8NoBOM
            $resP86 = Invoke-CapturedProcess -FilePath $fwX86Exe -Arguments @('-analyze-rules', '-verbose', '-json', $parityX86Json)
            $resP86.Stdout | Set-Content -LiteralPath $parityX86Out -Encoding utf8NoBOM

            $valP64 = Invoke-SchemaValidateReport -ReportFile $parityX64Json
            $valP86 = Invoke-SchemaValidateReport -ReportFile $parityX86Json
            $repP64 = Get-Content -LiteralPath $parityX64Json -Raw | ConvertFrom-Json
            $repP86 = Get-Content -LiteralPath $parityX86Json -Raw | ConvertFrom-Json
            $agrP64 = Compare-ConsoleJson -ConsoleText $resP64.Stdout -ReportJson $repP64 -Command 'analyze_rules'
            $agrP86 = Compare-ConsoleJson -ConsoleText $resP86.Stdout -ReportJson $repP86 -Command 'analyze_rules'

            $parityNotes = [System.Collections.Generic.List[string]]::new()
            $storesP64 = @($repP64.results[0].data.stores)
            $storesP86 = @($repP86.results[0].data.stores)
            if ($storesP64.Count -ne $storesP86.Count)
            {
                $parityNotes.Add("storeCount x64=$($storesP64.Count) x86=$($storesP86.Count)")
            }

            $getConsoleAppCounts = {
                param([string]$StdoutText, [string]$DisplayName)
                $bannerName = [regex]::Escape($DisplayName)
                $m = [regex]::Match(
                    $StdoutText,
                    "(?ms)(?:Analyzing|Skipping) the $bannerName Firewall Policy Store\r?\n\*{10,}(?<body>.*?)(?=\r?\n\*{10,}\r?\n\s*(?:Analyzing|Skipping)|\z)"
                )
                if (-not $m.Success) { return $null }
                $body = $m.Groups['body'].Value
                $appCount = if ($body -match 'count of rules with an application exe:\s*(\d+)') { [int]$Matches[1] } else { -1 }
                $missCount = if ($body -match 'count of rules with an application exe referencing non-existing file:\s*(\d+)') { [int]$Matches[1] } else { -1 }
                $perUserCount = if ($body -match 'using a per-user environment variable[^:]*:\s*(\d+)') { [int]$Matches[1] } else { -1 }
                $svcCount = if ($body -match 'WARNING: count of rules with an application exe using[^:]*:\s*(\d+)') { [int]$Matches[1] } else { 0 }
                $unchkCount = if ($body -match 'count of rules with an application exe that could not be checked:\s*(\d+)') { [int]$Matches[1] } else { 0 }
                return [pscustomobject]@{
                    AppCount     = $appCount
                    MissCount    = $missCount
                    PerUserCount = $perUserCount
                    SvcCount     = $svcCount
                    UnchkCount   = $unchkCount
                }
            }

            $sawLocalCompleted = $false
            $pairCount = [Math]::Min($storesP64.Count, $storesP86.Count)
            for ($idx = 0; $idx -lt $pairCount; $idx++)
            {
                $s64 = $storesP64[$idx]
                $s86 = $storesP86[$idx]
                if ($s64.store -ne $s86.store)
                {
                    $parityNotes.Add("store[$idx] name x64=$($s64.store) x86=$($s86.store)")
                    continue
                }
                $hasAa64 = $null -ne $s64.PSObject.Properties['applicationAnalysis'] -and $null -ne $s64.applicationAnalysis
                $hasAa86 = $null -ne $s86.PSObject.Properties['applicationAnalysis'] -and $null -ne $s86.applicationAnalysis
                if ($hasAa64 -ne $hasAa86)
                {
                    $parityNotes.Add("$($s64.store): applicationAnalysis presence mismatch x64=$hasAa64 x86=$hasAa86")
                    continue
                }
                if (-not $hasAa64) { continue }

                $aa64 = $s64.applicationAnalysis
                $aa86 = $s86.applicationAnalysis
                if ($aa64.status -ne 'completed' -or $aa86.status -ne 'completed')
                {
                    $parityNotes.Add("$($s64.store): status x64=$($aa64.status) x86=$($aa86.status)")
                }
                if ($s64.store -eq 'local' -and $aa64.status -eq 'completed' -and $aa86.status -eq 'completed')
                {
                    $sawLocalCompleted = $true
                }

                foreach ($field in @('applicationRuleCount', 'missingApplicationRuleCount', 'perUserVariableRuleCount', 'serviceProfileVariableRuleCount', 'uncheckedApplicationRuleCount'))
                {
                    if ([int]$aa64.$field -ne [int]$aa86.$field)
                    {
                        $parityNotes.Add("$($s64.store).$field x64=$($aa64.$field) x86=$($aa86.$field)")
                    }
                }

                $missing64 = @($aa64.missingApplicationRules | ForEach-Object { "$($_.ruleId)|$($_.reason)" }) -join ';'
                $missing86 = @($aa86.missingApplicationRules | ForEach-Object { "$($_.ruleId)|$($_.reason)" }) -join ';'
                if ($missing64 -cne $missing86)
                {
                    $parityNotes.Add("$($s64.store).missingApplicationRules mismatch")
                }

                $con64 = & $getConsoleAppCounts $resP64.Stdout $s64.displayName
                $con86 = & $getConsoleAppCounts $resP86.Stdout $s86.displayName
                if ($null -eq $con64 -or $null -eq $con86)
                {
                    $parityNotes.Add("$($s64.store): missing console section")
                }
                else
                {
                    foreach ($cField in @('AppCount', 'MissCount', 'PerUserCount', 'SvcCount', 'UnchkCount'))
                    {
                        if ($con64.$cField -ne $con86.$cField)
                        {
                            $parityNotes.Add("$($s64.store).console.$cField x64=$($con64.$cField) x86=$($con86.$cField)")
                        }
                    }
                    if ($con86.AppCount -ne [int]$aa86.applicationRuleCount -or
                        $con86.MissCount -ne [int]$aa86.missingApplicationRuleCount -or
                        $con86.PerUserCount -ne [int]$aa86.perUserVariableRuleCount -or
                        $con86.SvcCount -ne [int]$aa86.serviceProfileVariableRuleCount -or
                        $con86.UnchkCount -ne [int]$aa86.uncheckedApplicationRuleCount)
                    {
                        $parityNotes.Add("$($s86.store): x86 console/JSON applicationAnalysis count mismatch")
                    }
                }
            }
            if (-not $sawLocalCompleted)
            {
                $parityNotes.Add('local store applicationAnalysis did not complete in both x64 and x86')
            }

            $parityOk = ($resP64.ExitCode -eq 0) -and ($resP86.ExitCode -eq 0) -and
                        $valP64.Passed -and $valP86.Passed -and
                        $agrP64.Passed -and $agrP86.Passed -and
                        ($parityNotes.Count -eq 0)
            Record-Scenario -Id 'WOW64-AnalyzeRulesParity' -CommandLine "FwDiagnose.exe (x64 vs x86) -analyze-rules -verbose -json $parityX86Json" -Status $(if ($parityOk) { 'PASS' } else { 'FAIL' }) -ExitCode $(if ($resP86.ExitCode -ne 0) { $resP86.ExitCode } else { $resP64.ExitCode }) -StdoutPath $parityX86Out -JsonPath $parityX86Json -ValidationResult $(if ($valP64.Passed -and $valP86.Passed) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($agrP64.Passed -and $agrP86.Passed) { 'PASS' } else { 'FAIL' }) -DurationMs ($resP64.DurationMs + $resP86.DurationMs) -Notes ($parityNotes -join '; ')
        }
        catch
        {
            Record-Scenario -Id 'WOW64-AnalyzeRulesParity' -CommandLine 'FwDiagnose.exe (x64 vs x86) -analyze-rules -verbose' -Status 'FAIL' -ExitCode 1 -StdoutPath $parityX86Out -JsonPath $parityX86Json -Notes $_.Exception.Message
        }

        # S-W1: -analyze-wfp normal & -verbose
        foreach ($variant in @(
            @{ Id = 'S-W1-normal'; Args = @('-analyze-wfp') },
            @{ Id = 'S-W1-verbose'; Args = @('-analyze-wfp', '-verbose') }
        ))
        {
            $jPath = Join-Path $jsonDir "$($variant.Id).json"
            $oPath = Join-Path $artifactDir "$($variant.Id).stdout.txt"
            try
            {
                $res = Invoke-CapturedProcess -FilePath $fwExe -Arguments ($variant.Args + @('-json', $jPath))
                $res.Stdout | Set-Content -LiteralPath $oPath -Encoding utf8NoBOM
                $val = Invoke-SchemaValidateReport -ReportFile $jPath
                $rep = Get-Content -LiteralPath $jPath -Raw | ConvertFrom-Json
                $agr = Compare-ConsoleJson -ConsoleText $res.Stdout -ReportJson $rep -Command 'analyze_wfp'
                $foundTestProv = ($null -ne $wfpSpec) -and (@($rep.results[0].data.summary.thirdPartyProviders | Where-Object { $_.displayName -eq $wfpSpec.providerName }).Count -eq 1)
                $ok = ($res.ExitCode -eq 0) -and $val.Passed -and $agr.Passed -and $foundTestProv
                Record-Scenario -Id $variant.Id -CommandLine ("FwDiagnose.exe " + ($variant.Args -join ' ') + " -json $jPath") -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -ExitCode $res.ExitCode -StdoutPath $oPath -JsonPath $jPath -ValidationResult $(if ($val.Passed) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($agr.Passed) { 'PASS' } else { 'FAIL' }) -DurationMs $res.DurationMs
            }
            catch
            {
                Record-Scenario -Id $variant.Id -CommandLine ("FwDiagnose.exe " + ($variant.Args -join ' ') + " -json $jPath") -Status 'FAIL' -ExitCode 1 -StdoutPath $oPath -JsonPath $jPath -Notes $_.Exception.Message
            }
        }
    }
    else
    {
        Record-Scenario -Id 'F-AC' -CommandLine 'New-FwRuleAtSchemaVersion.exe appcontainer -probe' -Status 'NOT RUN' -Notes 'A4 not granted'
        Record-Scenario -Id 'S-R1-normal' -CommandLine 'FwDiagnose.exe -analyze-rules' -Status 'NOT RUN' -Notes 'A4 not granted'
        Record-Scenario -Id 'WOW64-AnalyzeRulesParity' -CommandLine 'FwDiagnose.exe (x64 vs x86) -analyze-rules -verbose' -Status 'NOT RUN' -Notes 'A4 not granted'
        Record-Scenario -Id 'S-W1-normal' -CommandLine 'FwDiagnose.exe -analyze-wfp' -Status 'NOT RUN' -Notes 'A4 not granted'
    }

    if ($AllowA5 -and $AllowA4)
    {
        try
        {
            if ($sm1BaselineError)
            {
                Record-Scenario -Id 'S-M1-precondition' -CommandLine 'FwDiagnose.exe -clean-rules (inbox baseline scan)' -Status 'FAIL' -ExitCode 1 -Notes $sm1BaselineError
            }
            else
            {
                # S-M1 precondition scan: every observed candidate must belong to $RunGuid or $inboxBaselineCandidates
                $scan = Invoke-PromptController -ExecutablePath $fwExe -Arguments @('-clean-rules') -AnswerAllNo -TimeoutSeconds 30
                $unexpectedCandidates = [System.Collections.Generic.List[string]]::new()
                $idRx = '\[(?:(?<kind>Rule Name)|\((?<kind>no Rule Name)\)\s+RuleId):\s{2}(?<val>.+?)\]'
                foreach ($candCtx in $scan.ObservedCandidates)
                {
                    if ($candCtx -match [regex]::Escape($RunGuid))
                    {
                        continue
                    }
                    $ms = [regex]::Matches($candCtx, $idRx)
                    if ($ms.Count -eq 0)
                    {
                        $unexpectedCandidates.Add($candCtx)
                        continue
                    }
                    $last = $ms[$ms.Count - 1]
                    $val = $last.Groups['val'].Value.Trim()
                    $key = if ($last.Groups['kind'].Value -eq 'Rule Name') { "name:$val" } else { "ruleId:$val" }
                    if (-not $inboxBaselineKeys.Contains($key))
                    {
                        $unexpectedCandidates.Add($candCtx)
                    }
                }
                if (-not $scan.Passed -or ($scan.ExitCode -ne 0) -or $unexpectedCandidates.Count -gt 0)
                {
                    Record-Scenario -Id 'S-M1-precondition' -CommandLine 'FwDiagnose.exe -clean-rules (all-n scan)' -Status 'FAIL' -ExitCode $scan.ExitCode -Notes "scanPassed=$($scan.Passed) exit=$($scan.ExitCode) unexpectedCandidates=$($unexpectedCandidates.Count) baselineCandidates=$($inboxBaselineCandidates.Count)"
                }
                else
                {
                    $keepRuleId = "FwdE2E-$RunGuid-dup-exact-1"
                    $allowlist = @(
                        @{ name = "FwdE2E-$RunGuid-App-MissingDirect"; decision = 'y' },
                        @{ name = "FwdE2E-$RunGuid-App-MissingProgFiles"; decision = 'n' },
                        @{ name = "FwdE2E-$RunGuid-App-MissingUserProfile"; decision = 'n' },
                        @{ name = "FwdE2E-$RunGuid-App-MissingHomePath"; decision = 'n' },
                        @{ name = "FwdE2E-$RunGuid-v233-AbsentPfn"; decision = 'y' },
                        @{ name = "FwdE2E-$RunGuid-Owner-Deleted"; decision = 'y' },
                        @{ name = "FwdE2E-$RunGuid-Owner-Invalid"; decision = 'n' },
                        @{ name = "FwdE2E-$RunGuid-DupExact-Alpha"; decision = 'y'; keepRuleId = $keepRuleId },
                        @{ name = "FwdE2E-$RunGuid-DupExact-Beta"; decision = 'y'; keepRuleId = $keepRuleId }
                    ) + @($inboxBaselineCandidates)
                    $sm1Json = Join-Path $jsonDir 'S-M1.json'
                    $sm1Out = Join-Path $artifactDir 'S-M1.stdout.txt'
                    $ctrl = Invoke-PromptController -ExecutablePath $fwExe -Arguments @('-clean-rules', '-verbose', '-json', $sm1Json) -Allowlist $allowlist -TimeoutSeconds 30
                    $ctrl.Stdout | Set-Content -LiteralPath $sm1Out -Encoding utf8NoBOM
                    $valM1 = Invoke-SchemaValidateReport -ReportFile $sm1Json
                    $repM1 = Get-Content -LiteralPath $sm1Json -Raw | ConvertFrom-Json
                    $agrM1 = Compare-ConsoleJson -ConsoleText $ctrl.Stdout -ReportJson $repM1 -Command 'clean_rules'

                    # On x64 (AppContainerCoverage::Complete), v233-AbsentPfn is offered and deleted, while
                    # v233-fac-user1 and v233-fac-user2 match AppContainers with expected userSids and are never prompted/offered.
                    $localCleanupStore = @($repM1.results[0].data.stores | Where-Object { $_.store -eq 'local' }) | Select-Object -First 1
                    $cleanupActions = if ($null -ne $localCleanupStore -and $localCleanupStore.cleanup -and $localCleanupStore.cleanup.PSObject.Properties['actions'] -and $localCleanupStore.cleanup.actions) { @($localCleanupStore.cleanup.actions) } else { @() }
                    $deletedPfnAction = @($cleanupActions | Where-Object {
                        $_.action -eq 'delete_rule' -and
                        $_.reason -eq 'missing_package_family_name' -and
                        $_.outcome -eq 'succeeded' -and
                        $_.name -eq "FwdE2E-$RunGuid-v233-AbsentPfn"
                    }) | Select-Object -First 1

                    $matchedAcRules = if ($null -ne $localCleanupStore -and $localCleanupStore.packageAnalysis -and $localCleanupStore.packageAnalysis.PSObject.Properties['matchedAppContainerRules'] -and $localCleanupStore.packageAnalysis.matchedAppContainerRules) { @($localCleanupStore.packageAnalysis.matchedAppContainerRules) } else { @() }
                    $fac1RuleId = "FwdE2E-$RunGuid-v233-fac-user1"
                    $fac2RuleId = "FwdE2E-$RunGuid-v233-fac-user2"
                    $fac1Match = @($matchedAcRules | Where-Object { $_.ruleId -eq $fac1RuleId }) | Select-Object -First 1
                    $fac2Match = @($matchedAcRules | Where-Object { $_.ruleId -eq $fac2RuleId }) | Select-Object -First 1
                    $fac1MatchedOk = ($null -ne $fac1Match) -and ($fac1Match.userSid -eq $fixturesManifest.currentUserSid)
                    $fac2MatchedOk = ($null -ne $fac2Match) -and ($fac2Match.userSid -eq $fixturesManifest.ac2UserSid)

                    $idRx = '\[(?:(?<kind>Rule Name)|\((?<kind>no Rule Name)\)\s+RuleId):\s{2}(?<val>.+?)\]'
                    $facPrompted = $false
                    foreach ($candCtx in $ctrl.ObservedCandidates)
                    {
                        $ms = [regex]::Matches($candCtx, $idRx)
                        if ($ms.Count -gt 0)
                        {
                            $lastId = $ms[$ms.Count - 1].Groups['val'].Value.Trim()
                            if ($lastId -match 'v233-FAC-User1|v233-FAC-User2|v233-fac-user1|v233-fac-user2')
                            {
                                $facPrompted = $true
                            }
                        }
                    }
                    $facInActions = @($cleanupActions | Where-Object {
                        ($_.PSObject.Properties['ruleId'] -and $_.ruleId -in @($fac1RuleId, $fac2RuleId)) -or
                        ($_.PSObject.Properties['name'] -and $_.name -in @("FwdE2E-$RunGuid-v233-FAC-User1", "FwdE2E-$RunGuid-v233-FAC-User2"))
                    }).Count -gt 0
                    $notConfirmedRuleIds = @()
                    if ($null -ne $localCleanupStore -and $localCleanupStore.cleanup -and $localCleanupStore.cleanup.PSObject.Properties['diagnostics'] -and $localCleanupStore.cleanup.diagnostics)
                    {
                        foreach ($d in @($localCleanupStore.cleanup.diagnostics | Where-Object { $_.code -eq 'missing_package_not_confirmed' }))
                        {
                            if ($d.subject -and $d.subject.PSObject.Properties['ruleIds'] -and $d.subject.ruleIds)
                            {
                                $notConfirmedRuleIds += @($d.subject.ruleIds)
                            }
                        }
                    }
                    $facInNotConfirmed = ($fac1RuleId -in $notConfirmedRuleIds) -or ($fac2RuleId -in $notConfirmedRuleIds)

                    $m1Notes = @()
                    if ($null -eq $deletedPfnAction) { $m1Notes += 'Missing succeeded missing_package_family_name delete_rule action for v233-AbsentPfn' }
                    if (-not $fac1MatchedOk) { $m1Notes += "v233-fac-user1 missing or userSid mismatch (expected=$($fixturesManifest.currentUserSid), actual=$($fac1Match.userSid))" }
                    if (-not $fac2MatchedOk) { $m1Notes += "v233-fac-user2 missing or userSid mismatch (expected=$($fixturesManifest.ac2UserSid), actual=$($fac2Match.userSid))" }
                    if ($facPrompted) { $m1Notes += 'Matched AppContainer fixture rule was unexpectedly prompted' }
                    if ($facInActions) { $m1Notes += 'Matched AppContainer fixture rule appeared in cleanup.actions' }
                    if ($facInNotConfirmed) { $m1Notes += 'Matched AppContainer fixture rule appeared in missing_package_not_confirmed' }

                    $x86CleanOk = $true
                    if (Test-Path -LiteralPath $fwX86Exe -PathType Leaf)
                    {
                        $x86CleanSentinel = Join-Path $jsonDir 'sm1-x86-should-not-exist.json'
                        if (Test-Path -LiteralPath $x86CleanSentinel) { Remove-Item -LiteralPath $x86CleanSentinel -Force }
                        $x86CleanOut = Join-Path $artifactDir 'S-M1-x86-wow64.stdout.txt'
                        $rX86Clean = Invoke-CapturedProcess -FilePath $fwX86Exe -Arguments @('-clean-rules', '-json', $x86CleanSentinel)
                        $rX86Clean.Stdout | Set-Content -LiteralPath $x86CleanOut -Encoding utf8NoBOM
                        $x86CleanExists = Test-Path -LiteralPath $x86CleanSentinel
                        if ($rX86Clean.ExitCode -ne 50 -or ($rX86Clean.Stdout -notmatch 'not supported in a 32-bit WOW64 process') -or $x86CleanExists)
                        {
                            $x86CleanOk = $false
                            $m1Notes += "x86 -clean-rules exit=$($rX86Clean.ExitCode) fileExists=$x86CleanExists"
                        }
                    }

                    $okM1 = ($ctrl.ExitCode -eq 0) -and $ctrl.Passed -and $valM1.Passed -and $agrM1.Passed -and ($null -ne $deletedPfnAction) -and $fac1MatchedOk -and $fac2MatchedOk -and (-not $facPrompted) -and (-not $facInActions) -and (-not $facInNotConfirmed) -and $x86CleanOk
                    Record-Scenario -Id 'S-M1' -CommandLine "FwDiagnose.exe -clean-rules -verbose -json $sm1Json" -Status $(if ($okM1) { 'PASS' } else { 'FAIL' }) -ExitCode $ctrl.ExitCode -StdoutPath $sm1Out -JsonPath $sm1Json -ValidationResult $(if ($valM1.Passed) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($agrM1.Passed) { 'PASS' } else { 'FAIL' }) -Notes ($m1Notes -join '; ')
                }
            }
        }
        catch
        {
            Record-Scenario -Id 'S-M1' -CommandLine 'FwDiagnose.exe -clean-rules -verbose' -Status 'FAIL' -ExitCode 1 -Notes $_.Exception.Message
        }
    }
    elseif (-not $AllowA5)
    {
        Record-Scenario -Id 'S-M1' -CommandLine 'FwDiagnose.exe -clean-rules' -Status 'NOT RUN' -Notes 'A5 not granted'
    }
    elseif (-not $AllowA4)
    {
        Record-Scenario -Id 'S-M1' -CommandLine 'FwDiagnose.exe -clean-rules' -Status 'NOT RUN' -Notes 'A4 not granted'
    }

    if ($AllowA6)
    {
        # S-M2: Shields Up enable & disable + exact baseline restore
        $sm2EnJson = Join-Path $jsonDir 'S-M2-enable.json'
        $sm2EnOut = Join-Path $artifactDir 'S-M2-enable.stdout.txt'
        $sm2DisJson = Join-Path $jsonDir 'S-M2-disable.json'
        $sm2DisOut = Join-Path $artifactDir 'S-M2-disable.stdout.txt'
        try
        {
            $rEn = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-enable-shields-up:Private', '-json', $sm2EnJson)
            $rEn.Stdout | Set-Content -LiteralPath $sm2EnOut -Encoding utf8NoBOM
            $valEn = Invoke-SchemaValidateReport -ReportFile $sm2EnJson
            $repEn = Get-Content -LiteralPath $sm2EnJson -Raw | ConvertFrom-Json
            $agrEn = Compare-ConsoleJson -ConsoleText $rEn.Stdout -ReportJson $repEn -Command 'shields_up_change'

            $rDis = Invoke-CapturedProcess -FilePath $fwExe -Arguments @('-disable-shields-up:Private', '-json', $sm2DisJson)
            $rDis.Stdout | Set-Content -LiteralPath $sm2DisOut -Encoding utf8NoBOM
            $valDis = Invoke-SchemaValidateReport -ReportFile $sm2DisJson
            $repDis = Get-Content -LiteralPath $sm2DisJson -Raw | ConvertFrom-Json
            $agrDis = Compare-ConsoleJson -ConsoleText $rDis.Stdout -ReportJson $repDis -Command 'shields_up_change'

            $m2Notes = [System.Collections.Generic.List[string]]::new()
            $m2ValOk = $valEn.Passed -and $valDis.Passed
            $m2AgrOk = $agrEn.Passed -and $agrDis.Passed
            $m2Pass = ($rEn.ExitCode -eq 0) -and ($rDis.ExitCode -eq 0) -and $m2ValOk -and $m2AgrOk
            $m2ExitCode = if ($rDis.ExitCode -ne 0) { $rDis.ExitCode } else { $rEn.ExitCode }
            if ($rEn.ExitCode -ne 0) { $m2Notes.Add("x64-enable exit=$($rEn.ExitCode)") }
            if ($rDis.ExitCode -ne 0) { $m2Notes.Add("x64-disable exit=$($rDis.ExitCode)") }

            if (Test-Path -LiteralPath $fwX86Exe -PathType Leaf)
            {
                $sm2X86EnJson = Join-Path $jsonDir 'S-M2-x86-enable.json'
                $sm2X86EnOut = Join-Path $artifactDir 'S-M2-x86-enable.stdout.txt'
                $sm2X86DisJson = Join-Path $jsonDir 'S-M2-x86-disable.json'
                $sm2X86DisOut = Join-Path $artifactDir 'S-M2-x86-disable.stdout.txt'

                $rX86En = Invoke-CapturedProcess -FilePath $fwX86Exe -Arguments @('-enable-shields-up:Private', '-json', $sm2X86EnJson)
                $rX86En.Stdout | Set-Content -LiteralPath $sm2X86EnOut -Encoding utf8NoBOM
                $valX86En = Invoke-SchemaValidateReport -ReportFile $sm2X86EnJson
                $repX86En = Get-Content -LiteralPath $sm2X86EnJson -Raw | ConvertFrom-Json
                $agrX86En = Compare-ConsoleJson -ConsoleText $rX86En.Stdout -ReportJson $repX86En -Command 'shields_up_change'

                $rX86Dis = Invoke-CapturedProcess -FilePath $fwX86Exe -Arguments @('-disable-shields-up:Private', '-json', $sm2X86DisJson)
                $rX86Dis.Stdout | Set-Content -LiteralPath $sm2X86DisOut -Encoding utf8NoBOM
                $valX86Dis = Invoke-SchemaValidateReport -ReportFile $sm2X86DisJson
                $repX86Dis = Get-Content -LiteralPath $sm2X86DisJson -Raw | ConvertFrom-Json
                $agrX86Dis = Compare-ConsoleJson -ConsoleText $rX86Dis.Stdout -ReportJson $repX86Dis -Command 'shields_up_change'

                $m2ValOk = $m2ValOk -and $valX86En.Passed -and $valX86Dis.Passed
                $m2AgrOk = $m2AgrOk -and $agrX86En.Passed -and $agrX86Dis.Passed
                $m2Pass = $m2Pass -and ($rX86En.ExitCode -eq 0) -and ($rX86Dis.ExitCode -eq 0) -and $valX86En.Passed -and $valX86Dis.Passed -and $agrX86En.Passed -and $agrX86Dis.Passed
                if ($rX86En.ExitCode -ne 0) { $m2Notes.Add("x86-enable exit=$($rX86En.ExitCode)"); if ($m2ExitCode -eq 0) { $m2ExitCode = $rX86En.ExitCode } }
                if ($rX86Dis.ExitCode -ne 0) { $m2Notes.Add("x86-disable exit=$($rX86Dis.ExitCode)"); if ($m2ExitCode -eq 0) { $m2ExitCode = $rX86Dis.ExitCode } }
                if (-not $valX86En.Passed -or -not $valX86Dis.Passed) { $m2Notes.Add('x86 schema validation failed') }
                if (-not $agrX86En.Passed -or -not $agrX86Dis.Passed) { $m2Notes.Add('x86 console/JSON agreement failed') }
            }

            Record-Scenario -Id 'S-M2' -CommandLine 'FwDiagnose.exe -enable/disable-shields-up:Private' -Status $(if ($m2Pass) { 'PASS' } else { 'FAIL' }) -ExitCode $m2ExitCode -StdoutPath $sm2DisOut -JsonPath $sm2DisJson -ValidationResult $(if ($m2ValOk) { 'PASS' } else { 'FAIL' }) -AgreementResult $(if ($m2AgrOk) { 'PASS' } else { 'FAIL' }) -Notes ($m2Notes -join '; ')
        }
        catch
        {
            Record-Scenario -Id 'S-M2' -CommandLine 'FwDiagnose.exe -enable/disable-shields-up:Private' -Status 'FAIL' -ExitCode 1 -StdoutPath $sm2DisOut -JsonPath $sm2DisJson -Notes $_.Exception.Message
        }
    }
    else
    {
        Record-Scenario -Id 'S-M2' -CommandLine 'FwDiagnose.exe -enable/disable-shields-up' -Status 'NOT RUN' -Notes 'A6 not granted'
    }

    if (-not $AllowA7)
    {
        Record-Scenario -Id 'S-EV1' -CommandLine 'FwDiagnose.exe -wfp-events -jsonl' -Status 'NOT RUN' -Notes 'A7 not granted'
        Record-Scenario -Id 'S-EV2' -CommandLine 'FwDiagnose.exe -tcpip-events -jsonl' -Status 'NOT RUN' -Notes 'A7 not granted'
        Record-Scenario -Id 'S-EV3' -CommandLine 'FwDiagnose.exe -wfp-events -tcpip-events -json' -Status 'NOT RUN' -Notes 'A7 not granted'
        Record-Scenario -Id 'S-EV4' -CommandLine 'FwDiagnose.exe -tcpip-events -jsonl' -Status 'NOT RUN' -Notes 'A7 not granted'
    }
}
finally
{
    # Guaranteed guest cleanup
    try
    {
        if ($shieldsBaseline)
        {
            $restoreShields = Restore-ShieldsUpBaseline -Baseline $shieldsBaseline
            $cleanupDetails['shieldsUpRestored'] = $restoreShields.Passed
            if (-not $restoreShields.Passed) { $cleanupPassed = $false }
        }
    }
    catch
    {
        $cleanupPassed = $false
        $cleanupDetails['shieldsUpError'] = "$_"
    }

    try
    {
        if ($createdWfpProviderKey)
        {
            $null = & $fixtureExe wfp -remove $createdWfpProviderKey
            $cleanupDetails['wfpRemoved'] = ($LASTEXITCODE -eq 0)
            if ($LASTEXITCODE -ne 0) { $cleanupPassed = $false }
        }
    }
    catch
    {
        $cleanupPassed = $false
        $cleanupDetails['wfpRemoveError'] = "$_"
    }

    try
    {
        if (Test-Path -LiteralPath $fixtureExe -PathType Leaf)
        {
            $null = & $fixtureExe rules -remove-group --run-guid $RunGuid
            $cleanupDetails['rulesRemoved'] = ($LASTEXITCODE -eq 0)
            if ($LASTEXITCODE -ne 0) { $cleanupPassed = $false }
        }
    }
    catch
    {
        $cleanupPassed = $false
        $cleanupDetails['rulesRemoveError'] = "$_"
    }

    try
    {
        if ($createdCurrentAc)
        {
            $null = & $fixtureExe appcontainer -delete $currentAcName
            $cleanupDetails['currentAcDeleted'] = ($LASTEXITCODE -eq 0)
            if ($LASTEXITCODE -ne 0) { $cleanupPassed = $false }
        }
    }
    catch
    {
        $cleanupPassed = $false
        $cleanupDetails['currentAcDeleteError'] = "$_"
    }

    try
    {
        if ($createdAc2User)
        {
            # Delete fwde2e-ac2 AppContainer as its owner before removing user & profile
            try
            {
                if ($attemptedSecondAc -and $ac2SecurePassword)
                {
                    $ac2DelOutPath = Join-Path $artifactDir 'fac-user2-delete.json'
                    $ac2DelDonePath = Join-Path $artifactDir 'fac-user2-delete.done'
                    $ac2DelRes = Invoke-GuestScheduledTaskAsUser `
                        -TaskName "FwdE2E-AC2-Del-$shortGuid" `
                        -UserName $ac2UserName `
                        -Password $ac2SecurePassword `
                        -AccountSid $fixturesManifest.ac2UserSid `
                        -FixtureExePath $fixtureExe `
                        -AppContainerArguments @('appcontainer', '-delete', $secondAcName, '--out', $ac2DelOutPath) `
                        -OutPath $ac2DelOutPath `
                        -DonePath $ac2DelDonePath
                    $ac2NotFound = ($ac2DelRes.ExitCode -eq -2147024894)
                    $cleanupDetails['ac2AppContainerDeleted'] = ($ac2DelRes.ExitCode -eq 0)
                    if ($ac2NotFound)
                    {
                        $cleanupDetails['ac2AppContainerNotFound'] = $true
                    }
                    if ($ac2DelRes.ExitCode -ne 0 -and -not ($ac2NotFound -and -not $createdSecondAc))
                    {
                        $cleanupPassed = $false
                        $cleanupDetails['ac2AppContainerDeleteExitCode'] = $ac2DelRes.ExitCode
                    }
                }
            }
            finally
            {
                if ($ac2SecurePassword)
                {
                    $ac2SecurePassword.Dispose()
                    $ac2SecurePassword = $null
                }
            }
            $ac2Sid = $fixturesManifest.ac2UserSid
            if ($ac2Sid)
            {
                Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $ac2Sid } | Remove-CimInstance -ErrorAction SilentlyContinue
            }
            Remove-LocalUser -Name $ac2UserName -ErrorAction SilentlyContinue
            $cleanupDetails['ac2UserRemoved'] = ($null -eq (Get-LocalUser -Name $ac2UserName -ErrorAction SilentlyContinue))
            if (-not $cleanupDetails['ac2UserRemoved']) { $cleanupPassed = $false }
        }
        elseif ($ac2SecurePassword)
        {
            $ac2SecurePassword.Dispose()
            $ac2SecurePassword = $null
        }
    }
    catch
    {
        $cleanupPassed = $false
        $cleanupDetails['ac2CleanupError'] = "$_"
    }

    try
    {
        if (Get-LocalUser -Name $deletedUserName -ErrorAction SilentlyContinue)
        {
            Remove-LocalUser -Name $deletedUserName
        }
    }
    catch
    {
        $cleanupPassed = $false
    }

    if ($beforeRuleKeys.Count -gt 0)
    {
        try
        {
            $null = Export-FirewallBaselineState -ExportPath $afterWfwPath
            $installedAppxPfns = @(
                Get-AppxPackage -AllUsers |
                    ForEach-Object { $_.PackageFamilyName } |
                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                    Select-Object -Unique
            )
            $cmp = Compare-FirewallBaselineState -BeforeKeys $beforeRuleKeys -TestGroup $testGroup -BeforeWfwPath $beforeWfwPath -AfterWfwPath $afterWfwPath -InstalledAppxFamilyNames $installedAppxPfns
            $cleanupDetails['baselineDiffPassed'] = $cmp.Passed
            $cleanupDetails['remainingTestRules'] = $cmp.RemainingTestRules
            $cleanupDetails['baselineRuleDiffs'] = @($cmp.RuleDiffs | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
            $cleanupDetails['inboxAppxAutoProvisionedDiffs'] = @($cmp.InboxAppxAutoProvisionedDiffs | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
            if (-not $cmp.Passed) { $cleanupPassed = $false }
        }
        catch
        {
            $cleanupPassed = $false
            $cleanupDetails['baselineDiffError'] = "$_"
        }
    }

    $cleanupDetails['passed'] = $cleanupPassed
    $cleanupDetails | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $artifactDir 'cleanup.json') -Encoding utf8NoBOM
    $null = Update-E2EResultsAndSummary -UpsertRecords @($results)
}

if (-not $scenarioPassed -or -not $cleanupPassed)
{
    exit 1
}
exit 0
