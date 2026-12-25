#Requires -Version 7.4

<#
.SYNOPSIS
Non-mutating host self-test for the FwDiagnose E2E harness, fixture helper CLI validation, prompt controller, and agreement checks.

.DESCRIPTION
Purpose:
    Standalone black-box self-test runner (not intended to be dot-sourced) validating the Batch 9A E2E harness
    on a development machine without mutating Windows Firewall, WFP, AppContainer, or local-user state.
    Exercises:
      (a) Test-E2EHarnessNoForbiddenFlags passes on tests\e2e and detects a dynamically injected forbidden flag in a temp file.
      (b) New-FwRuleAtSchemaVersion.exe rules -remove-group rejects empty/malformed --run-guid values, returns zero
          matches on an unrelated unused GUID with --dry-run, run-with-ctrl cleanly stops benign child
          processes under ctrl-break and wm-close with --ready-file / --ready-marker / --exit-code-file, and
          run-as-user rejects missing/empty --user and missing --/-- child command without prompting.
      (c) Resolve-PromptIdentityMatch & Invoke-PromptController match the last identity line immediately preceding
          a prompt (unaffected by prior rules earlier in stdout), succeed on allowlisted prompts + keepRuleId, and
          fail closed (answering 'n' / closing stdin, never sending 'a' or 's') on unexpected identity prompts,
          unexpected numeric keep prompts, and EOF.
      (d) Compare-ConsoleJson passes on matching synthetic console+JSON fixtures and fails on mismatched counts.
      (e) Get-Help parses the top banner (Purpose, Preconditions, Post-conditions) of every E2E .ps1/.psm1 file.
      (f) pwsh -NoProfile -File parameter-binding checks against FwDiagnoseE2E.Guest.ps1 with
          -EventArgumentsBase64, -EventArgumentsJson, and switch parameters pass binding and fail on the
          REFUSED: Guest computer isolation guard.
      (g) Test-IsInboxAppxAutoProvisionedDiff and Compare-FirewallBaselineState accept => installed-PFN inbox
          Appx auto-provisioned rules while rejecting <= deletions, FwDiagnoseE2E/FwdE2E names, and uninstalled PFN rules.
      (h) New-E2EManifestApprovals populates A2..A8 while preserving user-supplied dates, and Invoke-FwDiagnoseE2E.ps1
          passes static AST checks for compressed coreFlagsJson, AllowA7 Core forwarding, approvals,
          guestCoreArgList, and DadTransmits restore.
      (i) Merge-E2EResultsAndSummary orders F-AC before S-R1/S-M1 and S-EV1..S-EV4 after S-M2 while preserving
          NOT RUN rows and regenerating summary.md including cleanup.json status.
      (j) FwDiagnoseE2E.Guest.ps1 scopes temporary ACL grants via Grant-AccountModifyAcl (-AccountSid) with no
          S-1-5-32-545 grant, and includes F-AC and S-EV1..S-EV4 NOT RUN paths.

Preconditions:
    - PowerShell 7.4 or later on Windows.
    - Built New-FwRuleAtSchemaVersion.exe exists at -FixtureExe (default: <repo>\x64\Debug\New-FwRuleAtSchemaVersion.exe).
    - Sibling module FwDiagnoseE2E.Fixtures.psm1 and scripts exist in $PSScriptRoot.
    - No elevation or Hyper-V VM required.

Post-conditions:
    - Prints one PASS or FAIL line per test case and exits 0 when all pass, or 1 if any fail.
    - Creates and removes its own temporary directory under [IO.Path]::GetTempPath() in a finally block.
    - Leaves zero firewall, WFP, AppContainer, or background-process side effects on the host.
#>
[CmdletBinding()]
param(
    [string]$FixtureExe = (Join-Path $PSScriptRoot '..\..\..\x64\Debug\New-FwRuleAtSchemaVersion.exe')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'FwDiagnoseE2E.Fixtures.psm1'
Import-Module -Name $modulePath -Force

$script:failures = 0
function Assert-Case
{
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [bool]$Condition,
        [string]$Detail = ''
    )

    if ($Condition)
    {
        Write-Host "PASS $Name"
    }
    else
    {
        $script:failures++
        Write-Host "FAIL $Name $Detail"
    }
}

$tempDir = Join-Path ([IO.Path]::GetTempPath()) "fwd-e2e-selftest-$PID"
$null = New-Item -ItemType Directory -Path $tempDir -Force

try
{
    # (a) Forbidden callout flag static guard (positive + negative)
    $scanClean = Test-E2EHarnessNoForbiddenFlags -E2eRoot $PSScriptRoot
    Assert-Case -Name 'guard-no-forbidden-flags-on-e2e-dir' -Condition $scanClean.Passed -Detail ($scanClean.Hits | ConvertTo-Json -Compress)

    $negDir = Join-Path $tempDir 'neg-guard'
    $null = New-Item -ItemType Directory -Path $negDir -Force
    $badFlag1 = '-remove-' + 'callouts'
    $badFlag2 = '-signal-restore-' + 'callouts'
    "Write-Host '$badFlag1'" | Set-Content -LiteralPath (Join-Path $negDir 'bad1.ps1') -Encoding utf8NoBOM
    "Write-Host '$badFlag2'" | Set-Content -LiteralPath (Join-Path $negDir 'bad2.ps1') -Encoding utf8NoBOM
    $scanDirty = Test-E2EHarnessNoForbiddenFlags -E2eRoot $negDir
    Assert-Case -Name 'guard-detects-forbidden-flags-in-temp' -Condition ((-not $scanDirty.Passed) -and ($scanDirty.Hits.Count -eq 2)) -Detail "hits=$($scanDirty.Hits.Count)"

    # (b) New-FwRuleAtSchemaVersion.exe CLI validation (read-only / invalid input tests)
    $resolvedExe = (Resolve-Path -LiteralPath $FixtureExe).Path
    foreach ($badGuid in @('', 'not-a-guid', '12345678-1234-1234-1234-12345678901z', '../bad'))
    {
        $out = & $resolvedExe rules -remove-group --run-guid $badGuid 2>&1
        Assert-Case -Name "fixture-rejects-bad-guid-[$badGuid]" -Condition ($LASTEXITCODE -ne 0) -Detail "exit=$LASTEXITCODE out=$($out -join ' ')"
    }

    $unusedGuid = ([guid]::NewGuid()).ToString('D')
    $dryRunOut = & $resolvedExe rules -remove-group --run-guid $unusedGuid --dry-run 2>&1
    $dryRunExit = $LASTEXITCODE
    $dryRunObj = $null
    if ($dryRunExit -eq 0)
    {
        $dryRunObj = ($dryRunOut -join "`n") | ConvertFrom-Json
    }
    Assert-Case -Name 'fixture-remove-group-dry-run-unused-guid' -Condition ($dryRunExit -eq 0 -and $null -ne $dryRunObj -and $dryRunObj.dryRun -eq $true -and $dryRunObj.matchedCount -eq 0 -and @($dryRunObj.matchedRuleIds).Count -eq 0 -and $dryRunObj.group -eq "FwDiagnoseE2E-$unusedGuid") -Detail "exit=$dryRunExit"

    # Second distinct unused --run-guid negative check (unrelated GUID never matches)
    $unrelatedGuid = ([guid]::NewGuid()).ToString('D')
    $dryRunUnrelatedOut = & $resolvedExe rules -remove-group --run-guid $unrelatedGuid --dry-run 2>&1
    $dryRunUnrelatedExit = $LASTEXITCODE
    $dryRunUnrelatedObj = if ($dryRunUnrelatedExit -eq 0) { ($dryRunUnrelatedOut -join "`n") | ConvertFrom-Json } else { $null }
    Assert-Case -Name 'fixture-remove-group-dry-run-unrelated-guid-zero-matches' -Condition ($dryRunUnrelatedExit -eq 0 -and $null -ne $dryRunUnrelatedObj -and $dryRunUnrelatedObj.matchedCount -eq 0 -and $dryRunUnrelatedObj.runGuid -eq $unrelatedGuid) -Detail "exit=$dryRunUnrelatedExit"

    # Benign run-with-ctrl test with ctrl-break
    $ctrlOut = Join-Path $tempDir 'ctrl-child.stdout.txt'
    $null = & $resolvedExe run-with-ctrl --signal ctrl-break --ready-token 'CHILD_READY' --post-ready-delay-ms 200 --stdout $ctrlOut --timeout-ms 10000 -- pwsh -NoProfile -Command "Write-Host 'CHILD_READY'; [Console]::Out.Flush(); Start-Sleep -Seconds 20"
    $ctrlText = if (Test-Path -LiteralPath $ctrlOut) { Get-Content -LiteralPath $ctrlOut -Raw } else { '' }
    Assert-Case -Name 'fixture-run-with-ctrl-break' -Condition ($ctrlText -match 'CHILD_READY') -Detail "exit=$LASTEXITCODE"

    # Benign run-with-ctrl test with --ready-file, --ready-marker, --exit-code-file, and wm-close (no stdout pipe redirection)
    $wmChildScript = Join-Path $tempDir 'wm-child.ps1'
    @'
param([string]$StreamPath)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Threading;
public static class WmCloseHelper {
    public delegate bool HandlerRoutine(uint ctrlType);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetConsoleCtrlHandler(HandlerRoutine handler, bool add);
    private static readonly ManualResetEventSlim StopEvent = new ManualResetEventSlim(false);
    private static readonly HandlerRoutine Handler = OnCtrl;
    private static bool OnCtrl(uint ctrlType) {
        if (ctrlType == 2) {
            StopEvent.Set();
            Thread.Sleep(4500);
            return true;
        }
        return false;
    }
    public static void Register() { SetConsoleCtrlHandler(Handler, true); }
    public static bool WaitForClose(int timeoutMs) { return StopEvent.Wait(timeoutMs); }
}
"@
[WmCloseHelper]::Register()
'{"recordType":"capture_started"}' | Set-Content -LiteralPath $StreamPath -Encoding utf8NoBOM
Write-Host 'WM_CONSOLE_LINE'
if ([WmCloseHelper]::WaitForClose(20000)) { [Environment]::Exit(0) }
[Environment]::Exit(1)
'@ | Set-Content -LiteralPath $wmChildScript -Encoding utf8NoBOM
    $wmStreamFile = Join-Path $tempDir 'wm-stream.jsonl'
    $wmReadyMarker = Join-Path $tempDir 'wm.ready'
    $wmExitCodeFile = Join-Path $tempDir 'wm.exitcode'
    $wmStdout = Join-Path $tempDir 'wm.stdout.txt'
    $null = & $resolvedExe run-with-ctrl --signal wm-close --ready-file $wmStreamFile --ready-marker $wmReadyMarker --ready-settle-ms 200 --post-ready-delay-ms 200 --exit-code-file $wmExitCodeFile --stdout $wmStdout --timeout-ms 10000 --exit-timeout-ms 5000 -- pwsh -NoProfile -File $wmChildScript $wmStreamFile
    $wmRunExit = $LASTEXITCODE
    $wmExitText = if (Test-Path -LiteralPath $wmExitCodeFile) { (Get-Content -LiteralPath $wmExitCodeFile -Raw).Trim() } else { '' }
    $wmExitZero = ($wmExitText -match '^-?\d+$') -and ([int](Get-Content -LiteralPath $wmExitCodeFile -Raw).Trim() -eq 0)
    $wmStdoutText = if (Test-Path -LiteralPath $wmStdout) { Get-Content -LiteralPath $wmStdout -Raw } else { '' }
    Assert-Case -Name 'fixture-run-with-ctrl-wm-close-ready-file' -Condition ((Test-Path -LiteralPath $wmReadyMarker) -and ($wmRunExit -eq 0) -and $wmExitZero -and ($wmStdoutText -match 'WM_CONSOLE_LINE')) -Detail "runExit=$wmRunExit marker=$(Test-Path $wmReadyMarker) exitFile=$wmExitText"

    # run-as-user CLI validation (must reject missing/empty --user and missing -- without blocking on stdin)
    $runAsMissingUserOut = & $resolvedExe run-as-user -- pwsh -NoProfile -Command 'exit 0' 2>&1
    Assert-Case -Name 'fixture-run-as-user-rejects-missing-user' -Condition ($LASTEXITCODE -ne 0) -Detail "exit=$LASTEXITCODE out=$($runAsMissingUserOut -join ' ')"

    $runAsEmptyUserOut = & $resolvedExe run-as-user --user '' -- pwsh -NoProfile -Command 'exit 0' 2>&1
    Assert-Case -Name 'fixture-run-as-user-rejects-empty-user' -Condition ($LASTEXITCODE -ne 0) -Detail "exit=$LASTEXITCODE out=$($runAsEmptyUserOut -join ' ')"

    $runAsMissingSepOut = & $resolvedExe run-as-user --user 'nonexistent-user' 2>&1
    Assert-Case -Name 'fixture-run-as-user-rejects-missing-separator' -Condition ($LASTEXITCODE -ne 0) -Detail "exit=$LASTEXITCODE out=$($runAsMissingSepOut -join ' ')"

    $runAsMissingCmdOut = & $resolvedExe run-as-user --user 'nonexistent-user' -- 2>&1
    Assert-Case -Name 'fixture-run-as-user-rejects-missing-child-cmd' -Condition ($LASTEXITCODE -ne 0) -Detail "exit=$LASTEXITCODE out=$($runAsMissingCmdOut -join ' ')"

    # (c) Invoke-PromptController tests against synthetic mock child processes
    $mockScriptAllow = Join-Path $tempDir 'mock-allow.ps1'
    @'
[Console]::Out.WriteLine('     Application-exe:  "C:\missing.exe"  [Rule Name:  TestRule-Delete]')
[Console]::Out.Write('              Delete this rule (y/n/s/a)? ')
[Console]::Out.Flush()
$a1 = [Console]::In.ReadLine()
[Console]::Out.WriteLine("ANSWER1=$a1")
[Console]::Out.WriteLine('     2 duplicates of this rule [Rule Name:  DupSet-A]')
[Console]::Out.Write('              Delete all duplicates of this rule (y/n/s/a)? ')
[Console]::Out.Flush()
$a2 = [Console]::In.ReadLine()
[Console]::Out.WriteLine("ANSWER2=$a2")
[Console]::Out.WriteLine('     Duplicate rules have different names. Please choose which to keep:')
[Console]::Out.WriteLine('       1. DupSet-A [rule id: id-dup-1]')
[Console]::Out.WriteLine('       2. DupSet-B [rule id: id-dup-2]')
[Console]::Out.Write('       Enter the number of the rule to keep: ')
[Console]::Out.Flush()
$a3 = [Console]::In.ReadLine()
[Console]::Out.WriteLine("KEEP=$a3")
'@ | Set-Content -LiteralPath $mockScriptAllow -Encoding utf8NoBOM

    $allowlist = @(
        @{ name = 'TestRule-Delete'; decision = 'y' },
        @{ name = 'DupSet-A'; decision = 'y'; keepRuleId = 'id-dup-2' }
    )
    $resAllow = Invoke-PromptController -ExecutablePath 'pwsh' -Arguments @('-NoProfile', '-File', $mockScriptAllow) -Allowlist $allowlist -TimeoutSeconds 10
    $hasNoAS = @($resAllow.Decisions | Where-Object { $_.Answer -in @('a', 's') }).Count -eq 0
    Assert-Case -Name 'prompt-controller-allowlisted-and-keep-choice' -Condition ($resAllow.Passed -and $hasNoAS -and $resAllow.Stdout.Contains('ANSWER1=y') -and $resAllow.Stdout.Contains('KEEP=2')) -Detail "passed=$($resAllow.Passed) stdout=$($resAllow.Stdout)"

    # Unexpected identity prompt must fail closed with 'n' and close stdin
    $mockUnexpected = Join-Path $tempDir 'mock-unexpected.ps1'
    @'
[Console]::Out.WriteLine('     Application-exe:  "C:\other.exe"  [Rule Name:  UnrelatedProductionRule]')
[Console]::Out.Write('              Delete this rule (y/n/s/a)? ')
[Console]::Out.Flush()
$a1 = [Console]::In.ReadLine()
$eof = [Console]::In.ReadLine()
[Console]::Out.WriteLine("ANSWER1=$a1 EOF_NULL=$($null -eq $eof)")
'@ | Set-Content -LiteralPath $mockUnexpected -Encoding utf8NoBOM
    $resUnexp = Invoke-PromptController -ExecutablePath 'pwsh' -Arguments @('-NoProfile', '-File', $mockUnexpected) -Allowlist $allowlist -TimeoutSeconds 10
    Assert-Case -Name 'prompt-controller-fails-closed-unexpected-identity' -Condition ((-not $resUnexp.Passed) -and $resUnexp.UnexpectedPrompts.Count -eq 1 -and $resUnexp.Stdout.Contains('ANSWER1=n') -and $resUnexp.Stdout.Contains('EOF_NULL=True')) -Detail "passed=$($resUnexp.Passed)"

    # Unexpected numeric keep prompt (missing keepRuleId match) must close stdin without choosing
    $mockBadKeep = Join-Path $tempDir 'mock-bad-keep.ps1'
    @'
[Console]::Out.WriteLine('     2 duplicates of this rule [Rule Name:  DupSet-A]')
[Console]::Out.Write('              Delete all duplicates of this rule (y/n/s/a)? ')
[Console]::Out.Flush()
$a1 = [Console]::In.ReadLine()
[Console]::Out.WriteLine('     Duplicate rules have different names. Please choose which to keep:')
[Console]::Out.WriteLine('       1. DupSet-A [rule id: unknown-1]')
[Console]::Out.WriteLine('       2. DupSet-B [rule id: unknown-2]')
[Console]::Out.Write('       Enter the number of the rule to keep: ')
[Console]::Out.Flush()
$a2 = [Console]::In.ReadLine()
[Console]::Out.WriteLine("KEEP_IS_NULL=$($null -eq $a2)")
'@ | Set-Content -LiteralPath $mockBadKeep -Encoding utf8NoBOM
    $resBadKeep = Invoke-PromptController -ExecutablePath 'pwsh' -Arguments @('-NoProfile', '-File', $mockBadKeep) -Allowlist $allowlist -TimeoutSeconds 10
    Assert-Case -Name 'prompt-controller-fails-closed-unexpected-keep-choice' -Condition ((-not $resBadKeep.Passed) -and $resBadKeep.Stdout.Contains('KEEP_IS_NULL=True')) -Detail "passed=$($resBadKeep.Passed)"

    # Multi-rule context: prior allowlisted rule earlier in stdout must NOT hijack a later prompt's identity
    $multiAllowlist = @(
        @{ name = 'PriorAllowed'; decision = 'y' },
        @{ name = 'LaterAllowed'; decision = 'n' },
        @{ ruleId = 'id-later-unnamed'; decision = 'y' }
    )
    $ctxHijack = @"
     Application-exe:  'C:\prior.exe'  [Rule Name:  PriorAllowed]
     Package-Family-Name:  'Contoso.App_1234567890abc'  [Rule Name:  PriorAllowed]
     Application-exe:  'C:\later.exe'  [Rule Name:  UnexpectedLater]
              Delete this rule (y/n/s/a)? 
"@
    $matchHijack = Resolve-PromptIdentityMatch -ContextText $ctxHijack -Entries $multiAllowlist
    $hijackDetail = if ($null -ne $matchHijack) { "matched=$($matchHijack['name'])" } else { 'matched=<null>' }
    Assert-Case -Name 'prompt-identity-last-match-blocks-prior-rule-hijack' -Condition ($null -eq $matchHijack) -Detail $hijackDetail

    $ctxLaterRuleId = @"
     Application-exe:  'C:\prior.exe'  [Rule Name:  PriorAllowed]
     Unresolved SID:  'S-1-5-21-1-2-3'  (0x80070534)  [(no Rule Name) RuleId:  id-later-unnamed]
              Delete this rule (y/n/s/a)? 
"@
    $matchUnnamed = Resolve-PromptIdentityMatch -ContextText $ctxLaterRuleId -Entries $multiAllowlist
    $unnamedDetail = if ($null -ne $matchUnnamed) { "matched=$($matchUnnamed['ruleId'])" } else { 'matched=<null>' }
    Assert-Case -Name 'prompt-identity-last-match-selects-later-ruleid' -Condition ($null -ne $matchUnnamed -and $matchUnnamed.ruleId -eq 'id-later-unnamed') -Detail $unnamedDetail

    $mockMultiRule = Join-Path $tempDir 'mock-multi-rule.ps1'
    @'
[Console]::Out.WriteLine("     Application-exe:  'C:\prior.exe'  [Rule Name:  TestRule-Delete]")
[Console]::Out.WriteLine("     Application-exe:  'C:\other.exe'  [Rule Name:  UnexpectedLaterRule]")
[Console]::Out.Write('              Delete this rule (y/n/s/a)? ')
[Console]::Out.Flush()
$a1 = [Console]::In.ReadLine()
$eof = [Console]::In.ReadLine()
[Console]::Out.WriteLine("ANSWER1=$a1 EOF_NULL=$($null -eq $eof)")
'@ | Set-Content -LiteralPath $mockMultiRule -Encoding utf8NoBOM
    $resMultiRule = Invoke-PromptController -ExecutablePath 'pwsh' -Arguments @('-NoProfile', '-File', $mockMultiRule) -Allowlist $allowlist -TimeoutSeconds 10
    Assert-Case -Name 'prompt-controller-multi-rule-prior-allow-does-not-hijack' -Condition ((-not $resMultiRule.Passed) -and $resMultiRule.UnexpectedPrompts.Count -eq 1 -and $resMultiRule.Stdout.Contains('ANSWER1=n') -and $resMultiRule.Stdout.Contains('EOF_NULL=True')) -Detail "passed=$($resMultiRule.Passed)"

    # Premature EOF stops cleanly
    $mockEof = Join-Path $tempDir 'mock-eof.ps1'
    @'
[Console]::Out.WriteLine('Done with zero prompts.')
'@ | Set-Content -LiteralPath $mockEof -Encoding utf8NoBOM
    $resEof = Invoke-PromptController -ExecutablePath 'pwsh' -Arguments @('-NoProfile', '-File', $mockEof) -Allowlist $allowlist -TimeoutSeconds 10
    Assert-Case -Name 'prompt-controller-clean-eof' -Condition ($resEof.Passed -and $resEof.ExitCode -eq 0)

    # (d) Compare-ConsoleJson positive & negative checks
    $sampleConsole = @"
**************************************************************************************
                       Analyzing the Local Firewall Policy Store
**************************************************************************************
  * Summary of status analysis of firewall rules:
   - count of rules with no errors: 10 (out of a total of 11 rules)
  * Summary of application analysis of firewall rules:
   - count of rules with an application exe: 3
   - count of rules with an application exe referencing non-existing file: 1
  * Summary of app-package analysis of firewall rules:
   - count of rules with a package ID: 1
   - count of rules with a package ID referencing a non-existing package: 1
   - count of rules with a package family name: 2
   - count of rules with a package family name not matching an installed package: 1
     - of which have the shape of a package family name (can be offered by -clean-rules): 1
   - count of rules matching a registered AppContainer (not in PackageManager): 0
   - count of rules with a package ID and no package family name: 1
   - count of rules with no package ID or package family name but a package-like name: 0
  * Summary of user analysis of firewall rules:
   - count of rules: 11

  * Summary of duplicate analysis of firewall rules:
   - count of sets of duplicate rules: 1
   - count of rules in sets of duplicate rules: 2

Private profile only inbound allow rules: 1
"@

    $sampleReport = [pscustomobject]@{
        run     = [pscustomobject]@{ verbose = $false }
        results = @(
            [pscustomobject]@{
                command = 'analyze_rules'
                data    = [pscustomobject]@{
                    stores = @(
                        [pscustomobject]@{
                            store                    = 'local'
                            displayName              = 'Local'
                            status                   = 'completed'
                            ruleDetails              = [pscustomobject]@{ totalRuleCount = 11; errorRuleCount = 1 }
                            applicationAnalysis      = [pscustomobject]@{ status = 'completed'; applicationRuleCount = 3; missingApplicationRuleCount = 1; serviceProfileVariableRuleCount = 0; uncheckedApplicationRuleCount = 0 }
                            packageAnalysis          = [pscustomobject]@{ status = 'completed'; packageIdRuleCount = 1; missingPackageIdRuleCount = 1; packageFamilyNameRuleCount = 2; missingPackageFamilyNameRuleCount = 1; missingPackageFamilyNameShapeRuleCount = 1; matchedAppContainerRuleCount = 0 }
                            packageReferenceAnalysis = [pscustomobject]@{
                                categories = @(
                                    [pscustomobject]@{ category = 'package_id_without_family_name'; count = 1 },
                                    [pscustomobject]@{ category = 'package_like_name'; count = 0 }
                                )
                            }
                            userAnalysis             = [pscustomobject]@{ ruleCount = 11 }
                            duplicateAnalysis        = [pscustomobject]@{ duplicateSetCount = 1; duplicateRuleCount = 2 }
                            inboundRuleAnalysis      = [pscustomobject]@{
                                groups = @(
                                    [pscustomobject]@{ classification = 'private_only'; ruleCount = 1 }
                                )
                            }
                        }
                    )
                }
            }
        )
    }

    $cmpOk = Compare-ConsoleJson -ConsoleText $sampleConsole -ReportJson $sampleReport -Command 'analyze_rules'
    Assert-Case -Name 'compare-console-json-matches' -Condition $cmpOk.Passed -Detail ($cmpOk.Mismatches -join '; ')

    $sampleReport.results[0].data.stores[0].applicationAnalysis.missingApplicationRuleCount = 99
    $cmpFail = Compare-ConsoleJson -ConsoleText $sampleConsole -ReportJson $sampleReport -Command 'analyze_rules'
    Assert-Case -Name 'compare-console-json-catches-mismatch' -Condition ((-not $cmpFail.Passed) -and ($cmpFail.Mismatches.Count -ge 1)) -Detail ($cmpFail.Mismatches -join '; ')

    # (e) Get-Help & AST help-banner validation for all .ps1 and .psm1 files
    foreach ($psFile in @(
        (Join-Path $PSScriptRoot 'Invoke-FwDiagnoseE2E.ps1'),
        (Join-Path $PSScriptRoot 'FwDiagnoseE2E.Guest.ps1'),
        (Join-Path $PSScriptRoot 'Test-E2EHarnessSelfTest.ps1'),
        (Join-Path $PSScriptRoot 'FwDiagnoseE2E.Fixtures.psm1')
    ))
    {
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($psFile, [ref]$tokens, [ref]$parseErrors)
        $helpContent = $ast.GetHelpContent()
        $descText = if ($helpContent) { $helpContent.Description } else { '' }
        $okAst = ($parseErrors.Count -eq 0) -and
                 ($null -ne $helpContent) -and
                 (-not [string]::IsNullOrWhiteSpace($helpContent.Synopsis)) -and
                 ($descText -match 'Purpose:') -and
                 ($descText -match 'Preconditions:') -and
                 ($descText -match 'Post-conditions:')

        $okGetHelp = $true
        if ($psFile.EndsWith('.ps1'))
        {
            $help = Get-Help $psFile -ErrorAction Stop
            $ghDesc = ($help.description | ForEach-Object { $_.Text }) -join "`n"
            $okGetHelp = (-not [string]::IsNullOrWhiteSpace($help.Synopsis)) -and ($ghDesc -match 'Purpose:')
        }
        else
        {
            # Ensure module banner did not attach to the first exported function
            $fnHelp = Get-Help Test-E2EHarnessNoForbiddenFlags -ErrorAction Stop
            $fnDesc = ''
            if ($null -ne $fnHelp.PSObject.Properties['description'] -and $null -ne $fnHelp.description)
            {
                $fnDesc = ($fnHelp.description | ForEach-Object { if ($null -ne $_.PSObject.Properties['Text']) { $_.Text } else { "$_" } }) -join "`n"
            }
            $okGetHelp = ($fnHelp.Synopsis -notmatch 'Shared fixture builders') -and ($fnDesc -notmatch 'Purpose:')
        }
        Assert-Case -Name "get-help-banner-$(Split-Path -Leaf $psFile)" -Condition ($okAst -and $okGetHelp) -Detail "ast=$okAst getHelp=$okGetHelp"
    }

    # (f) pwsh -NoProfile -File parameter-binding checks for FwDiagnoseE2E.Guest.ps1
    $guestScript = Join-Path $PSScriptRoot 'FwDiagnoseE2E.Guest.ps1'
    $guestBindGuid = ([guid]::NewGuid()).ToString('D')
    $evArgsExpected = @('-wfp-events', '-tcpip-events', '-json', 'C:\fwd-e2e\artifacts\out file.json')
    $evArgsJson = ConvertTo-Json -InputObject @($evArgsExpected) -Compress
    $evArgsB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($evArgsJson))

    $guestBindArgList = @(
        '-NoProfile', '-File', $guestScript,
        '-RunGuid', $guestBindGuid,
        '-ApprovedVmName', '__SELFTEST_NONMATCHING_VM__',
        '-Mode', 'StartEventCapture',
        '-EventArgumentsBase64', $evArgsB64,
        '-AllowA3', '-AllowA4', '-AllowA5', '-AllowA6', '-AllowA7', '-EventIsJsonLines'
    )
    $guestBindOut = (& pwsh @guestBindArgList 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $guestBindExit = $LASTEXITCODE
    $guestBindOk = ($guestBindExit -ne 0) -and ($guestBindOut -match 'REFUSED: Guest computer') -and ($guestBindOut -notmatch 'ParameterBindingException')
    Assert-Case -Name 'guest-pwsh-file-parameter-binding' -Condition $guestBindOk -Detail "exit=$guestBindExit out=$guestBindOut"

    # Also verify -EventArgumentsJson binding and Base64 UTF-8 JSON roundtrip decoding
    $guestBindJsonArgList = @(
        '-NoProfile', '-File', $guestScript,
        '-RunGuid', $guestBindGuid,
        '-ApprovedVmName', '__SELFTEST_NONMATCHING_VM__',
        '-Mode', 'FinishEventCapture',
        '-EventArgumentsJson', '["-wfp-events","-jsonl","out.jsonl"]',
        '-AllowA7', '-EventIsJsonLines'
    )
    $guestBindJsonOut = (& pwsh @guestBindJsonArgList 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $guestBindJsonExit = $LASTEXITCODE
    $decodedJsonText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($evArgsB64))
    $decodedArgs = @($decodedJsonText | ConvertFrom-Json | ForEach-Object { [string]$_ })
    $roundtripOk = ($decodedArgs.Count -eq $evArgsExpected.Count) -and (($decodedArgs -join '|') -ceq ($evArgsExpected -join '|'))
    $guestBindJsonOk = ($guestBindJsonExit -ne 0) -and ($guestBindJsonOut -match 'REFUSED: Guest computer') -and ($guestBindJsonOut -notmatch 'ParameterBindingException') -and $roundtripOk
    Assert-Case -Name 'guest-pwsh-file-event-args-base64-roundtrip' -Condition $guestBindJsonOk -Detail "exit=$guestBindJsonExit roundtrip=$roundtripOk out=$guestBindJsonOut"

    # (g) Test-IsInboxAppxAutoProvisionedDiff & Compare-FirewallBaselineState unit tests
    $installedPfns = @('Clipchamp.Clipchamp_yxz26nhyzhsrt', 'Microsoft.WindowsStore_8wekyb3d8bbwe')
    $validAppxRule = 'Clipchamp.Clipchamp_yxz26nhyzhsrtS-1-5-21-100-200-300-1001-Out-Allow-AllCapabilities|Clipchamp|@{Clipchamp}|True|Outbound|Allow|Domain, Private, Public'
    $validAppxInServerRule = 'Microsoft.WindowsStore_8wekyb3d8bbweS-1-5-21-100-200-300-1001-In-Allow-ServerCapability'
    $uninstalledAppxRule = 'Contoso.NotInstalled_1234567890abcS-1-5-21-100-200-300-1001-Out-Allow-AllCapabilities'
    $testPrefixRule = 'FwdE2E.FakePkg_1234567890abcS-1-5-21-100-200-300-1001-Out-Allow-AllCapabilities'
    $testPrefixInstalled = @($installedPfns + 'FwdE2E.FakePkg_1234567890abc')

    Assert-Case -Name 'appx-diff-accepts-installed-right-arrow' -Condition (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator '=>' -RuleKeyOrName $validAppxRule -InstalledAppxFamilyNames $installedPfns)
    Assert-Case -Name 'appx-diff-accepts-server-capability' -Condition (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator '=>' -RuleKeyOrName $validAppxInServerRule -InstalledAppxFamilyNames $installedPfns)
    Assert-Case -Name 'appx-diff-rejects-left-arrow-deletion' -Condition (-not (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator '<=' -RuleKeyOrName $validAppxRule -InstalledAppxFamilyNames $installedPfns))
    Assert-Case -Name 'appx-diff-rejects-fwde2e-name' -Condition (-not (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator '=>' -RuleKeyOrName $testPrefixRule -InstalledAppxFamilyNames $testPrefixInstalled))
    Assert-Case -Name 'appx-diff-rejects-uninstalled-pfn' -Condition (-not (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator '=>' -RuleKeyOrName $uninstalledAppxRule -InstalledAppxFamilyNames $installedPfns))

    $dummyWfw = Join-Path $tempDir 'dummy.wfw'
    'wfw' | Set-Content -LiteralPath $dummyWfw -Encoding ascii
    $beforeKeys = @('BaseRule1|Base Rule 1||True|Inbound|Allow|Private')
    $afterKeysOnlyInbox = @($beforeKeys + $validAppxRule)
    $cmpInboxOk = Compare-FirewallBaselineState -BeforeKeys $beforeKeys -AfterKeys $afterKeysOnlyInbox -RemainingTestRuleCount 0 -TestGroup 'FwDiagnoseE2E-test' -BeforeWfwPath $dummyWfw -AfterWfwPath $dummyWfw -InstalledAppxFamilyNames $installedPfns
    Assert-Case -Name 'baseline-compare-passes-on-installed-inbox-appx-addition' -Condition ($cmpInboxOk.Passed -and $cmpInboxOk.RuleDiffs.Count -eq 0 -and $cmpInboxOk.InboxAppxAutoProvisionedDiffs.Count -eq 1) -Detail "passed=$($cmpInboxOk.Passed) unexpected=$($cmpInboxOk.RuleDiffs.Count) inbox=$($cmpInboxOk.InboxAppxAutoProvisionedDiffs.Count)"

    $cmpDelFail = Compare-FirewallBaselineState -BeforeKeys @($beforeKeys + $validAppxRule) -AfterKeys $beforeKeys -RemainingTestRuleCount 0 -TestGroup 'FwDiagnoseE2E-test' -BeforeWfwPath $dummyWfw -AfterWfwPath $dummyWfw -InstalledAppxFamilyNames $installedPfns
    Assert-Case -Name 'baseline-compare-rejects-inbox-appx-deletion' -Condition ((-not $cmpDelFail.Passed) -and $cmpDelFail.RuleDiffs.Count -eq 1 -and $cmpDelFail.InboxAppxAutoProvisionedDiffs.Count -eq 0)

    $cmpUninstFail = Compare-FirewallBaselineState -BeforeKeys $beforeKeys -AfterKeys @($beforeKeys + $uninstalledAppxRule) -RemainingTestRuleCount 0 -TestGroup 'FwDiagnoseE2E-test' -BeforeWfwPath $dummyWfw -AfterWfwPath $dummyWfw -InstalledAppxFamilyNames $installedPfns
    Assert-Case -Name 'baseline-compare-rejects-uninstalled-pfn-addition' -Condition ((-not $cmpUninstFail.Passed) -and $cmpUninstFail.RuleDiffs.Count -eq 1 -and $cmpUninstFail.InboxAppxAutoProvisionedDiffs.Count -eq 0)

    $cmpFwdFail = Compare-FirewallBaselineState -BeforeKeys $beforeKeys -AfterKeys @($beforeKeys + $testPrefixRule) -RemainingTestRuleCount 0 -TestGroup 'FwDiagnoseE2E-test' -BeforeWfwPath $dummyWfw -AfterWfwPath $dummyWfw -InstalledAppxFamilyNames $testPrefixInstalled
    Assert-Case -Name 'baseline-compare-rejects-fwde2e-addition' -Condition ((-not $cmpFwdFail.Passed) -and $cmpFwdFail.RuleDiffs.Count -eq 1 -and $cmpFwdFail.InboxAppxAutoProvisionedDiffs.Count -eq 0)

    # (h) New-E2EManifestApprovals & Invoke-FwDiagnoseE2E.ps1 static AST check
    $customDate = '2026-12-20T12:00:00Z'
    $appManifest = New-E2EManifestApprovals -Approvals @{ A3 = @{ approved = $false; date = $customDate }; Custom = 'keep' } -SwitchStates @{
        A2 = $true; A3 = $true; A4 = $false; A5 = $true; A6 = $false; A7 = $true; A8 = $false
    }
    $appOk = ($appManifest['Custom'] -eq 'keep') -and
             ($appManifest['A2'].approved -eq $true) -and
             ($appManifest['A3'].approved -eq $true) -and ($appManifest['A3'].date -eq $customDate) -and
             ($appManifest['A4'].approved -eq $false) -and
             ($appManifest['A7'].approved -eq $true) -and
             ($appManifest['A8'].approved -eq $false) -and
             ($appManifest['A2'].date -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
    Assert-Case -Name 'manifest-approvals-populates-a2-to-a8-preserving-dates' -Condition $appOk

    $invokeScriptPath = Join-Path $PSScriptRoot 'Invoke-FwDiagnoseE2E.ps1'
    $invokeTokens = $null
    $invokeErrors = $null
    $invokeAst = [System.Management.Automation.Language.Parser]::ParseFile($invokeScriptPath, [ref]$invokeTokens, [ref]$invokeErrors)
    $invokeRaw = Get-Content -LiteralPath $invokeScriptPath -Raw
    $invokeAstOk = ($null -ne $invokeAst) -and
                   ($invokeErrors.Count -eq 0) -and
                   ($invokeRaw -match '\$coreFlagsJson') -and
                   ($invokeRaw -match 'AllowA7\s*=\s*\$AllowA7\.IsPresent') -and
                   ($invokeRaw -match '\$flags\.AllowA7') -and
                   ($invokeRaw -match 'ConvertTo-Json -Compress') -and
                   ($invokeRaw -match 'Debug\\FwDiagnose\.exe') -and
                   ($invokeRaw -match 'guestCoreArgList') -and
                   ($invokeRaw -match 'New-E2EManifestApprovals') -and
                   ($invokeRaw -match '\$originalHostDadTransmits')
    Assert-Case -Name 'invoke-e2e-ast-and-manifest-dad-checks' -Condition $invokeAstOk

    # (i) Merge-E2EResultsAndSummary check (Core ordering + F-AC + NOT RUN + S-EV1..S-EV4 + cleanup.json)
    $mergeDir = Join-Path $tempDir 'merge-summary'
    $mergeGuid = ([guid]::NewGuid()).ToString('D')
    $null = New-Item -ItemType Directory -Path $mergeDir -Force
    @{ passed = $true } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $mergeDir 'cleanup.json') -Encoding utf8NoBOM
    $coreRecs = @(
        [ordered]@{ id = 'S-H1'; commandLine = 'FwDiagnose.exe -?'; status = 'PASS'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = '' },
        [ordered]@{ id = 'S-P1'; commandLine = 'FwDiagnose.exe -list-app-packages'; status = 'PASS'; exitCode = 0; validationResult = 'PASS'; agreementResult = 'PASS'; notes = '' },
        [ordered]@{ id = 'S-R1-normal'; commandLine = 'FwDiagnose.exe -analyze-rules'; status = 'NOT RUN'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = 'A4 not granted' },
        [ordered]@{ id = 'S-M1'; commandLine = 'FwDiagnose.exe -clean-rules'; status = 'NOT RUN'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = 'A4 not granted' },
        [ordered]@{ id = 'S-M2'; commandLine = 'FwDiagnose.exe -enable/disable-shields-up'; status = 'NOT RUN'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = 'A6 not granted' }
    )
    $null = Merge-E2EResultsAndSummary -ArtifactDir $mergeDir -RunGuid $mergeGuid -UpsertRecords $coreRecs
    $null = Merge-E2EResultsAndSummary -ArtifactDir $mergeDir -RunGuid $mergeGuid -UpsertRecords @([ordered]@{ id = 'F-AC'; commandLine = 'New-FwRuleAtSchemaVersion.exe appcontainer -probe'; status = 'NOT RUN'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = 'A4 not granted' })
    $null = Merge-E2EResultsAndSummary -ArtifactDir $mergeDir -RunGuid $mergeGuid -UpsertRecords @([ordered]@{ id = 'S-EV2'; commandLine = 'FwDiagnose.exe -tcpip-events'; status = 'NOT RUN'; exitCode = 0; validationResult = 'Not run'; agreementResult = 'Not run'; notes = 'A7 not granted' })
    $null = Merge-E2EResultsAndSummary -ArtifactDir $mergeDir -RunGuid $mergeGuid -UpsertRecords @([ordered]@{ id = 'S-EV1'; commandLine = 'FwDiagnose.exe -wfp-events'; status = 'PASS'; exitCode = 0; validationResult = 'PASS'; agreementResult = 'PASS'; notes = '' })
    $mergedJson = @(Get-Content -LiteralPath (Join-Path $mergeDir 'results.json') -Raw | ConvertFrom-Json)
    $mergedSummary = Get-Content -LiteralPath (Join-Path $mergeDir 'summary.md') -Raw
    $mergedIds = ($mergedJson | ForEach-Object { $_.id }) -join ','
    $notRunCount = @($mergedJson | Where-Object { $_.status -eq 'NOT RUN' }).Count
    $mergeOk = ($mergedIds -ceq 'S-H1,S-P1,F-AC,S-R1-normal,S-M1,S-M2,S-EV1,S-EV2') -and
               ($notRunCount -eq 5) -and
               ($mergedSummary -match '\| F-AC \| NOT RUN \|') -and
               ($mergedSummary -match '\| S-H1 \|') -and
               ($mergedSummary -match '\| S-EV1 \|') -and
               ($mergedSummary -match '\| S-EV2 \| NOT RUN \|') -and
               ($mergedSummary -match 'Cleanup passed: True')
    Assert-Case -Name 'merge-results-and-summary-includes-sev-and-not-run' -Condition $mergeOk -Detail "ids=$mergedIds notRun=$notRunCount"

    # (j) Guest.ps1 ACL scoping (no S-1-5-32-545) and F-AC / S-EV1..S-EV4 NOT RUN paths
    $guestRaw = Get-Content -LiteralPath $guestScript -Raw
    $guestNoUsersAcl = ($guestRaw -notmatch 'S-1-5-32-545') -and
                       ($guestRaw -notmatch 'Grant-UsersModifyAcl') -and
                       ($guestRaw -match 'function Grant-AccountModifyAcl') -and
                       ($guestRaw -match 'SecurityIdentifier\]::new\(\$AccountSid\)') -and
                       ($guestRaw -match '-AccountSid \$ac2User\.SID\.Value') -and
                       ($guestRaw -match '-AccountSid \$fixturesManifest\.ac2UserSid')
    Assert-Case -Name 'guest-acl-scoped-to-account-sid-no-users-sid' -Condition $guestNoUsersAcl

    $guestNotRunPathsOk = ($guestRaw -match "Record-Scenario -Id 'F-AC'.*-Status 'PASS'") -and
                          ($guestRaw -match "Record-Scenario -Id 'F-AC'.*-Status 'NOT RUN'") -and
                          ($guestRaw -match "Record-Scenario -Id 'WOW64-AnalyzeRulesParity'.*-Status 'NOT RUN'") -and
                          ($guestRaw -match 'elseif \(-not \$AllowA4\)[\s\S]*?Record-Scenario -Id ''S-M1''.*-Status ''NOT RUN''') -and
                          ($guestRaw -match 'if \(-not \$AllowA7\)[\s\S]*?Record-Scenario -Id ''S-EV1''.*-Status ''NOT RUN''[\s\S]*?Record-Scenario -Id ''S-EV4''.*-Status ''NOT RUN''')
    Assert-Case -Name 'guest-fac-and-sev-not-run-paths-present' -Condition $guestNotRunPathsOk

    $guestWow64PolicyOk = ($guestRaw -match '\$x86CleanSentinel\s*=\s*Join-Path\s+\$jsonDir\s+''sm1-x86-should-not-exist\.json''') -and
                          ($guestRaw -match '\$fwX86Exe\s+-Arguments\s+@\(''-clean-rules'',\s*''-json'',\s*\$x86CleanSentinel\)') -and
                          ($guestRaw -match 'ExitCode -ne 50') -and
                          ($guestRaw -match 'not supported in a 32-bit WOW64 process') -and
                          ($guestRaw -match '\$fwX86Exe\s+-Arguments\s+@\(''-enable-shields-up:Private''') -and
                          ($guestRaw -match '\$fwX86Exe\s+-Arguments\s+@\(''-disable-shields-up:Private''')
    Assert-Case -Name 'guest-wow64-command-policy-checks-present' -Condition $guestWow64PolicyOk
}
finally
{
    if (Test-Path -LiteralPath $tempDir)
    {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:failures -ne 0)
{
    Write-Host "Self-test finished with $($script:failures) failure(s)."
    exit 1
}
Write-Host 'All E2E harness self-tests PASSED.'
exit 0
