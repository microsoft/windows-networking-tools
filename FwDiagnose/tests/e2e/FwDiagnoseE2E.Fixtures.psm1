#Requires -Version 7.4

<#
.SYNOPSIS
Shared fixture builders, prompt controller, console/JSON agreement checker, and baseline diff helpers for FwDiagnose E2E tests.

.DESCRIPTION
Purpose:
    Importable PowerShell module (.psm1) used by FwDiagnoseE2E.Guest.ps1, Invoke-FwDiagnoseE2E.ps1, and
    Test-E2EHarnessSelfTest.ps1. Provides:
      - Test-E2EHarnessNoForbiddenFlags: static guard ensuring no forbidden callout flags exist under tests\e2e.
      - New-E2ERuleFixtureSpec & New-E2EWfpFixtureSpec: fixture generators spanning schema versions 2.27, 2.31, and 2.33.
      - Resolve-PromptIdentityMatch: parses the last candidate identity line immediately preceding a prompt.
      - Invoke-PromptController: incremental stdout prompt controller with identity allowlisting, numeric duplicate
        keep selection, fail-closed handling (answers 'n' / closes stdin, never sends 'a' or 's'), and 30s timeout.
      - Compare-ConsoleJson: anchored-regex agreement checks comparing FwDiagnose console output against JSON/JSONL.
      - Export-FirewallBaselineState, Get-NonTestFirewallRuleKeys, Test-IsInboxAppxAutoProvisionedDiff &
        Compare-FirewallBaselineState: netsh advfirewall export baseline capture and post-cleanup diff ignoring
        the run's test group and classifying Windows 11 lazy AppXSVC per-user inbox additions separately.
      - Get-ShieldsUpBaseline & Restore-ShieldsUpBaseline: INetFwPolicy2 BlockAllInboundTraffic state capture and
        mutating restore.
      - Merge-E2EResultsAndSummary: upserts scenario records into results.json (Core first, S-EV1..S-EV4 after)
        and regenerates summary.md with cleanup status when cleanup.json exists.
      - New-E2EManifestApprovals: builds the A2..A8 approvals manifest preserving any caller-supplied dates.

Preconditions:
    - PowerShell 7.4 or later on Windows.
    - When invoking fixture executables, built New-FwRuleAtSchemaVersion.exe must exist at the caller-supplied path.
    - Functions that query, export, or mutate live Windows Firewall state (Export-FirewallBaselineState,
      Get-NonTestFirewallRuleKeys, Compare-FirewallBaselineState when -AfterKeys/-RemainingTestRuleCount are
      omitted, Get-ShieldsUpBaseline, Restore-ShieldsUpBaseline) must only be called inside the approved E2E
      test VM; pure functions (Invoke-PromptController, Resolve-PromptIdentityMatch, Compare-ConsoleJson,
      New-E2ERuleFixtureSpec, New-E2EWfpFixtureSpec, Test-E2EHarnessNoForbiddenFlags,
      Test-IsInboxAppxAutoProvisionedDiff, Merge-E2EResultsAndSummary, New-E2EManifestApprovals) require no
      elevation or firewall state.

Post-conditions:
    - Pure helper functions leave no files or processes behind; Invoke-PromptController stops any child process
      remaining on timeout or failure before returning.
    - Export-FirewallBaselineState writes a .wfw binary export to the caller-specified path.
    - Merge-E2EResultsAndSummary writes results.json and summary.md under the specified artifact directory.
    - Restore-ShieldsUpBaseline mutates live Windows Firewall BlockAllInboundTraffic settings back to -Baseline and
      verifies the readback matches.
#>


function Test-E2EHarnessNoForbiddenFlags
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$E2eRoot
    )

    $resolvedRoot = (Resolve-Path -LiteralPath $E2eRoot).Path
    $flagRemove = '-remove-' + 'callouts'
    $flagSignal = '-signal-restore-' + 'callouts'
    $pattern = [regex]::Escape($flagRemove) + '|' + [regex]::Escape($flagSignal)

    $excludedDirs = [regex]'(?i)[\\/](artifacts|out|obj|bin|x64|x86|ARM64|Debug|Release)[\\/]'
    $excludedExt = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('.exe', '.pdb', '.obj', '.tlog', '.cache', '.recipe', '.iobj', '.ipdb', '.ilk', '.idb', '.lastbuildstate'),
        [System.StringComparer]::OrdinalIgnoreCase
    )

    $hits = [System.Collections.Generic.List[object]]::new()
    foreach ($file in Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File)
    {
        if ($excludedDirs.IsMatch($file.FullName))
        {
            continue
        }
        if ($excludedExt.Contains($file.Extension))
        {
            continue
        }
        $lineNumber = 0
        foreach ($line in Get-Content -LiteralPath $file.FullName)
        {
            $lineNumber++
            if ($line -match $pattern)
            {
                $hits.Add([pscustomobject]@{
                    File = $file.FullName
                    Line = $lineNumber
                    Text = $line.Trim()
                })
            }
        }
    }

    return [pscustomobject]@{
        Passed = ($hits.Count -eq 0)
        Hits   = @($hits)
    }
}

function New-E2ERuleFixtureSpec
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RunGuid,
        [Parameter(Mandatory)]
        [string]$ExistingAppPath,
        [Parameter(Mandatory)]
        [string]$MissingAppPath,
        [Parameter(Mandatory)]
        [string]$ExistingUserSid,
        [Parameter(Mandatory)]
        [string]$DeletedUserSid,
        [string]$InvalidSid = 'S-1-5-21-invalid-sid-e2e',
        [string]$AbsentPackageSid = 'S-1-15-2-3665242473-1234567890-1234567890-1234567890-1234567890-1234567890-1234567890',
        [string]$AbsentPackageFamilyName = 'FwdE2E.AbsentPkg_1234567890abc',
        [string]$CurrentUserAppContainerPfn = '',
        [string]$SecondUserAppContainerPfn = '',
        [string]$DynamicKeywordGuid = '11111111-2222-3333-4444-555555555555'
    )

    $rules = [System.Collections.Generic.List[object]]::new()

    # 1. Schema 2.27: Service + Address Keywords + Subnets/Ranges + Auth lists (compatible FW_RULE fields)
    $rules.Add([ordered]@{
        idSuffix                       = 'v227-svc'
        schemaVersion                  = '2.27'
        name                           = "FwdE2E-$RunGuid-v227-Service"
        description                    = 'E2E 2.27 service and address/port rule'
        profiles                       = @('domain', 'private')
        direction                      = 'in'
        action                         = 'allow'
        active                         = $true
        authenticate                   = $true
        protocol                       = 'tcp'
        localService                   = 'Dnscache'
        localPorts                     = @{ ranges = @(@{ begin = 45100; end = 45105 }) }
        remotePorts                    = @{ ranges = @(443) }
        localAddresses                 = @{ v4Subnets = @(@{ address = '192.168.250.0'; mask = '255.255.255.0' }) }
        remoteAddresses                = @{ keywords = @('LocalSubnet'); v4Ranges = @(@{ begin = '192.168.250.10'; end = '192.168.250.20' }) }
        remoteMachineAuthorizationList = 'D:(A;;CC;;;AU)'
        remoteUserAuthorizationList    = 'D:(A;;CC;;;AU)'
    })
    $rules.Add([ordered]@{
        idSuffix         = 'v227-edge'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-v227-Edge"
        description      = 'E2E 2.27 edgeTraversal rule'
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        edgeTraversal    = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45106) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'v227-defer-user'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-v227-DeferUser"
        description      = 'E2E 2.27 deferToUser rule'
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        deferToUser      = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
    })
    $rules.Add([ordered]@{
        idSuffix      = 'v227-rpc'
        schemaVersion = '2.27'
        name          = "FwdE2E-$RunGuid-v227-Rpc"
        description   = 'E2E 2.27 DynamicRPC port keyword rule'
        profiles      = 'private'
        direction     = 'in'
        action        = 'allow'
        active        = $true
        protocol      = 'tcp'
        localPorts    = @{ keywords = @('DynamicRPC') }
    })
    $rules.Add([ordered]@{
        idSuffix      = 'v227-rpcep'
        schemaVersion = '2.27'
        name          = "FwdE2E-$RunGuid-v227-Rpcep"
        description   = 'E2E 2.27 RPCEP port keyword rule'
        profiles      = 'private'
        direction     = 'in'
        action        = 'allow'
        active        = $true
        protocol      = 'tcp'
        localPorts    = @{ keywords = @('RPCEP') }
    })
    $rules.Add([ordered]@{
        idSuffix                   = 'v227-localuser'
        schemaVersion              = '2.27'
        name                       = "FwdE2E-$RunGuid-v227-LocalUser"
        description                = 'E2E 2.27 localUserAuthorizationList rule'
        profiles                   = 'private'
        direction                  = 'in'
        action                     = 'allow'
        active                     = $true
        authenticate               = $true
        protocol                   = 'tcp'
        localApplication           = $ExistingAppPath
        localPorts                 = @{ ranges = @(45108) }
        localUserAuthorizationList = 'D:(A;;CC;;;AU)'
    })
    $rules.Add([ordered]@{
        idSuffix            = 'v227-iftype'
        schemaVersion       = '2.27'
        name                = "FwdE2E-$RunGuid-v227-InterfaceType"
        description         = 'E2E 2.27 localInterfaceTypes rule'
        profiles            = 'private'
        direction           = 'in'
        action              = 'allow'
        active              = $true
        protocol            = 'tcp'
        localPorts          = @{ ranges = @(45109) }
        localInterfaceTypes = @('lan')
    })

    # 2. Schema 2.27: ICMPv4 & ICMPv6
    $rules.Add([ordered]@{
        idSuffix      = 'v227-icmp4'
        schemaVersion = '2.27'
        name          = "FwdE2E-$RunGuid-v227-ICMPv4"
        profiles      = 'private'
        direction     = 'in'
        action        = 'allow'
        active        = $true
        protocol      = 'icmpv4'
        icmpTypeCodes = @(@{ type = 8; code = 0 })
    })
    $rules.Add([ordered]@{
        idSuffix      = 'v227-icmp6'
        schemaVersion = '2.27'
        name          = "FwdE2E-$RunGuid-v227-ICMPv6"
        profiles      = 'private'
        direction     = 'in'
        action        = 'allow'
        active        = $true
        protocol      = 'icmpv6'
        icmpTypeCodes = @(@{ type = 128; code = 256 })
        localAddresses = @{ v6Subnets = @(@{ address = 'fd00::'; prefixLength = 64 }) }
    })

    # 3. Schema 2.27: Application variants (existing, System, missing direct, %ProgramFiles%, %USERPROFILE%, %HOMEPATH%)
    $rules.Add([ordered]@{
        idSuffix         = 'app-existing'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-Existing"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45110) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'app-system'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-System"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = 'System'
        localPorts       = @{ ranges = @(45111) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'app-missing-direct'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-MissingDirect"
        profiles         = 'private'
        direction        = 'out'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $MissingAppPath
        remotePorts      = @{ ranges = @(45112) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'app-missing-progfiles'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-MissingProgFiles"
        profiles         = 'private'
        direction        = 'out'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = "%ProgramFiles%\FwdE2E-Missing-$RunGuid\missing.exe"
        remotePorts      = @{ ranges = @(45113) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'app-missing-userprofile'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-MissingUserProfile"
        profiles         = 'private'
        direction        = 'out'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = "%USERPROFILE%\FwdE2E-Missing-$RunGuid\missing.exe"
        remotePorts      = @{ ranges = @(45114) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'app-missing-homepath'
        schemaVersion    = '2.27'
        name             = "FwdE2E-$RunGuid-App-MissingHomePath"
        profiles         = 'private'
        direction        = 'out'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = "C:\Users\%USERNAME%\FwdE2E-Missing-$RunGuid\missing.exe"
        remotePorts      = @{ ranges = @(45115) }
    })

    # 4. Schema 2.31: deferToApp + dynamic keyword addresses + owner SIDs (existing, deleted, invalid)
    $rules.Add([ordered]@{
        idSuffix                      = 'v231-dynkw'
        schemaVersion                 = '2.31'
        name                          = "FwdE2E-$RunGuid-v231-DynKeyword"
        profiles                      = 'private'
        direction                     = 'out'
        action                        = 'allow'
        active                        = $true
        protocol                      = 'udp'
        remotePorts                   = @{ ranges = @(45120) }
        remoteDynamicKeywordAddresses = @($DynamicKeywordGuid)
    })
    $rules.Add([ordered]@{
        idSuffix      = 'v231-defer-app'
        schemaVersion = '2.31'
        name          = "FwdE2E-$RunGuid-v231-DeferApp"
        profiles      = 'private'
        direction     = 'in'
        action        = 'allow'
        active        = $true
        edgeTraversal = $true
        deferToApp    = $true
        protocol      = 'udp'
        localPorts    = @{ ranges = @(45124) }
    })
    $rules.Add([ordered]@{
        idSuffix       = 'owner-existing'
        schemaVersion  = '2.31'
        name           = "FwdE2E-$RunGuid-Owner-Existing"
        profiles       = 'private'
        direction      = 'out'
        action         = 'allow'
        active         = $true
        protocol       = 'tcp'
        localUserOwner = $ExistingUserSid
        remotePorts    = @{ ranges = @(45121) }
    })
    $rules.Add([ordered]@{
        idSuffix       = 'owner-deleted'
        schemaVersion  = '2.31'
        name           = "FwdE2E-$RunGuid-Owner-Deleted"
        profiles       = 'private'
        direction      = 'out'
        action         = 'allow'
        active         = $true
        protocol       = 'tcp'
        localUserOwner = $DeletedUserSid
        remotePorts    = @{ ranges = @(45122) }
    })
    $rules.Add([ordered]@{
        idSuffix       = 'owner-invalid'
        schemaVersion  = '2.31'
        name           = "FwdE2E-$RunGuid-Owner-Invalid"
        profiles       = 'private'
        direction      = 'out'
        action         = 'allow'
        active         = $true
        protocol       = 'tcp'
        localUserOwner = $InvalidSid
        remotePorts    = @{ ranges = @(45123) }
    })

    # 5. Schema 2.33: Absent package SID + absent PFN + F-AC non-packaged AppContainer PFNs
    $rules.Add([ordered]@{
        idSuffix      = 'v233-absent-pkgsid'
        schemaVersion = '2.33'
        name          = "FwdE2E-$RunGuid-v233-AbsentPkgSid"
        profiles      = 'private'
        direction     = 'out'
        action        = 'allow'
        active        = $true
        protocol      = 'tcp'
        packageId     = $AbsentPackageSid
        remotePorts   = @{ ranges = @(45130) }
    })
    $rules.Add([ordered]@{
        idSuffix          = 'v233-absent-pfn'
        schemaVersion     = '2.33'
        name              = "FwdE2E-$RunGuid-v233-AbsentPfn"
        profiles          = 'private'
        direction         = 'out'
        action            = 'allow'
        active            = $true
        protocol          = 'tcp'
        packageFamilyName = $AbsentPackageFamilyName
        remotePorts       = @{ ranges = @(45131) }
    })
    if ($CurrentUserAppContainerPfn)
    {
        $rules.Add([ordered]@{
            idSuffix          = 'v233-fac-user1'
            schemaVersion     = '2.33'
            name              = "FwdE2E-$RunGuid-v233-FAC-User1"
            profiles          = 'private'
            direction         = 'out'
            action            = 'allow'
            active            = $true
            protocol          = 'tcp'
            packageFamilyName = $CurrentUserAppContainerPfn
            remotePorts       = @{ ranges = @(45132) }
        })
    }
    if ($SecondUserAppContainerPfn)
    {
        $rules.Add([ordered]@{
            idSuffix          = 'v233-fac-user2'
            schemaVersion     = '2.33'
            name              = "FwdE2E-$RunGuid-v233-FAC-User2"
            profiles          = 'private'
            direction         = 'out'
            action            = 'allow'
            active            = $true
            protocol          = 'tcp'
            packageFamilyName = $SecondUserAppContainerPfn
            remotePorts       = @{ ranges = @(45133) }
        })
    }

    # 6. Exact duplicates (differing names so keepChoice prompt is also exercised!)
    $rules.Add([ordered]@{
        idSuffix         = 'dup-exact-1'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-DupExact-Alpha"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45140) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'dup-exact-2'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-DupExact-Beta"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45140) }
    })

    # 7. Non-duplicates differing ONLY by profile, active flag, or LocalSubnet keyword
    $rules.Add([ordered]@{
        idSuffix         = 'diff-base'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Diff-Base"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45141) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'diff-profile'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Diff-Profile"
        profiles         = 'domain'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45141) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'diff-inactive'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Diff-Inactive"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $false
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45141) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'diff-localsubnet'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Diff-LocalSubnet"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'tcp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45141) }
        remoteAddresses  = @{ keywords = @('LocalSubnet') }
    })

    # 8. Inbound equivalence pairs (Private vs Public matching with LocalSubnet ignored; Domain vs Public distinct)
    $rules.Add([ordered]@{
        idSuffix         = 'inb-priv-equiv'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Inbound-PrivEquiv"
        profiles         = 'private'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'udp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45150) }
        remoteAddresses  = @{ keywords = @('LocalSubnet') }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'inb-pub-equiv'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Inbound-PubEquiv"
        profiles         = 'public'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'udp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45150) }
    })
    $rules.Add([ordered]@{
        idSuffix         = 'inb-dom-distinct'
        schemaVersion    = '2.33'
        name             = "FwdE2E-$RunGuid-Inbound-DomainDistinct"
        profiles         = 'domain'
        direction        = 'in'
        action           = 'allow'
        active           = $true
        protocol         = 'udp'
        localApplication = $ExistingAppPath
        localPorts       = @{ ranges = @(45151) }
    })

    # 9. Block rule for S-EV1 / S-EV2 traffic tests on isolated port 45678
    $rules.Add([ordered]@{
        idSuffix    = 'ev-block-udp'
        schemaVersion = '2.33'
        name        = "FwdE2E-$RunGuid-EventBlockUdp45678"
        profiles    = 'all'
        direction   = 'in'
        action      = 'block'
        active      = $true
        protocol    = 'udp'
        localPorts  = @{ ranges = @(45678) }
    })

    return [ordered]@{
        runGuid = $RunGuid
        group   = "FwDiagnoseE2E-$RunGuid"
        rules   = @($rules)
    }
}

function New-E2EWfpFixtureSpec
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RunGuid,
        [int]$BlockUdpPort = 45678,
        [int]$PermitUdpPort = 45679
    )

    $providerKey = $RunGuid
    $sublayerKey = ([guid]::NewGuid()).ToString('D')
    $blockFilterKey = ([guid]::NewGuid()).ToString('D')
    $permitFilterKey = ([guid]::NewGuid()).ToString('D')

    return [ordered]@{
        providerKey    = $providerKey
        providerName   = "FwdE2E-$RunGuid"
        sublayerKey    = $sublayerKey
        sublayerName   = "FwdE2E-Sublayer-$RunGuid"
        sublayerWeight = 65535
        filters        = @(
            [ordered]@{
                filterKey = $blockFilterKey
                name      = "FwdE2E-Block-UDP-$BlockUdpPort-$RunGuid"
                layer     = 'ALE_AUTH_RECV_ACCEPT_V4'
                action    = 'block'
                protocol  = 17
                localPort = $BlockUdpPort
                weight    = 15
            },
            [ordered]@{
                filterKey  = $permitFilterKey
                name       = "FwdE2E-Permit-UDP-$PermitUdpPort-$RunGuid"
                layer      = 'ALE_AUTH_RECV_ACCEPT_V4'
                action     = 'permit'
                protocol   = 17
                localPort  = $PermitUdpPort
                weight     = 15
            }
        )
    }
}

function Resolve-PromptIdentityMatch
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ContextText,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [array]$Entries
    )

    # Match the LAST candidate identity line immediately preceding the prompt so prior unprompted lines cannot hijack it.
    $ruleName = $null
    $ruleId = $null
    $searchSlice = $ContextText
    $idPattern = '\[(?:(?<kind>Rule Name)|\((?<kind>no Rule Name)\)\s+RuleId):\s{2}(?<val>.+?)\]'
    $allMatches = [regex]::Matches($ContextText, $idPattern)
    if ($allMatches.Count -gt 0)
    {
        $last = $allMatches[$allMatches.Count - 1]
        if ($last.Groups['kind'].Value -eq 'Rule Name')
        {
            $ruleName = $last.Groups['val'].Value.Trim()
        }
        else
        {
            $ruleId = $last.Groups['val'].Value.Trim()
        }
        $lineStart = $ContextText.LastIndexOf("`n", $last.Index)
        $sliceStart = if ($lineStart -ge 0) { $lineStart + 1 } else { 0 }
        $searchSlice = $ContextText.Substring($sliceStart)
    }

    foreach ($entry in $Entries)
    {
        if ($entry.ContainsKey('ruleId') -and $entry.ruleId -and $ruleId -and ($entry.ruleId -eq $ruleId))
        {
            return $entry
        }
        if ($entry.ContainsKey('name') -and $entry.name -and $ruleName -and ($entry.name -eq $ruleName))
        {
            return $entry
        }
        if ($entry.ContainsKey('matchSubstring') -and $entry.matchSubstring -and $searchSlice.Contains($entry.matchSubstring))
        {
            return $entry
        }
    }
    return $null
}

function Invoke-PromptController
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ExecutablePath,
        [string[]]$Arguments = @(),
        [hashtable[]]$Allowlist = @(),
        [switch]$AnswerAllNo,
        [int]$TimeoutSeconds = 30
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ExecutablePath
    foreach ($arg in $Arguments)
    {
        [void]$psi.ArgumentList.Add($arg)
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc)
    {
        throw "Failed to start $ExecutablePath"
    }

    $stdoutAll = [System.Text.StringBuilder]::new()
    $lastPromptEndPos = 0
    $decisions = [System.Collections.Generic.List[object]]::new()
    $observedCandidates = [System.Collections.Generic.List[string]]::new()
    $unexpectedPrompts = [System.Collections.Generic.List[string]]::new()
    $timedOut = $false
    $stdinClosed = $false
    $activeKeepSet = $null

    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $byteBuf = [byte[]]::new(1)
    $decoder = [System.Text.Encoding]::UTF8.GetDecoder()
    $charBuf = [char[]]::new(4)
    $pendingPrompt = [System.Text.StringBuilder]::new()
    $timeoutMs = $TimeoutSeconds * 1000

    try
    {
        $readTask = $proc.StandardOutput.BaseStream.ReadAsync($byteBuf, 0, 1)
        while ($true)
        {
            $completed = $readTask.Wait($timeoutMs)
            if (-not $completed)
            {
                $timedOut = $true
                if (-not $stdinClosed)
                {
                    try { $proc.StandardInput.Close() } catch {}
                    $stdinClosed = $true
                }
                break
            }

            $bytesRead = $readTask.GetAwaiter().GetResult()
            if ($bytesRead -eq 0)
            {
                break
            }

            $charCount = $decoder.GetChars($byteBuf, 0, $bytesRead, $charBuf, 0, $false)
            if ($charCount -gt 0)
            {
                $chunk = [string]::new($charBuf, 0, $charCount)
                [void]$stdoutAll.Append($chunk)
                [void]$pendingPrompt.Append($chunk)

                $tail = $pendingPrompt.ToString()
                if ($tail.EndsWith('(y/n/s/a)? ', [System.StringComparison]::Ordinal) -or
                    $tail.EndsWith('(y/n)? ', [System.StringComparison]::Ordinal))
                {
                    $context = $stdoutAll.ToString($lastPromptEndPos, $stdoutAll.Length - $lastPromptEndPos)
                    $lastPromptEndPos = $stdoutAll.Length
                    $observedCandidates.Add($context.Trim())

                    $answer = 'n'
                    if ($AnswerAllNo)
                    {
                        $answer = 'n'
                        $decisions.Add([pscustomobject]@{ PromptType = 'yes_no'; Context = $context.Trim(); Answer = 'n'; Matched = $true })
                    }
                    else
                    {
                        $match = Resolve-PromptIdentityMatch -ContextText $context -Entries $Allowlist
                        if ($null -ne $match -and ($match.decision -eq 'y' -or $match.decision -eq 'n'))
                        {
                            $answer = $match.decision
                            if ($answer -eq 'y' -and $match.ContainsKey('keepRuleId'))
                            {
                                $activeKeepSet = $match
                            }
                            else
                            {
                                $activeKeepSet = $null
                            }
                            $decisions.Add([pscustomobject]@{ PromptType = 'yes_no'; Context = $context.Trim(); Answer = $answer; Matched = $true })
                        }
                        else
                        {
                            $answer = 'n'
                            $unexpectedPrompts.Add($context.Trim())
                            $decisions.Add([pscustomobject]@{ PromptType = 'yes_no'; Context = $context.Trim(); Answer = 'n'; Matched = $false })
                            if (-not $stdinClosed)
                            {
                                $proc.StandardInput.WriteLine('n')
                                $proc.StandardInput.Flush()
                                $proc.StandardInput.Close()
                                $stdinClosed = $true
                            }
                            $pendingPrompt.Clear() | Out-Null
                            $readTask = $proc.StandardOutput.BaseStream.ReadAsync($byteBuf, 0, 1)
                            continue
                        }
                    }

                    if (-not $stdinClosed)
                    {
                        $proc.StandardInput.WriteLine($answer)
                        $proc.StandardInput.Flush()
                    }
                    $pendingPrompt.Clear() | Out-Null
                }
                elseif ($tail.EndsWith('Enter the number of the rule to keep: ', [System.StringComparison]::Ordinal))
                {
                    $keepBlock = $stdoutAll.ToString($lastPromptEndPos, $stdoutAll.Length - $lastPromptEndPos)
                    $lastPromptEndPos = $stdoutAll.Length
                    $recentLines = $keepBlock -split "`r?`n"

                    $chosenNum = $null
                    if (-not $AnswerAllNo -and $null -ne $activeKeepSet -and $activeKeepSet.keepRuleId)
                    {
                        foreach ($line in $recentLines)
                        {
                            if ($line -match '^\s*(\d+)\.\s+(.+?)\s+\[rule id:\s+(.+?)\]\s*$')
                            {
                                $num = $Matches[1]
                                $cid = $Matches[3].Trim()
                                if ($cid -eq $activeKeepSet.keepRuleId)
                                {
                                    $chosenNum = $num
                                    break
                                }
                            }
                        }
                    }

                    if ($null -ne $chosenNum -and -not $stdinClosed)
                    {
                        $proc.StandardInput.WriteLine($chosenNum)
                        $proc.StandardInput.Flush()
                        $decisions.Add([pscustomobject]@{ PromptType = 'keep_choice'; KeepRuleId = $activeKeepSet.keepRuleId; Answer = $chosenNum; Matched = $true })
                    }
                    else
                    {
                        # Fail closed: close stdin without picking a number so all rules in the duplicate set are kept.
                        $unexpectedPrompts.Add("Keep choice prompt failed to match allowlisted keepRuleId.")
                        $decisions.Add([pscustomobject]@{ PromptType = 'keep_choice'; KeepRuleId = $null; Answer = '<eof>'; Matched = $false })
                        if (-not $stdinClosed)
                        {
                            try { $proc.StandardInput.Close() } catch {}
                            $stdinClosed = $true
                        }
                    }
                    $activeKeepSet = $null
                    $pendingPrompt.Clear() | Out-Null
                }
                elseif ($chunk -eq "`n")
                {
                    # Keep pendingPrompt bounded if a line ends cleanly
                    if ($pendingPrompt.Length -gt 512)
                    {
                        $pendingPrompt.Clear() | Out-Null
                    }
                }
            }

            $readTask = $proc.StandardOutput.BaseStream.ReadAsync($byteBuf, 0, 1)
        }

        if ($timedOut)
        {
            if (-not $proc.WaitForExit($timeoutMs))
            {
                try { $proc.Kill($true) } catch {}
                $null = $proc.WaitForExit(5000)
            }
        }
        else
        {
            if (-not $proc.WaitForExit($timeoutMs))
            {
                $timedOut = $true
                try { $proc.Kill($true) } catch {}
                $null = $proc.WaitForExit(5000)
            }
        }
    }
    finally
    {
        if (-not $proc.HasExited)
        {
            try { $proc.Kill($true) } catch {}
        }
    }

    $stderrText = $stderrTask.GetAwaiter().GetResult()
    return [pscustomobject]@{
        ExitCode           = $proc.ExitCode
        Stdout             = $stdoutAll.ToString()
        Stderr             = $stderrText
        Decisions          = @($decisions)
        ObservedCandidates = @($observedCandidates)
        UnexpectedPrompts  = @($unexpectedPrompts)
        TimedOut           = $timedOut
        Passed             = (-not $timedOut -and $unexpectedPrompts.Count -eq 0)
    }
}

function Compare-ConsoleJson
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$ConsoleText,
        [object]$ReportJson,
        [object[]]$JsonLinesRecords = @(),
        [ValidateSet('analyze_rules', 'clean_rules', 'list_app_packages', 'analyze_wfp', 'shields_up_change', 'wfp_events', 'tcpip_events')]
        [Parameter(Mandatory)]
        [string]$Command
    )

    $mismatches = [System.Collections.Generic.List[string]]::new()
    $addMismatch = {
        param([string]$Field, $Expected, $Actual)
        $mismatches.Add("$Field : console=$Actual json=$Expected")
    }

    if ($Command -eq 'wfp_events' -or $Command -eq 'tcpip_events')
    {
        $jsonCount = 0
        if ($null -ne $ReportJson)
        {
            $res = @($ReportJson.results | Where-Object { $_.command -eq $Command }) | Select-Object -First 1
            if ($null -eq $res)
            {
                $mismatches.Add("Missing $Command result in JSON report.")
                return [pscustomobject]@{ Passed = $false; Mismatches = @($mismatches) }
            }
            $jsonCount = @($res.data.events).Count
        }
        elseif ($JsonLinesRecords.Count -gt 0)
        {
            $jsonCount = @($JsonLinesRecords | Where-Object { $_.recordType -eq 'event' -and $_.source -eq $Command }).Count
        }
        else
        {
            $mismatches.Add("Either ReportJson or JsonLinesRecords must be supplied for $Command.")
            return [pscustomobject]@{ Passed = $false; Mismatches = @($mismatches) }
        }

        if ($Command -eq 'wfp_events')
        {
            $consoleCount = ([regex]::Matches($ConsoleText, '(?m)^\s+- Type:\s+\S+')).Count
            if ($consoleCount -ne $jsonCount) { & $addMismatch 'wfp_events.eventCount' $jsonCount $consoleCount }
        }
        else
        {
            $consoleCount = ([regex]::Matches($ConsoleText, '(?m)^\*\* Tcpip(TransportPacketDrops|NetworkPacketDrops|FramingPacketDrops|SecurityEvent) \*\*')).Count
            if ($consoleCount -ne $jsonCount) { & $addMismatch 'tcpip_events.eventCount' $jsonCount $consoleCount }
        }
        return [pscustomobject]@{ Passed = ($mismatches.Count -eq 0); Mismatches = @($mismatches) }
    }

    if ($null -eq $ReportJson)
    {
        $mismatches.Add('ReportJson is required.')
        return [pscustomobject]@{ Passed = $false; Mismatches = @($mismatches) }
    }

    $result = @($ReportJson.results | Where-Object { $_.command -eq $Command }) | Select-Object -First 1
    if ($null -eq $result)
    {
        $mismatches.Add("Missing $Command result in JSON report.")
        return [pscustomobject]@{ Passed = $false; Mismatches = @($mismatches) }
    }

    switch ($Command)
    {
        'list_app_packages'
        {
            if ($ConsoleText -match '(?ms)Packaged apps \(PackageManager\):\r?\n(?:\s+Failed[^\r\n]*\r?\n)?\s+Count:\s*(\d+)')
            {
                $cPkg = [int]$Matches[1]
                $jPkg = [int]$result.data.inventory.packageCount
                if ($cPkg -ne $jPkg) { & $addMismatch 'inventory.packageCount' $jPkg $cPkg }
            }
            elseif ($result.data.inventory.status -eq 'completed')
            {
                $mismatches.Add('Console missing Packaged apps Count line.')
            }

            if ($ConsoleText -match '(?ms)AppContainers \(NetworkIsolationEnumAppContainers\):\r?\n(?:\s+Failed[^\r\n]*\r?\n)?\s+Count:\s*(\d+)')
            {
                $cAc = [int]$Matches[1]
                $jAc = [int]$result.data.appContainers.appContainerCount
                if ($cAc -ne $jAc) { & $addMismatch 'appContainers.appContainerCount' $jAc $cAc }
            }
            elseif ($result.data.appContainers.status -eq 'completed')
            {
                $mismatches.Add('Console missing AppContainers Count line.')
            }
        }
        'analyze_wfp'
        {
            $s = $result.data.summary
            $checks = @(
                @{ Name = 'calloutCount'; Regex = '\*\s+Total callouts:\s*(\d+)'; Val = [int]$s.calloutCount },
                @{ Name = 'thirdPartyCalloutCount'; Regex = '\*\s+Total 3rd party callouts:\s*(\d+)'; Val = [int]$s.thirdPartyCalloutCount },
                @{ Name = 'sublayerCount'; Regex = '\*\s+Total sublayers:\s*(\d+)'; Val = [int]$s.sublayerCount },
                @{ Name = 'thirdPartySublayerCount'; Regex = '\*\s+Total 3rd party sublayers:\s*(\d+)'; Val = [int]$s.thirdPartySublayerCount },
                @{ Name = 'providerCount'; Regex = '\*\s+Total Providers:\s*(\d+)'; Val = [int]$s.providerCount },
                @{ Name = 'thirdPartyProviderCount'; Regex = '\*\s+Total 3rd party providers:\s*(\d+)'; Val = [int]$s.thirdPartyProviderCount },
                @{ Name = 'filterCount'; Regex = '\*\s+Total filters:\s*(\d+)'; Val = [int]$s.filterCount },
                @{ Name = 'disabledFilterCount'; Regex = '\*\s+Disabled filters:\s*(\d+)'; Val = [int]$s.disabledFilterCount },
                @{ Name = 'persistentFilterCount'; Regex = '\*\s+Persistent filters:\s*(\d+)'; Val = [int]$s.persistentFilterCount }
            )
            foreach ($chk in $checks)
            {
                if ($ConsoleText -match $chk.Regex)
                {
                    $cVal = [int]$Matches[1]
                    if ($cVal -ne $chk.Val) { & $addMismatch "summary.$($chk.Name)" $chk.Val $cVal }
                }
                else
                {
                    $mismatches.Add("Console missing $($chk.Name) line.")
                }
            }
        }
        'shields_up_change'
        {
            foreach ($p in $result.data.change.profiles)
            {
                $titleProfile = (Get-Culture).TextInfo.ToTitleCase($p.profile)
                $stateText = if ($result.data.change.requestedState) { 'true' } else { 'false' }
                if ($p.setOutcome.status -eq 'succeeded')
                {
                    $expectedLine = "Successfully set BlockAllInboundTraffic to $stateText for profile $titleProfile"
                    if (-not $ConsoleText.Contains($expectedLine))
                    {
                        $mismatches.Add("Console missing expected Shields Up line: $expectedLine")
                    }
                }
            }
            foreach ($fp in $result.data.firewallProfiles)
            {
                if ($null -ne $fp.displayName -and $null -ne $fp.blockAllInboundTraffic.value)
                {
                    $expectedState = if ($fp.blockAllInboundTraffic.value) { 'Enabled' } else { 'Disabled' }
                    $pat = "Firewall Policies for profile:\s*" + [regex]::Escape($fp.displayName) + "[\s\S]*?Shield's Up \(block all inbound traffic\):\s*(Enabled|Disabled|Unavailable)"
                    if ($ConsoleText -match $pat)
                    {
                        if ($Matches[1] -ne $expectedState)
                        {
                            & $addMismatch "firewallProfiles[$($fp.profile)].blockAllInboundTraffic" $expectedState $Matches[1]
                        }
                    }
                    else
                    {
                        $mismatches.Add("Console missing Shields Up readback for profile $($fp.displayName).")
                    }
                }
            }
        }
        { $_ -in @('analyze_rules', 'clean_rules') }
        {
            $verbose = [bool]$ReportJson.run.verbose
            foreach ($store in $result.data.stores)
            {
                if ($store.status -eq 'skipped' -or $store.status -eq 'not_present' -or $store.status -eq 'not_collected')
                {
                    continue
                }
                $bannerName = [regex]::Escape($store.displayName)
                $blockMatch = [regex]::Match(
                    $ConsoleText,
                    "(?ms)(?:Analyzing|Skipping) the $bannerName Firewall Policy Store\r?\n\*{10,}(?<body>.*?)(?=\r?\n\*{10,}\r?\n\s*(?:Analyzing|Skipping)|\z)"
                )
                if (-not $blockMatch.Success)
                {
                    $mismatches.Add("Console missing store section for $($store.displayName).")
                    continue
                }
                $body = $blockMatch.Groups['body'].Value

                if (-not $store.PSObject.Properties['ruleDetails'])
                {
                    continue
                }

                if ($null -ne $store.ruleDetails)
                {
                    $rd = $store.ruleDetails
                    if ($body -match 'count of rules with no errors:\s*(\d+)\s*\(out of a total of\s*(\d+)\s*rules\)')
                    {
                        $cNoErr = [int]$Matches[1]
                        $cTotal = [int]$Matches[2]
                        $jNoErr = [int]$rd.totalRuleCount - [int]$rd.errorRuleCount
                        if ($cTotal -ne [int]$rd.totalRuleCount) { & $addMismatch "$($store.store).totalRuleCount" $rd.totalRuleCount $cTotal }
                        if ($cNoErr -ne $jNoErr) { & $addMismatch "$($store.store).noErrorCount" $jNoErr $cNoErr }
                    }
                    else
                    {
                        $mismatches.Add("$($store.store): missing rule status summary line.")
                    }
                }

                if ($null -ne $store.applicationAnalysis -and $store.applicationAnalysis.status -ne 'skipped')
                {
                    $aa = $store.applicationAnalysis
                    $hasFindings = ($aa.missingApplicationRuleCount -gt 0 -or $aa.serviceProfileVariableRuleCount -gt 0 -or $aa.uncheckedApplicationRuleCount -gt 0)
                    if ($verbose -or $hasFindings)
                    {
                        if ($body -match 'count of rules with an application exe:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$aa.applicationRuleCount) { & $addMismatch "$($store.store).applicationRuleCount" $aa.applicationRuleCount $Matches[1] }
                        }
                        else { $mismatches.Add("$($store.store): missing applicationRuleCount line.") }

                        if ($body -match 'count of rules with an application exe referencing non-existing file:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$aa.missingApplicationRuleCount) { & $addMismatch "$($store.store).missingApplicationRuleCount" $aa.missingApplicationRuleCount $Matches[1] }
                        }
                        else { $mismatches.Add("$($store.store): missing missingApplicationRuleCount line.") }
                    }
                }

                if ($null -ne $store.packageAnalysis -and $store.packageAnalysis.status -ne 'failed')
                {
                    $pa = $store.packageAnalysis
                    if ($body -match 'count of rules with a package ID:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.packageIdRuleCount) { & $addMismatch "$($store.store).packageIdRuleCount" $pa.packageIdRuleCount $Matches[1] }
                    }
                    else { $mismatches.Add("$($store.store): missing packageIdRuleCount line.") }

                    if ($body -match 'count of rules with a package ID referencing a non-existing package:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.missingPackageIdRuleCount) { & $addMismatch "$($store.store).missingPackageIdRuleCount" $pa.missingPackageIdRuleCount $Matches[1] }
                    }

                    if ($body -match 'count of rules with a package family name:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.packageFamilyNameRuleCount) { & $addMismatch "$($store.store).packageFamilyNameRuleCount" $pa.packageFamilyNameRuleCount $Matches[1] }
                    }

                    if ($body -match 'count of rules with a package family name not matching an installed package:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.missingPackageFamilyNameRuleCount) { & $addMismatch "$($store.store).missingPackageFamilyNameRuleCount" $pa.missingPackageFamilyNameRuleCount $Matches[1] }
                    }

                    if ($body -match 'of which have the shape of a package family name[^:]*:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.missingPackageFamilyNameShapeRuleCount) { & $addMismatch "$($store.store).missingPackageFamilyNameShapeRuleCount" $pa.missingPackageFamilyNameShapeRuleCount $Matches[1] }
                    }

                    if ($body -match 'count of rules matching a registered AppContainer[^:]*:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$pa.matchedAppContainerRuleCount) { & $addMismatch "$($store.store).matchedAppContainerRuleCount" $pa.matchedAppContainerRuleCount $Matches[1] }
                    }
                }

                if ($null -ne $store.packageReferenceAnalysis)
                {
                    foreach ($cat in $store.packageReferenceAnalysis.categories)
                    {
                        if ($cat.category -eq 'package_id_without_family_name' -and $body -match 'count of rules with a package ID and no package family name:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$cat.count) { & $addMismatch "$($store.store).packageIdWithoutFamilyName" $cat.count $Matches[1] }
                        }
                        if ($cat.category -eq 'package_like_name' -and $body -match 'count of rules with no package ID or package family name but a package-like name:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$cat.count) { & $addMismatch "$($store.store).packageLikeName" $cat.count $Matches[1] }
                        }
                    }
                }

                if ($null -ne $store.userAnalysis)
                {
                    $ua = $store.userAnalysis
                    if ($body -match 'Summary of user analysis of firewall rules:\r?\n\s*-\s*count of rules:\s*(\d+)')
                    {
                        if ([int]$Matches[1] -ne [int]$ua.ruleCount) { & $addMismatch "$($store.store).userAnalysis.ruleCount" $ua.ruleCount $Matches[1] }
                    }
                    else { $mismatches.Add("$($store.store): missing userAnalysis ruleCount line.") }
                }

                if ($null -ne $store.duplicateAnalysis)
                {
                    $da = $store.duplicateAnalysis
                    if ($verbose -or $da.duplicateSetCount -gt 0)
                    {
                        if ($body -match 'count of sets of duplicate rules:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$da.duplicateSetCount) { & $addMismatch "$($store.store).duplicateSetCount" $da.duplicateSetCount $Matches[1] }
                        }
                        else { $mismatches.Add("$($store.store): missing duplicateSetCount line.") }

                        if ($body -match 'count of rules in sets of duplicate rules:\s*(\d+)')
                        {
                            if ([int]$Matches[1] -ne [int]$da.duplicateRuleCount) { & $addMismatch "$($store.store).duplicateRuleCount" $da.duplicateRuleCount $Matches[1] }
                        }
                    }
                }

                if ($null -ne $store.inboundRuleAnalysis)
                {
                    $headingMap = @{
                        'private_only'         = 'Private profile only inbound allow rules:\s*(\d+)'
                        'includes_domain'      = 'Domain profile \(exclusive of the Public profile\) inbound allow rules:\s*(\d+)'
                        'includes_public'      = 'Public profiles \(in combination with any other profile\) inbound allow rules:\s*(\d+)'
                        'equivalent_to_public' = 'Equivalent to Public \(Private or Domain rules that match a Public rule\) inbound allow rules:\s*(\d+)'
                    }
                    foreach ($grp in $store.inboundRuleAnalysis.groups)
                    {
                        if ($grp.ruleCount -eq 0) { continue }
                        $rx = $headingMap[$grp.classification]
                        if ($rx -and $body -match $rx)
                        {
                            if ([int]$Matches[1] -ne [int]$grp.ruleCount) { & $addMismatch "$($store.store).inbound[$($grp.classification)].ruleCount" $grp.ruleCount $Matches[1] }
                        }
                        elseif ($rx)
                        {
                            $mismatches.Add("$($store.store): missing inbound group heading $($grp.classification).")
                        }
                    }
                }

                if ($null -ne $store.cleanup)
                {
                    $cl = $store.cleanup
                    if ($null -ne $cl.PSObject.Properties['remainingDuplicateSetCount'])
                    {
                        if ($body -match 'After cleanup: count of sets of duplicate rules remaining:\s*(\d+)\s*\(rules in them:\s*(\d+)\)')
                        {
                            if ([int]$Matches[1] -ne [int]$cl.remainingDuplicateSetCount) { & $addMismatch "$($store.store).remainingDuplicateSetCount" $cl.remainingDuplicateSetCount $Matches[1] }
                            if ([int]$Matches[2] -ne [int]$cl.remainingDuplicateRuleCount) { & $addMismatch "$($store.store).remainingDuplicateRuleCount" $cl.remainingDuplicateRuleCount $Matches[2] }
                        }
                        else { $mismatches.Add("$($store.store): missing remainingDuplicate line.") }
                    }
                }
            }
        }
    }

    return [pscustomobject]@{
        Passed     = ($mismatches.Count -eq 0)
        Mismatches = @($mismatches)
    }
}

function Export-FirewallBaselineState
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ExportPath
    )

    if (Test-Path -LiteralPath $ExportPath)
    {
        Remove-Item -LiteralPath $ExportPath -Force
    }
    $out = & netsh advfirewall export $ExportPath 2>&1
    if ($LASTEXITCODE -ne 0)
    {
        throw "netsh advfirewall export failed ($LASTEXITCODE): $($out -join ' ')"
    }
    return $ExportPath
}

function Get-NonTestFirewallRuleKeys
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TestGroup
    )

    $keys = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in (Get-NetFirewallRule -All | Sort-Object Name))
    {
        if ($rule.Group -eq $TestGroup)
        {
            continue
        }
        $keys.Add("$($rule.Name)|$($rule.DisplayName)|$($rule.Group)|$($rule.Enabled)|$($rule.Direction)|$($rule.Action)|$($rule.Profile)")
    }
    return @($keys)
}

function Test-IsInboxAppxAutoProvisionedDiff
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SideIndicator,
        [Parameter(Mandatory)]
        [string]$RuleKeyOrName,
        [AllowEmptyCollection()]
        [string[]]$InstalledAppxFamilyNames = @()
    )

    if ($SideIndicator -cne '=>')
    {
        return $false
    }

    if ([string]::IsNullOrWhiteSpace($RuleKeyOrName) -or ($RuleKeyOrName -match '(?i)FwdE2E|FwDiagnoseE2E|fwde2e'))
    {
        return $false
    }

    $ruleName = ($RuleKeyOrName -split '\|', 2)[0]
    if ([string]::IsNullOrWhiteSpace($ruleName))
    {
        return $false
    }

    if ($ruleName -notmatch '^(?<pfn>[A-Za-z0-9.-]+_[a-z0-9]{13})S-1-5-21-[\d-]+-(?:In|Out)-Allow-(?:AllCapabilities|ServerCapability)$')
    {
        return $false
    }

    $pfn = $Matches['pfn']
    if ($null -eq $InstalledAppxFamilyNames -or $InstalledAppxFamilyNames.Count -eq 0)
    {
        return $false
    }

    $installedSet = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($InstalledAppxFamilyNames | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    return $installedSet.Contains($pfn)
}

function Compare-FirewallBaselineState
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$BeforeKeys,
        [Parameter(Mandatory)]
        [string]$TestGroup,
        [Parameter(Mandatory)]
        [string]$BeforeWfwPath,
        [Parameter(Mandatory)]
        [string]$AfterWfwPath,
        [AllowEmptyCollection()]
        [string[]]$AfterKeys,
        [int]$RemainingTestRuleCount,
        [AllowEmptyCollection()]
        [string[]]$InstalledAppxFamilyNames = @()
    )

    $effectiveAfterKeys = if ($PSBoundParameters.ContainsKey('AfterKeys'))
    {
        @($AfterKeys)
    }
    else
    {
        @(Get-NonTestFirewallRuleKeys -TestGroup $TestGroup)
    }

    $remainingCount = if ($PSBoundParameters.ContainsKey('RemainingTestRuleCount'))
    {
        $RemainingTestRuleCount
    }
    else
    {
        @(Get-NetFirewallRule -Group $TestGroup -ErrorAction SilentlyContinue).Count
    }

    $diff = @(Compare-Object -ReferenceObject @($BeforeKeys) -DifferenceObject @($effectiveAfterKeys) | Where-Object { $null -ne $_ })
    $unexpectedDiffs = [System.Collections.Generic.List[object]]::new()
    $inboxAppxAutoProvisionedDiffs = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $diff)
    {
        if (Test-IsInboxAppxAutoProvisionedDiff -SideIndicator ([string]$d.SideIndicator) -RuleKeyOrName ([string]$d.InputObject) -InstalledAppxFamilyNames $InstalledAppxFamilyNames)
        {
            $inboxAppxAutoProvisionedDiffs.Add($d)
        }
        else
        {
            $unexpectedDiffs.Add($d)
        }
    }

    $wfwHashMatch = $false
    if ((Test-Path -LiteralPath $BeforeWfwPath) -and (Test-Path -LiteralPath $AfterWfwPath))
    {
        $h1 = (Get-FileHash -LiteralPath $BeforeWfwPath -Algorithm SHA256).Hash
        $h2 = (Get-FileHash -LiteralPath $AfterWfwPath -Algorithm SHA256).Hash
        $wfwHashMatch = ($h1 -eq $h2)
    }

    return [pscustomobject]@{
        Passed                        = ($unexpectedDiffs.Count -eq 0 -and $remainingCount -eq 0)
        RemainingTestRules            = $remainingCount
        RuleDiffs                     = @($unexpectedDiffs)
        InboxAppxAutoProvisionedDiffs = @($inboxAppxAutoProvisionedDiffs)
        WfwSha256Identical            = $wfwHashMatch
    }
}

function Merge-E2EResultsAndSummary
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ArtifactDir,
        [Parameter(Mandatory)]
        [string]$RunGuid,
        [AllowEmptyCollection()]
        [object[]]$UpsertRecords = @()
    )

    if (-not (Test-Path -LiteralPath $ArtifactDir -PathType Container))
    {
        $null = New-Item -ItemType Directory -Path $ArtifactDir -Force
    }

    $resultsPath = Join-Path $ArtifactDir 'results.json'
    $mergedList = [System.Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $resultsPath -PathType Leaf)
    {
        $rawResults = Get-Content -LiteralPath $resultsPath -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrWhiteSpace($rawResults))
        {
            $parsed = $rawResults | ConvertFrom-Json
            foreach ($item in @($parsed))
            {
                if ($null -ne $item) { $mergedList.Add($item) }
            }
        }
    }

    foreach ($rec in @($UpsertRecords))
    {
        if ($null -eq $rec) { continue }
        $recId = [string]$rec.id
        $replaced = $false
        for ($i = 0; $i -lt $mergedList.Count; $i++)
        {
            if ([string]$mergedList[$i].id -eq $recId)
            {
                $mergedList[$i] = $rec
                $replaced = $true
                break
            }
        }
        if (-not $replaced)
        {
            $mergedList.Add($rec)
        }
    }

    # Preserve Core scenarios in canonical order (F-AC before S-R1/S-M1) followed by S-EV1..S-EV4 in numeric order
    $coreRankMap = @{
        'WOW64-x64'         = 10
        'WOW64-x86'         = 20
        'S-H1'              = 30
        'S-P1'              = 40
        'S-C1'              = 50
        'Gate5-BaseHead'    = 60
        'F-AC'              = 70
        'A4-Fixtures'       = 80
        'S-R1'                     = 85
        'S-R1-normal'              = 90
        'S-R1-verbose'             = 100
        'WOW64-AnalyzeRulesParity' = 102
        'S-W1'                     = 105
        'S-W1-normal'       = 110
        'S-W1-verbose'      = 120
        'S-M1-precondition' = 130
        'S-M1'              = 140
        'S-M2'              = 150
    }
    $coreRecords = [System.Collections.Generic.List[object]]::new()
    $evRecords = [System.Collections.Generic.List[object]]::new()
    $coreIndex = 0
    foreach ($item in $mergedList)
    {
        if ([string]$item.id -match '^S-EV(\d+)$')
        {
            $evRecords.Add([pscustomobject]@{ Order = [int]$Matches[1]; Record = $item })
        }
        else
        {
            $idKey = [string]$item.id
            $rank = if ($coreRankMap.ContainsKey($idKey)) { $coreRankMap[$idKey] } else { 1000 }
            $coreRecords.Add([pscustomobject]@{ Rank = $rank; Index = $coreIndex; Record = $item })
            $coreIndex++
        }
    }
    $ordered = [System.Collections.Generic.List[object]]::new()
    foreach ($c in ($coreRecords | Sort-Object Rank, Index)) { $ordered.Add($c.Record) }
    foreach ($e in ($evRecords | Sort-Object Order)) { $ordered.Add($e.Record) }

    ConvertTo-Json -InputObject @($ordered) -Depth 10 | Set-Content -LiteralPath $resultsPath -Encoding utf8NoBOM

    $summaryLines = [System.Collections.Generic.List[string]]::new()
    $summaryLines.Add("# FwDiagnose E2E Summary ($RunGuid)")
    $summaryLines.Add('')
    $summaryLines.Add('| Scenario | Status | Exit | Validation | Agreement | Notes |')
    $summaryLines.Add('|---|---|---|---|---|---|')
    foreach ($r in $ordered)
    {
        $valCell = ([string]$r.validationResult) -replace '[\r\n]+', ' ' -replace '\|', '/'
        $agrCell = ([string]$r.agreementResult) -replace '[\r\n]+', ' ' -replace '\|', '/'
        $notesCell = ([string]$r.notes) -replace '[\r\n]+', ' ' -replace '\|', '/'
        $summaryLines.Add("| $($r.id) | $($r.status) | $($r.exitCode) | $valCell | $agrCell | $notesCell |")
    }

    $cleanupPath = Join-Path $ArtifactDir 'cleanup.json'
    if (Test-Path -LiteralPath $cleanupPath -PathType Leaf)
    {
        $cleanupRaw = Get-Content -LiteralPath $cleanupPath -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrWhiteSpace($cleanupRaw))
        {
            $cleanupObj = $cleanupRaw | ConvertFrom-Json
            if ($null -ne $cleanupObj -and $null -ne $cleanupObj.PSObject.Properties['passed'])
            {
                $summaryLines.Add('')
                $summaryLines.Add("Cleanup passed: $($cleanupObj.passed)")
            }
        }
    }

    $summaryPath = Join-Path $ArtifactDir 'summary.md'
    $summaryLines | Set-Content -LiteralPath $summaryPath -Encoding utf8NoBOM

    return [pscustomobject]@{
        ResultsPath = $resultsPath
        SummaryPath = $summaryPath
        Count       = $ordered.Count
    }
}

function New-E2EManifestApprovals
{
    [CmdletBinding()]
    param(
        [hashtable]$Approvals = @{},
        [hashtable]$SwitchStates = @{},
        [string]$DefaultDate = ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    )

    $result = [ordered]@{}
    if ($null -ne $Approvals -and $Approvals.Count -gt 0)
    {
        foreach ($k in $Approvals.Keys)
        {
            $result[$k] = $Approvals[$k]
        }
    }

    foreach ($key in @('A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8'))
    {
        $approved = if ($SwitchStates.ContainsKey($key)) { [bool]$SwitchStates[$key] } else { $false }
        $entryDate = $DefaultDate
        if ($null -ne $Approvals -and $Approvals.ContainsKey($key))
        {
            $existing = $Approvals[$key]
            if ($existing -is [System.Collections.IDictionary] -and $existing.Contains('date') -and -not [string]::IsNullOrWhiteSpace([string]$existing['date']))
            {
                $entryDate = [string]$existing['date']
            }
            elseif ($null -ne $existing -and $existing.PSObject.Properties['date'] -and -not [string]::IsNullOrWhiteSpace([string]$existing.date))
            {
                $entryDate = [string]$existing.date
            }
        }
        $result[$key] = [ordered]@{
            approved = $approved
            date     = $entryDate
        }
    }

    return $result
}

function Get-ShieldsUpBaseline
{
    [CmdletBinding()]
    param()

    $profiles = @{}
    foreach ($p in (Get-NetFirewallProfile))
    {
        $profiles[$p.Name] = [bool]$p.DefaultInboundAction -and ($p.AllowInboundRules -eq 'False')
    }
    # Use INetFwPolicy2 COM object to match ShieldsUpChange.cpp exact BlockAllInboundTraffic property
    $fwPolicy = New-Object -ComObject HNetCfg.FwPolicy2
    $result = [ordered]@{}
    $map = @{ Domain = 1; Private = 2; Public = 4 }
    foreach ($name in @('Domain', 'Private', 'Public'))
    {
        $result[$name] = [bool]$fwPolicy.BlockAllInboundTraffic($map[$name])
    }
    return $result
}

function Restore-ShieldsUpBaseline
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Baseline
    )

    $fwPolicy = New-Object -ComObject HNetCfg.FwPolicy2
    $map = @{ Domain = 1; Private = 2; Public = 4 }
    foreach ($name in @('Domain', 'Private', 'Public'))
    {
        $fwPolicy.BlockAllInboundTraffic($map[$name]) = [bool]$Baseline[$name]
    }
    $after = Get-ShieldsUpBaseline
    $mismatches = @()
    foreach ($name in @('Domain', 'Private', 'Public'))
    {
        if ($after[$name] -ne [bool]$Baseline[$name])
        {
            $mismatches += "$name expected=$($Baseline[$name]) actual=$($after[$name])"
        }
    }
    return [pscustomobject]@{
        Passed     = ($mismatches.Count -eq 0)
        Mismatches = $mismatches
        After      = $after
    }
}

Export-ModuleMember -Function @(
    'Test-E2EHarnessNoForbiddenFlags',
    'New-E2ERuleFixtureSpec',
    'New-E2EWfpFixtureSpec',
    'Resolve-PromptIdentityMatch',
    'Invoke-PromptController',
    'Compare-ConsoleJson',
    'Export-FirewallBaselineState',
    'Get-NonTestFirewallRuleKeys',
    'Test-IsInboxAppxAutoProvisionedDiff',
    'Compare-FirewallBaselineState',
    'Merge-E2EResultsAndSummary',
    'New-E2EManifestApprovals',
    'Get-ShieldsUpBaseline',
    'Restore-ShieldsUpBaseline'
)
