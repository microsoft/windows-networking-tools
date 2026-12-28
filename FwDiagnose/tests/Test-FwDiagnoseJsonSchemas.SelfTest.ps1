#Requires -Version 7.4

<#
.SYNOPSIS
    Self-test for Test-FwDiagnoseJsonSchemas.ps1 (see FwDiagnose\TESTING.md).

.DESCRIPTION
    Purpose:
        Standalone black-box self-test runner (not intended to be dot-sourced; also invoked by
        Test-FwDiagnoseJsonSchemas.ps1 -SelfTest). Runs the validator on isolated copies of the schemas and
        coverage manifest, once unchanged and then once per deliberate break, verifying that the unchanged copy
        passes and each break fails with a matching FAIL line. Covers tester behaviors 3, 4, 5, 6, 12
        (uint64String lexical bounds), 23 (where-clause code condition), real-report coverage exclusion,
        and -ReportsOnly mode cases.

    Preconditions:
        - PowerShell 7.4 or later on Windows; uses only built-in cmdlets (Test-Json) and .NET System.Text.Json.
        - No elevation or administrator privileges required; no network access required.
        - Mandatory -ValidatorPath points to an existing Test-FwDiagnoseJsonSchemas.ps1.
        - Shipped schemas at -SchemaPath (default: ..\schemas), coverage manifest at -ManifestPath
          (default: schema-coverage.json), and built ProfileJsonReportTests.exe at -TestExe
          (default: <repo>\x64\Debug\ProfileJsonReportTests.exe) all exist.

    Post-conditions:
        - Prints one PASS or FAIL line per self-test case and exits with the count of failed cases (0 when all pass).
        - Runs -TestExe once into a temporary folder under [IO.Path]::GetTempPath() with FWDIAGNOSE_JSON_CAPTURE_DIR
          set, restoring the environment variable in a finally block.
        - Writes nothing outside its temporary folder and deletes that temporary folder in a finally block; leaves no
          background processes or jobs running.

.PARAMETER ValidatorPath
    The validator, tests\Test-FwDiagnoseJsonSchemas.ps1.

.PARAMETER SchemaPath
    The schema folder to copy; the default is ..\schemas next to the validator.

.PARAMETER ManifestPath
    The coverage manifest to copy; the default is schema-coverage.json next to the validator.

.PARAMETER TestExe
    ProfileJsonReportTests.exe; the default is <repo>\x64\Debug\ProfileJsonReportTests.exe.

.OUTPUTS
    One line per case, PASS or FAIL; the exit code is the number of failed cases.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ValidatorPath,
    [string] $SchemaPath,
    [string] $ManifestPath,
    [string] $TestExe
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ValidatorPath = (Resolve-Path -LiteralPath $ValidatorPath).Path
$testsFolder = Split-Path -Parent $ValidatorPath
if (-not $SchemaPath) { $SchemaPath = Join-Path $testsFolder '..\schemas' }
if (-not $ManifestPath) { $ManifestPath = Join-Path $testsFolder 'schema-coverage.json' }
if (-not $TestExe) { $TestExe = Join-Path $testsFolder '..\..\x64\Debug\ProfileJsonReportTests.exe' }
$SchemaPath = (Resolve-Path -LiteralPath $SchemaPath).Path
$ManifestPath = (Resolve-Path -LiteralPath $ManifestPath).Path
$TestExe = (Resolve-Path -LiteralPath $TestExe).Path

$schemaBase = 'https://github.com/microsoft/windows-networking-tools/FwDiagnose/schemas/'
$rootFile = 'fwdiagnose-report.schema.json'
$commonFile = 'common.schema.json'

$work = Join-Path ([IO.Path]::GetTempPath()) "fwd-schema-selftest-$PID"
if (Test-Path -LiteralPath $work) { throw "The self-test folder $work already exists." }
$null = New-Item -ItemType Directory -Path $work

$script:failures = 0
$script:caseNumber = 0

function Write-CaseResult([string] $name, [bool] $passed, [string] $detail) {
    if ($passed) {
        Write-Output "PASS $name"
    }
    else {
        $script:failures++
        Write-Output "FAIL $name $detail"
    }
}

function Read-Json([string] $path) {
    Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -Depth 100
}

function Write-Json([string] $path, $value) {
    $value | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $path -Encoding utf8NoBOM
}

# a fresh copy of the schemas and the manifest, which a case then breaks
function New-Fixture {
    $script:caseNumber++
    $folder = Join-Path $work ('case{0:D2}' -f $script:caseNumber)
    $schemas = Join-Path $folder 'schemas'
    $null = New-Item -ItemType Directory -Path $schemas
    foreach ($file in Get-ChildItem -LiteralPath $SchemaPath -Filter '*.schema.json' -File) {
        Copy-Item -LiteralPath $file.FullName -Destination $schemas
    }
    $manifest = Join-Path $folder 'schema-coverage.json'
    Copy-Item -LiteralPath $ManifestPath -Destination $manifest
    [pscustomobject]@{ Folder = $folder; Schemas = $schemas; Manifest = $manifest }
}

# reportPath, when given, is one folder or file of real reports for -ReportPath
function Invoke-Validator($fixture, [string] $reportPath, [switch] $ReportsOnly, [switch] $IncludeCapturePath) {
    $arguments = @(
        '-SchemaPath', $fixture.Schemas,
        '-ManifestPath', $fixture.Manifest,
        '-TestExe', $TestExe,
        '-WorkPath', (Join-Path $fixture.Folder 'work'))
    if (-not $ReportsOnly -or $IncludeCapturePath) { $arguments += @('-CapturePath', $captures) }
    if ($ReportsOnly) { $arguments += '-ReportsOnly' }
    if ($reportPath) { $arguments += @('-ReportPath', $reportPath) }
    $output = & pwsh -NoProfile -File $ValidatorPath @arguments 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Lines = @($output) }
}

# the validator must exit nonzero with a FAIL line that contains every token
function Test-Rejected([string] $name, $fixture, [string[]] $tokens, [string] $reportPath, [switch] $ReportsOnly, [switch] $IncludeCapturePath) {
    $result = Invoke-Validator $fixture $reportPath -ReportsOnly:$ReportsOnly -IncludeCapturePath:$IncludeCapturePath
    $failLines = @($result.Lines | Where-Object { $_ -like 'FAIL *' })
    $named = @($failLines | Where-Object {
            $line = $_
            -not ($tokens | Where-Object { $line -notlike "*$_*" })
        })
    $detail = "exit $($result.ExitCode); no FAIL line names: $($tokens -join ', '); FAIL lines: $($failLines.Count)"
    Write-CaseResult $name ($result.ExitCode -ne 0 -and $named.Count -gt 0) $detail
}

# every node in a parsed schema, depth first, with its JSON pointer
function Get-JsonNodes($node, [string] $pointer = '') {
    [pscustomobject]@{ Node = $node; Pointer = $pointer }
    if ($node -is [System.Collections.IDictionary]) {
        foreach ($key in @($node.Keys)) {
            Get-JsonNodes $node[$key] "$pointer/$($key -replace '~', '~0' -replace '/', '~1')"
        }
    }
    elseif ($node -is [System.Collections.IList]) {
        for ($index = 0; $index -lt $node.Count; $index++) {
            Get-JsonNodes $node[$index] "$pointer/$index"
        }
    }
}

# the root's per-command branch: an allOf item whose if names the command with const
function Get-CommandBranch($root, [string] $command) {
    foreach ($entry in Get-JsonNodes $root) {
        $node = $entry.Node
        if ($node -is [System.Collections.IDictionary] -and $node.Contains('if') -and $node.Contains('then')) {
            $condition = $node['if'] | ConvertTo-Json -Depth 50 -Compress
            if ($condition -like "*`"const`":`"$command`"*" -and $condition -like '*"command"*') {
                $then = $node['then'] | ConvertTo-Json -Depth 50 -Compress
                # the verbosity overlay is also dispatched on command; the structural branch references the
                # command file or is the placeholder
                if ($then -like '*envelope-only*' -or $then -like "*$($command -replace '_', '-').schema.json*") {
                    return $node
                }
            }
        }
    }
    throw "The root has no structural branch for $command."
}

$placeholder = [ordered]@{
    '$comment'   = 'envelope-only: batch 4b'
    'properties' = [ordered]@{ 'data' = [ordered]@{ 'type' = 'object' } }
}

try {
    # one capture folder for every validator run
    $captures = Join-Path $work 'captures'
    $prevJsonCaptureDir = [Environment]::GetEnvironmentVariable('FWDIAGNOSE_JSON_CAPTURE_DIR', 'Process')
    $env:FWDIAGNOSE_JSON_CAPTURE_DIR = $captures
    try {
        $null = & $TestExe
        if ($LASTEXITCODE -ne 0) { throw "$TestExe failed with exit code $LASTEXITCODE." }
    }
    finally {
        if ($null -ne $prevJsonCaptureDir) {
            [Environment]::SetEnvironmentVariable('FWDIAGNOSE_JSON_CAPTURE_DIR', $prevJsonCaptureDir, 'Process')
        }
        else {
            Remove-Item Env:FWDIAGNOSE_JSON_CAPTURE_DIR -ErrorAction SilentlyContinue
        }
    }

    $baseManifest = Read-Json $ManifestPath
    $fullyValidated = @($baseManifest['fullyValidated'])
    $envelopeOnly = @($baseManifest['envelopeOnly'])

    # 3: the shipped schemas and manifest pass; the validator prints a PASS line for every schema file
    $fixture = New-Fixture
    $result = Invoke-Validator $fixture
    $schemaFiles = @(Get-ChildItem -LiteralPath $fixture.Schemas -Filter '*.schema.json' -File | ForEach-Object Name)
    $unlisted = @($schemaFiles | Where-Object {
            $file = $_
            -not ($result.Lines | Where-Object { $_ -like "PASS *$file*" })
        })
    $failLines = @($result.Lines | Where-Object { $_ -like 'FAIL *' })
    Write-CaseResult 'b3-shipped-schemas-pass' ($result.ExitCode -eq 0 -and $failLines.Count -eq 0 -and $unlisted.Count -eq 0) `
        "exit $($result.ExitCode); FAIL lines: $($failLines.Count); no PASS line: $($unlisted -join ', '); first FAIL: $($failLines | Select-Object -First 1)"

    # 3: an $id with another base fails the lint
    $fixture = New-Fixture
    $file = Join-Path $fixture.Schemas $commonFile
    $schema = Read-Json $file
    $schema['$id'] = "https://example.com/schemas/$commonFile"
    Write-Json $file $schema
    Test-Rejected 'b3-wrong-id-base' $fixture @($commonFile)

    # 3: a $schema other than 2020-12 fails the lint
    $fixture = New-Fixture
    $file = Join-Path $fixture.Schemas $commonFile
    $schema = Read-Json $file
    $schema['$schema'] = 'https://json-schema.org/draft/2019-09/schema'
    Write-Json $file $schema
    Test-Rejected 'b3-wrong-draft' $fixture @($commonFile)

    # 4: a typo keyword that the meta-schema accepts fails the keyword allow-list
    $fixture = New-Fixture
    $commandFile = "$($fullyValidated[0] -replace '_', '-').schema.json"
    $file = Join-Path $fixture.Schemas $commandFile
    $schema = Read-Json $file
    $target = Get-JsonNodes $schema | Where-Object {
        $_.Node -is [System.Collections.IDictionary] -and $_.Node.Contains('properties')
    } | Select-Object -First 1
    if (-not $target) { throw "$commandFile has no object with properties." }
    $target.Node['additionalProperty'] = $false
    Write-Json $file $schema
    Test-Rejected 'b4-typo-keyword' $fixture @($commandFile, 'additionalProperty')

    # 5: a $ref to a missing definition fails the bundle step; the reference replaced is one of two or more to the
    # same definition, so no definition becomes unreachable
    $fixture = New-Fixture
    $file = Join-Path $fixture.Schemas $commonFile
    $schema = Read-Json $file
    $references = @(Get-JsonNodes $schema | Where-Object {
            $_.Node -is [System.Collections.IDictionary] -and $_.Node.Contains('$ref') -and $_.Node['$ref'] -like '#/$defs/*'
        })
    $shared = $references | Group-Object { $_.Node['$ref'] } | Where-Object Count -ge 2 | Select-Object -First 1
    if (-not $shared) { throw "$commonFile has no local definition referenced twice." }
    $shared.Group[0].Node['$ref'] = '#/$defs/selfTestMissingDefinition'
    Write-Json $file $schema
    Test-Rejected 'b5-missing-ref' $fixture @('selfTestMissingDefinition')

    # 6: a command in both lists
    $fixture = New-Fixture
    $manifest = Read-Json $fixture.Manifest
    $manifest['envelopeOnly'] = @($envelopeOnly) + $fullyValidated[0]
    Write-Json $fixture.Manifest $manifest
    Test-Rejected 'b6-command-in-both-lists' $fixture @($fullyValidated[0])

    # 6: a command in neither list
    $fixture = New-Fixture
    $manifest = Read-Json $fixture.Manifest
    $dropped = if ($envelopeOnly.Count -gt 0) { $envelopeOnly[0] } else { $fullyValidated[-1] }
    if ($envelopeOnly.Count -gt 0) {
        $manifest['envelopeOnly'] = @($envelopeOnly | Select-Object -Skip 1)
    }
    else {
        $manifest['fullyValidated'] = @($fullyValidated | Select-Object -SkipLast 1)
    }
    Write-Json $fixture.Manifest $manifest
    Test-Rejected 'b6-command-in-neither-list' $fixture @($dropped)

    if ($envelopeOnly.Count -gt 0) {
        $envelopeCommand = $envelopeOnly[0]
        $envelopeFile = "$($envelopeCommand -replace '_', '-').schema.json"

        # 6: an envelopeOnly command with a command file
        $fixture = New-Fixture
        Write-Json (Join-Path $fixture.Schemas $envelopeFile) ([ordered]@{
                '$schema' = 'https://json-schema.org/draft/2020-12/schema'
                '$id'     = "$schemaBase$envelopeFile"
                'type'    = 'object'
            })
        Test-Rejected 'b6-envelope-only-with-command-file' $fixture @($envelopeFile)

        # 6: an envelopeOnly command whose branch is not the placeholder
        $fixture = New-Fixture
        $file = Join-Path $fixture.Schemas $rootFile
        $root = Read-Json $file
        $branch = Get-CommandBranch $root $envelopeCommand
        $branch['then'] = [ordered]@{
            '$comment'   = 'not the placeholder'
            'properties' = [ordered]@{ 'data' = [ordered]@{ 'type' = 'object'; 'minProperties' = 1 } }
        }
        Write-Json $file $root
        Test-Rejected 'b6-envelope-only-not-placeholder' $fixture @($rootFile)

        # 6: with envelopeOnly empty, a remaining placeholder fails
        $fixture = New-Fixture
        $manifest = Read-Json $fixture.Manifest
        $manifest['fullyValidated'] = @($fullyValidated) + @($envelopeOnly)
        $manifest['envelopeOnly'] = @()
        Write-Json $fixture.Manifest $manifest
        Test-Rejected 'b6-empty-envelope-only-with-placeholder' $fixture @($envelopeCommand)
    }
    else {
        Write-CaseResult 'b6-envelope-only-cases' $true '(envelopeOnly is empty; the placeholder cases do not apply)'
    }

    # 6: a fullyValidated command whose branch is the placeholder
    $fixture = New-Fixture
    $file = Join-Path $fixture.Schemas $rootFile
    $root = Read-Json $file
    $branch = Get-CommandBranch $root $fullyValidated[0]
    $branch['then'] = $placeholder
    Write-Json $file $root
    Test-Rejected 'b6-fully-validated-placeholder' $fixture @($rootFile)

    # 6: an unreferenced definition in common, both roots, and a fullyValidated command file
    foreach ($target in @($commonFile, $rootFile, "$($fullyValidated[0] -replace '_', '-').schema.json")) {
        $fixture = New-Fixture
        $file = Join-Path $fixture.Schemas $target
        $schema = Read-Json $file
        if (-not $schema.Contains('$defs')) { $schema['$defs'] = [ordered]@{} }
        $schema['$defs']['selfTestUnused'] = [ordered]@{ 'type' = 'string' }
        Write-Json $file $schema
        Test-Rejected "b6-unreferenced-definition-$($target -replace '\.schema\.json$', '')" $fixture @('selfTestUnused')
    }

    # 12 (A part): uint64String, validated directly against the shipped definition, bundled with its document
    $common = Read-Json (Join-Path $SchemaPath $commonFile)
    if (-not ($common.Contains('$defs') -and $common['$defs'].Contains('uint64String'))) {
        Write-CaseResult 'b12-uint64String' $false "$commonFile has no `$defs/uint64String."
    }
    else {
        $embedded = [ordered]@{}
        foreach ($key in $common.Keys) {
            if ($key -ne '$schema') { $embedded[$key] = $common[$key] }
        }
        $probe = [ordered]@{
            '$schema' = 'https://json-schema.org/draft/2020-12/schema'
            '$id'     = "${schemaBase}selftest-uint64.schema.json"
            '$defs'   = [ordered]@{ '_bundled_common' = $embedded }
            '$ref'    = "$($common['$id'])#/`$defs/uint64String"
        } | ConvertTo-Json -Depth 100
        $accepted = @('"0"', '"18446744073709551614"', '"18446744073709551615"')
        $rejected = @(
            '"18446744073709551616"',
            '"18446744073709551625"',
            '"99999999999999999999"',
            ('"1' + ('0' * 20) + '"'),
            '"00"',
            '"-1"',
            '""',
            '1')
        $wrong = @()
        foreach ($value in $accepted) {
            if (-not (Test-Json -Json $value -Schema $probe -ErrorAction SilentlyContinue)) { $wrong += "rejected $value" }
        }
        foreach ($value in $rejected) {
            if (Test-Json -Json $value -Schema $probe -ErrorAction SilentlyContinue) { $wrong += "accepted $value" }
        }
        Write-CaseResult 'b12-uint64String' ($wrong.Count -eq 0) ($wrong -join '; ')
    }

    # 23: a subject predicate whose where clause drops its code condition fails the lint
    $fixture = New-Fixture
    $manifest = Read-Json $fixture.Manifest
    $predicate = @($manifest['predicates']) | Where-Object {
        $_ -is [System.Collections.IDictionary] -and $_.Contains('where') -and
        $_['instancePath'] -like '*/subject*' -and
        @($_['where'] | Where-Object { $_['path'] -like '*code' }).Count -gt 0
    } | Select-Object -First 1
    if (-not $predicate) {
        Write-CaseResult 'b23-where-omits-code' $false 'The manifest has no subject predicate with a code condition.'
    }
    else {
        $predicate['where'] = @($predicate['where'] | Where-Object { $_['path'] -notlike '*code' })
        Write-Json $fixture.Manifest $manifest
        Test-Rejected 'b23-where-omits-code' $fixture @($predicate['id'])
    }

    # coverage counts only conformance captures: a predicate that only a -ReportPath real report meets fails. The
    # report is a conformance capture with a result diagnostic whose subject has a null profile, which no capture
    # writes; the fixture adds a predicate for it and drops any knownGaps entry for its target.
    $fixture = New-Fixture
    $manifest = Read-Json $fixture.Manifest
    $realOnly = [ordered]@{
        'id'             = 'selftest-real-report-only'
        'schemaLocation' = "$commonFile#/`$defs/profileName"
        'command'        = '*'
        'instancePath'   = '/results/*/diagnostics/*/subject/profile'
        'equals'         = $null
        'where'          = @([ordered]@{ 'path' = '../../code'; 'equals' = 'policy_property_read_failed' })
    }
    $manifest['predicates'] = @($manifest['predicates']) + $realOnly
    $manifest['knownGaps'] = @(@($manifest['knownGaps']) | Where-Object {
            -not ($_['schemaLocation'] -ceq $realOnly['schemaLocation'] -and $_.Contains('value') -and $null -eq $_['value'])
        })
    Write-Json $fixture.Manifest $manifest
    $source = Get-ChildItem -LiteralPath $captures -Filter '*-conformance-analyze-rules-production-complete-summary.json' -File |
        Select-Object -First 1
    if (-not $source) {
        Write-CaseResult 'coverage-real-report-only' $false 'No analyze-rules-production-complete-summary conformance capture.'
    }
    else {
        $report = Read-Json $source.FullName
        $report['results'][0]['status'] = 'partial'
        $report['results'][0]['diagnostics'] = @([ordered]@{
                'severity'  = 'error'
                'code'      = 'policy_property_read_failed'
                'message'   = 'Could not read firewall profile property Name.'
                'operation' = 'IWbemClassObject::Get'
                'subject'   = [ordered]@{ 'property' = 'profile'; 'profile' = $null; 'sourceProperty' = 'Name' }
                'error'     = [ordered]@{ 'domain' = 'hresult'; 'code' = 2147942405; 'hex' = '0x80070005' }
            })
        $reports = Join-Path $fixture.Folder 'reports'
        $null = New-Item -ItemType Directory -Path $reports
        Write-Json (Join-Path $reports 'real-report.json') $report
        Test-Rejected 'coverage-real-report-only' $fixture @($realOnly['id'], 'not met') $reports
    }

    # -ReportsOnly: validates -ReportPath while skipping capture validation, mutations, and coverage
    if (-not $source) {
        Write-CaseResult 'reports-only-cases' $false 'No analyze-rules-production-complete-summary conformance capture.'
    }
    else {
        # valid report folder -> PASS with skip NOTE, no mutations/coverage, and no WorkPath created
        $fixture = New-Fixture
        $validDir = Join-Path $fixture.Folder 'reports-valid'
        $null = New-Item -ItemType Directory -Path $validDir
        $validReport = Join-Path $validDir 'valid-report.json'
        Copy-Item -LiteralPath $source.FullName -Destination $validReport
        $result = Invoke-Validator $fixture $validDir -ReportsOnly
        $failLines = @($result.Lines | Where-Object { $_ -like 'FAIL *' })
        $passReport = @($result.Lines | Where-Object { $_ -like "PASS *$validReport*" })
        $skipNote = @($result.Lines | Where-Object { $_ -like 'NOTE -ReportsOnly: skipped capture validation, mutations, and coverage*' })
        $coverageOrMutationNote = @($result.Lines | Where-Object { $_ -like 'NOTE coverage:*' -or $_ -like 'NOTE mutations:*' })
        $workCreated = Test-Path -LiteralPath (Join-Path $fixture.Folder 'work')
        Write-CaseResult 'reports-only-valid' ($result.ExitCode -eq 0 -and $failLines.Count -eq 0 -and $passReport.Count -gt 0 -and $skipNote.Count -gt 0 -and $coverageOrMutationNote.Count -eq 0 -and -not $workCreated) `
            "exit $($result.ExitCode); FAIL lines: $($failLines.Count); report PASS: $($passReport.Count); skip NOTE: $($skipNote.Count); cov/mut NOTE: $($coverageOrMutationNote.Count); workCreated: $workCreated"

        # invalid report -> FAIL naming the report file and rejected property
        $fixture = New-Fixture
        $invalidReport = Join-Path $fixture.Folder 'invalid-report.json'
        $badDoc = Read-Json $source.FullName
        $badDoc['__unknownProperty'] = 1
        Write-Json $invalidReport $badDoc
        Test-Rejected 'reports-only-invalid' $fixture @('invalid-report.json', '__unknownProperty') $invalidReport -ReportsOnly

        # empty report folder -> FAIL naming contains no *.json files
        $fixture = New-Fixture
        $emptyDir = Join-Path $fixture.Folder 'reports-empty'
        $null = New-Item -ItemType Directory -Path $emptyDir
        Test-Rejected 'reports-only-empty-folder' $fixture @('contains no *.json files') $emptyDir -ReportsOnly

        # missing report path -> FAIL naming the report path does not exist
        $fixture = New-Fixture
        $missingReport = Join-Path $fixture.Folder 'missing-report.json'
        Test-Rejected 'reports-only-missing-file' $fixture @('the report path does not exist') $missingReport -ReportsOnly

        # missing -ReportPath -> FAIL naming -ReportsOnly requires -ReportPath
        $fixture = New-Fixture
        Test-Rejected 'reports-only-missing-report-path' $fixture @('-ReportsOnly requires -ReportPath') $null -ReportsOnly

        # -ReportsOnly combined with -CapturePath -> FAIL naming -ReportsOnly cannot be combined with -CapturePath
        $fixture = New-Fixture
        $validSingle = Join-Path $fixture.Folder 'valid-single.json'
        Copy-Item -LiteralPath $source.FullName -Destination $validSingle
        Test-Rejected 'reports-only-with-capture-path' $fixture @('-ReportsOnly cannot be combined with -CapturePath') $validSingle -ReportsOnly -IncludeCapturePath
    }
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

exit $script:failures
