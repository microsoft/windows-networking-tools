#Requires -Version 7.4

<#
.SYNOPSIS
Checks the NetDrop JSON schemas and validates JSON reports and JSONL event streams against them.

.DESCRIPTION
Purpose:
    Standalone validation runner (not intended to be dot-sourced) for NetDrop JSON schemas, synthetic
    conformance/helper report captures, real JSON reports (-ReportPath), live event JSON Lines streams
    (-JsonLinesPath), reports-only validation (-ReportsOnly), and optional black-box self-testing (-SelfTest).
    Runs these steps (see NetDrop\README.md):
      1. Lint each schema in -SchemaPath and the coverage manifest -ManifestPath.
      2. Bundle the schemas in memory, because Test-Json does not resolve a $ref to another file offline.
      3. Run -TestExe with NETDROP_JSON_CAPTURE_DIR set (or read -CapturePath) and validate its captures:
         conformance captures against the full schema, helper captures against the envelope only.
      4. Validate every *.json under -ReportPath (real reports) against the full schema.
      5. Validate every *.jsonl under -JsonLinesPath against netdrop-events-line.schema.json plus
         stream sequence/lifecycle/eventCount/diagnosticCount cross-checks.
      6. Check that mutated copies of the conformance captures are rejected.
      7. Check what the schemas cannot express: every results[].command is in run.requestedCommands.
      8. Check that every coverage predicate in the manifest is met by a conformance capture. Real reports never count.
    When -ReportsOnly is passed, steps 1, 2, 4, 5 (if -JsonLinesPath is also passed), and 7 run; steps 3, 6, and 8
    are skipped and a NOTE line names the skipped steps.

Preconditions:
    - PowerShell 7.4 or later on Windows; uses only built-in cmdlets (Test-Json) and .NET System.Text.Json.
    - No elevation or administrator privileges required; no network access required.
    - Valid schema directory at -SchemaPath and coverage manifest at -ManifestPath.
    - Either an existing capture directory passed via -CapturePath, a built NetDropJsonReportTests.exe at -TestExe,
      -JsonLinesPath alone, or -ReportsOnly with -ReportPath (cannot be combined with -CapturePath; does not
      require -TestExe or -CapturePath).
    - When -SelfTest is specified, sibling script Test-NetDropJsonSchemas.SelfTest.ps1 must exist in $PSScriptRoot.
    - When running -TestExe (without -CapturePath, -JsonLinesPath alone, or -ReportsOnly), -WorkPath must be
      absent, empty, or created by a prior run of this script (containing only .netdrop-schema-validation,
      test-exe.log, and synthetic/).

Post-conditions:
    - Prints one line per check result: "PASS <file>", or "FAIL <file> <JSON pointer> <message>", plus optional
      "NOTE" informational lines and "SUGGEST" draft coverage predicates.
    - Exits 0 when all checks pass; exits 1 on any failure (or propagates the SelfTest exit code when -SelfTest is set).
    - When running -TestExe, recreates -WorkPath containing .netdrop-schema-validation, test-exe.log, and
      synthetic/ captures and leaves them on disk for inspection; restores NETDROP_JSON_CAPTURE_DIR in a finally
      block. When -CapturePath, -JsonLinesPath alone, or -ReportsOnly is provided, writes nothing to disk. Leaves no
      background processes or jobs running.

.PARAMETER SchemaPath
The folder of *.schema.json files. Default: NetDrop\schemas.

.PARAMETER ManifestPath
The coverage manifest. Default: NetDrop\tests\schema-coverage.json.

.PARAMETER TestExe
NetDropJsonReportTests.exe, run with NETDROP_JSON_CAPTURE_DIR=<WorkPath>\synthetic. Its exit code must be 0.

.PARAMETER ReportPath
Real reports: files, or folders searched recursively for *.json.

.PARAMETER JsonLinesPath
Live event JSON Lines files: files, or folders searched recursively for *.jsonl.

.PARAMETER WorkPath
The script's work folder, deleted and recreated each run. The script refuses a folder that holds anything it did not
create: it deletes the folder only when it is empty or holds just its marker file (.netdrop-schema-validation),
test-exe.log and the synthetic capture folder. Default: x64\Debug\netdrop-schema-validation.

.PARAMETER CapturePath
An existing capture folder to validate instead of running -TestExe.

.PARAMETER ReportsOnly
Validates -ReportPath (and -JsonLinesPath if provided) against the linted and bundled schemas without running
-TestExe, loading -CapturePath, running mutations, or checking capture coverage. Requires -ReportPath and cannot be
combined with -CapturePath.

.PARAMETER SelfTest
Runs Test-NetDropJsonSchemas.SelfTest.ps1 against this script and exits with its exit code.
#>
[CmdletBinding()]
param(
    [string]$SchemaPath = (Join-Path $PSScriptRoot '..\schemas'),
    [string]$ManifestPath = (Join-Path $PSScriptRoot 'schema-coverage.json'),
    [string]$TestExe = (Join-Path $PSScriptRoot '..\..\x64\Debug\NetDropJsonReportTests.exe'),
    [string[]]$ReportPath = @(),
    [string[]]$JsonLinesPath = @(),
    [string]$WorkPath = (Join-Path $PSScriptRoot '..\..\x64\Debug\netdrop-schema-validation'),
    [string]$CapturePath,
    [switch]$ReportsOnly,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

if ($SelfTest)
{
    $selfTestPath = Join-Path $PSScriptRoot 'Test-NetDropJsonSchemas.SelfTest.ps1'
    if (-not (Test-Path -LiteralPath $selfTestPath -PathType Leaf))
    {
        Write-Host "FAIL $selfTestPath / the self-test script was not found"
        exit 1
    }
    & $selfTestPath -ValidatorPath $PSCommandPath
    exit $LASTEXITCODE
}

$SchemaBase = 'https://github.com/microsoft/windows-networking-tools/NetDrop/schemas/'
$DraftUri = 'https://json-schema.org/draft/2020-12/schema'
$RootFile = 'netdrop-report.schema.json'
$CommonFile = 'common.schema.json'
$EventsLineFile = 'netdrop-events-line.schema.json'
$PlaceholderComment = 'envelope-only: batch 4b'
$CaptureVariable = 'NETDROP_JSON_CAPTURE_DIR'
$JsonlCaptureVariable = 'NETDROP_JSONL_CAPTURE_DIR'
$WorkMarker = '.netdrop-schema-validation'
$AllowedKeywords = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        '$schema', '$id', '$ref', '$defs', '$comment', 'title', 'description', 'type', 'properties',
        'additionalProperties', 'unevaluatedProperties', 'required', 'items', 'prefixItems', 'minItems', 'maxItems',
        'uniqueItems', 'contains', 'enum', 'const', 'pattern', 'minLength', 'minimum', 'maximum', 'allOf', 'anyOf',
        'oneOf', 'not', 'if', 'then', 'else', 'dependentRequired', 'minProperties', 'maxProperties', 'format'),
    [System.StringComparer]::Ordinal)

$script:FailCount = 0
$script:Docs = [ordered]@{}
$script:Targets = [ordered]@{}
$script:ReachMemo = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

#region Output and shared helpers

function Write-Pass([string]$File)
{
    Write-Host "PASS $File"
}

function Write-Fail([string]$File, [string]$Pointer, [string]$Message)
{
    $script:FailCount++
    if ([string]::IsNullOrEmpty($Pointer))
    {
        $Pointer = '/'
    }
    $Message = $Message -replace '\s+', ' '
    Write-Host "FAIL $File $Pointer $Message"
}

function Write-Note([string]$Message)
{
    Write-Host "NOTE $Message"
}

function Test-IsMap($Value)
{
    return $Value -is [System.Collections.IDictionary]
}

function Test-IsList($Value)
{
    return ($Value -is [System.Collections.IList]) -and ($Value -isnot [string])
}

function ConvertTo-PointerToken([string]$Token)
{
    return $Token.Replace('~', '~0').Replace('/', '~1')
}

function Split-JsonPointer([string]$Pointer)
{
    if ([string]::IsNullOrEmpty($Pointer))
    {
        return , [string[]]@()
    }
    $tokens = $Pointer.Substring(1).Split('/') | ForEach-Object { $_.Replace('~1', '/').Replace('~0', '~') }
    return , [string[]]@($tokens)
}

function Join-JsonPointer([string[]]$Tokens)
{
    if ($Tokens.Count -eq 0)
    {
        return ''
    }
    return '/' + (($Tokens | ForEach-Object { ConvertTo-PointerToken $_ }) -join '/')
}

# A comparable text for a JSON scalar, from a schema (hashtable parse) or an instance (Get-NodeScalar).
function Get-Canonical($Value)
{
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [string]) { return 's:' + $Value }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal])
    {
        return 'n:' + ([double]$Value).ToString('R', [cultureinfo]::InvariantCulture)
    }
    return 'j:' + (ConvertTo-Json -InputObject $Value -Compress -Depth 64)
}

function Get-FactKey($Fact)
{
    return "$($Fact.Path) $($Fact.Op) $(Get-Canonical $Fact.Value)"
}

function Get-CommandFileName([string]$Command)
{
    return ($Command -replace '_', '-') + '.schema.json'
}

#endregion

#region JSON instance helpers (System.Text.Json.Nodes; results are wrapped so PowerShell does not enumerate them)

function Read-JsonNode([string]$Text)
{
    return @{ Node = [System.Text.Json.Nodes.JsonNode]::Parse($Text) }
}

function Get-NodeScalar($Node)
{
    if ($null -eq $Node) { return $null }
    switch ($Node.GetValueKind().ToString())
    {
        'String' { return $Node.GetValue[string]() }
        'Number' { return $Node.GetValue[double]() }
        'True' { return $true }
        'False' { return $false }
        default { return $Node.ToJsonString() }
    }
}

function Get-JsonChild($Node, [string]$Token)
{
    if ($Node -is [System.Text.Json.Nodes.JsonObject])
    {
        if ($Node.ContainsKey($Token))
        {
            return @{ Exists = $true; Node = $Node[$Token] }
        }
    }
    elseif ($Node -is [System.Text.Json.Nodes.JsonArray])
    {
        $index = 0
        if ([int]::TryParse($Token, [ref]$index) -and $index -ge 0 -and $index -lt $Node.Count)
        {
            return @{ Exists = $true; Node = $Node[$index] }
        }
    }
    return @{ Exists = $false; Node = $null }
}

function Get-JsonAt($Root, [string[]]$Segments)
{
    $current = @{ Exists = $true; Node = $Root }
    foreach ($segment in $Segments)
    {
        $current = Get-JsonChild $current.Node $segment
        if (-not $current.Exists)
        {
            break
        }
    }
    return $current
}

function Add-JsonMatches($Node, [string[]]$Template, [int]$Index, [string[]]$Segments, $Found)
{
    if ($Index -eq $Template.Count)
    {
        $Found.Add(@{ Segs = $Segments; Node = $Node })
        return
    }
    $token = $Template[$Index]
    if ($token -eq '*')
    {
        if ($Node -is [System.Text.Json.Nodes.JsonArray])
        {
            for ($i = 0; $i -lt $Node.Count; $i++)
            {
                Add-JsonMatches $Node[$i] $Template ($Index + 1) ([string[]]($Segments + "$i")) $Found
            }
        }
        return
    }
    $child = Get-JsonChild $Node $token
    if ($child.Exists)
    {
        Add-JsonMatches $child.Node $Template ($Index + 1) ([string[]]($Segments + $token)) $Found
    }
}

# Every existing node whose path matches the template, where '*' matches any array index.
function Find-JsonNodes($Root, [string[]]$Template)
{
    $found = [System.Collections.Generic.List[object]]::new()
    Add-JsonMatches $Root $Template 0 ([string[]]@()) $found
    return , $found
}

# Every object, array and scalar under Node, with its concrete path and its template (array indices as '*').
function Add-JsonEntries($Node, [string[]]$Segments, [string[]]$Template, $Entries)
{
    $kind = if ($Node -is [System.Text.Json.Nodes.JsonObject]) { 'object' }
    elseif ($Node -is [System.Text.Json.Nodes.JsonArray]) { 'array' }
    else { 'scalar' }
    $Entries.Add(@{ Segs = $Segments; Template = (Join-JsonPointer $Template); Node = $Node; Kind = $kind })
    if ($kind -eq 'object')
    {
        foreach ($pair in $Node)
        {
            Add-JsonEntries $pair.Value ([string[]]($Segments + $pair.Key)) ([string[]]($Template + $pair.Key)) $Entries
        }
    }
    elseif ($kind -eq 'array')
    {
        for ($i = 0; $i -lt $Node.Count; $i++)
        {
            Add-JsonEntries $Node[$i] ([string[]]($Segments + "$i")) ([string[]]($Template + '*')) $Entries
        }
    }
}

function Get-JsonEntries($Node, [string[]]$Segments)
{
    $entries = [System.Collections.Generic.List[object]]::new()
    $template = [string[]]@($Segments | ForEach-Object { if ($_ -match '^\d+$') { '*' } else { $_ } })
    Add-JsonEntries $Node $Segments $template $entries
    return , $entries
}

function Get-ParentSegments([string[]]$Segments)
{
    if ($Segments.Count -le 1)
    {
        return , [string[]]@()
    }
    return , [string[]]$Segments[0..($Segments.Count - 2)]
}

# Edits a JSON document: 'set' (Value is JSON text), 'remove', or 'append' (Value is JSON text). Returns $true when applied.
function Invoke-JsonEdit($Root, [string]$Op, [string[]]$Segments, [string]$Value)
{
    if ($Op -eq 'append')
    {
        $array = (Get-JsonAt $Root $Segments).Node
        if ($array -isnot [System.Text.Json.Nodes.JsonArray]) { return $false }
        $array.Add([System.Text.Json.Nodes.JsonNode]::Parse($Value))
        return $true
    }
    $parent = (Get-JsonAt $Root (Get-ParentSegments $Segments)).Node
    $last = $Segments[-1]
    if ($parent -is [System.Text.Json.Nodes.JsonObject])
    {
        if ($Op -eq 'remove')
        {
            return $parent.Remove($last)
        }
        $parent[$last] = [System.Text.Json.Nodes.JsonNode]::Parse($Value)
        return $true
    }
    if ($parent -is [System.Text.Json.Nodes.JsonArray])
    {
        $index = [int]$last
        if ($index -ge $parent.Count) { return $false }
        if ($Op -eq 'remove')
        {
            $parent.RemoveAt($index)
            return $true
        }
        $parent[$index] = [System.Text.Json.Nodes.JsonNode]::Parse($Value)
        return $true
    }
    return $false
}

function Test-Document([string]$Text, [string]$Bundle)
{
    $errors = [System.Collections.Generic.List[object]]::new()
    $schemaErrors = $null
    try
    {
        $valid = Test-Json -Json $Text -Schema $Bundle -ErrorVariable schemaErrors -ErrorAction SilentlyContinue
    }
    catch
    {
        $errors.Add(@{ Pointer = '/'; Message = $_.Exception.Message })
        return @{ Valid = $false; Errors = $errors }
    }
    foreach ($schemaError in $schemaErrors)
    {
        $message = "$($schemaError.Exception.Message)"
        if ($message -match "(?s)^The JSON is not valid with the schema: (.*) at '(.*)'$")
        {
            $errors.Add(@{ Pointer = $Matches[2]; Message = $Matches[1] })
        }
        else
        {
            $errors.Add(@{ Pointer = '/'; Message = $message })
        }
    }
    if (-not $valid -and $errors.Count -eq 0)
    {
        $errors.Add(@{ Pointer = '/'; Message = 'Test-Json returned false' })
    }
    return @{ Valid = [bool]$valid; Errors = $errors }
}

#endregion

#region Schema helpers

function Resolve-SchemaRef([string]$File, [string]$Ref)
{
    $hash = $Ref.IndexOf('#')
    $target = if ($hash -lt 0) { $Ref } else { $Ref.Substring(0, $hash) }
    $fragment = if ($hash -lt 0) { '' } else { $Ref.Substring($hash + 1) }
    if ($target -eq '') { $target = $File }
    if ($target.StartsWith($SchemaBase, [System.StringComparison]::Ordinal)) { $target = $target.Substring($SchemaBase.Length) }
    if (-not $script:Docs.Contains($target)) { return $null }
    $node = $script:Docs[$target]
    foreach ($token in (Split-JsonPointer $fragment))
    {
        if ((Test-IsMap $node) -and $node.Contains($token)) { $node = $node[$token] }
        elseif ((Test-IsList $node) -and $token -match '^\d+$' -and [int]$token -lt $node.Count) { $node = $node[[int]$token] }
        else { return $null }
    }
    return @{ File = $target; Pointer = $fragment; Node = $node }
}

# The keys a structural schema declares: its own properties, and those of the schemas it composes by $ref (directly, or as
# an allOf, then or else that is a $ref). Keys named only in a constraint (if, then, not, ...) are not declared.
function Get-DeclaredKeys([string]$File, $Node)
{
    $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    if (-not (Test-IsMap $Node)) { return , $keys }
    if ($Node.Contains('properties')) { foreach ($key in $Node['properties'].Keys) { [void]$keys.Add($key) } }
    foreach ($composed in (Get-ComposedSchemas $File $Node))
    {
        $keys.UnionWith((Get-DeclaredKeys $composed.File $composed.Node))
    }
    return , $keys
}

function Get-ComposedSchemas([string]$File, $Node)
{
    $composed = [System.Collections.Generic.List[object]]::new()
    $refs = [System.Collections.Generic.List[string]]::new()
    if ($Node.Contains('$ref')) { $refs.Add($Node['$ref']) }
    foreach ($element in @($Node['allOf']) + @($Node['then']) + @($Node['else']))
    {
        if ((Test-IsMap $element) -and $element.Contains('$ref')) { $refs.Add($element['$ref']) }
    }
    foreach ($ref in $refs)
    {
        $target = Resolve-SchemaRef $File $ref
        if ($target) { $composed.Add($target) }
    }
    return , $composed
}

function Get-PropertySchema([string]$File, $Node, [string]$Key)
{
    if (-not (Test-IsMap $Node)) { return $null }
    if ($Node.Contains('properties') -and $Node['properties'].Contains($Key))
    {
        return @{ File = $File; Node = $Node['properties'][$Key] }
    }
    foreach ($composed in (Get-ComposedSchemas $File $Node))
    {
        $found = Get-PropertySchema $composed.File $composed.Node $Key
        if ($found) { return $found }
    }
    return $null
}

function Get-ItemsSchema([string]$File, $Node)
{
    if (-not (Test-IsMap $Node)) { return $null }
    if ($Node.Contains('items')) { return @{ File = $File; Node = $Node['items'] } }
    foreach ($composed in (Get-ComposedSchemas $File $Node))
    {
        $found = Get-ItemsSchema $composed.File $composed.Node
        if ($found) { return $found }
    }
    return $null
}

function Test-KeywordAllowList([string]$File, $Node, [string]$Pointer)
{
    if ($Node -is [bool]) { return }
    if (-not (Test-IsMap $Node))
    {
        Write-Fail $File $Pointer 'a subschema must be an object or a boolean'
        return
    }
    foreach ($key in @($Node.Keys))
    {
        $childPointer = $Pointer + '/' + (ConvertTo-PointerToken $key)
        if (-not $AllowedKeywords.Contains($key))
        {
            Write-Fail $File $childPointer "keyword '$key' is not on the allow-list"
            continue
        }
        $value = $Node[$key]
        if ($key -ceq 'properties' -or $key -ceq '$defs')
        {
            foreach ($name in @($value.Keys)) { Test-KeywordAllowList $File $value[$name] ($childPointer + '/' + (ConvertTo-PointerToken $name)) }
        }
        elseif ($key -cin 'items', 'not', 'if', 'then', 'else', 'contains', 'additionalProperties', 'unevaluatedProperties')
        {
            Test-KeywordAllowList $File $value $childPointer
        }
        elseif ($key -cin 'allOf', 'anyOf', 'oneOf', 'prefixItems')
        {
            for ($i = 0; $i -lt $value.Count; $i++) { Test-KeywordAllowList $File $value[$i] "$childPointer/$i" }
        }
    }
}

# A constraint (an allOf element, if, then, else or not) may only name keys its structural schema declares. A constraint
# that itself composes a schema by $ref (a per-code subject, say) also declares that schema's keys, for itself and for the
# constraints nested in it; its own properties never declare a key.
function Test-ConstraintKeys([string]$File, $Constraint, [string]$Pointer, [string]$SchemaFile, $Schema)
{
    Test-ConstraintKeysIn $File $Constraint $Pointer @(@{ File = $SchemaFile; Node = $Schema; RefOnly = $false })
}

function Get-SourceKeys($Source)
{
    if (-not $Source.RefOnly) { return , (Get-DeclaredKeys $Source.File $Source.Node) }
    $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    if (Test-IsMap $Source.Node)
    {
        foreach ($composed in (Get-ComposedSchemas $Source.File $Source.Node)) { $keys.UnionWith((Get-DeclaredKeys $composed.File $composed.Node)) }
    }
    return , $keys
}

function Get-SourceChildren($Sources, [string]$Key, [bool]$Items)
{
    $children = [System.Collections.Generic.List[object]]::new()
    foreach ($source in $Sources)
    {
        if (-not (Test-IsMap $source.Node)) { continue }
        if ($source.RefOnly)
        {
            if ($Items -and $source.Node.Contains('items')) { $children.Add(@{ File = $source.File; Node = $source.Node['items']; RefOnly = $true }) }
            if (-not $Items -and $source.Node.Contains('properties') -and $source.Node['properties'].Contains($Key))
            {
                $children.Add(@{ File = $source.File; Node = $source.Node['properties'][$Key]; RefOnly = $true })
            }
            foreach ($composed in (Get-ComposedSchemas $source.File $source.Node))
            {
                $found = if ($Items) { Get-ItemsSchema $composed.File $composed.Node } else { Get-PropertySchema $composed.File $composed.Node $Key }
                if ($found) { $children.Add(@{ File = $found.File; Node = $found.Node; RefOnly = $false }) }
            }
        }
        else
        {
            $found = if ($Items) { Get-ItemsSchema $source.File $source.Node } else { Get-PropertySchema $source.File $source.Node $Key }
            if ($found) { $children.Add(@{ File = $found.File; Node = $found.Node; RefOnly = $false }) }
        }
    }
    return , $children
}

function Test-ConstraintKeysIn([string]$File, $Constraint, [string]$Pointer, $Sources)
{
    if (-not (Test-IsMap $Constraint)) { return }
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($source in $Sources) { $all.Add($source) }
    $all.Add(@{ File = $File; Node = $Constraint; RefOnly = $true })
    $declared = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($source in $all) { $declared.UnionWith((Get-SourceKeys $source)) }
    foreach ($key in @($Constraint['required']))
    {
        if ($null -ne $key -and -not $declared.Contains($key)) { Write-Fail $File "$Pointer/required" "names undeclared key '$key'" }
    }
    if ($Constraint.Contains('dependentRequired'))
    {
        foreach ($key in $Constraint['dependentRequired'].Keys)
        {
            foreach ($name in @($key) + @($Constraint['dependentRequired'][$key]))
            {
                if (-not $declared.Contains($name)) { Write-Fail $File "$Pointer/dependentRequired" "names undeclared key '$name'" }
            }
        }
    }
    if ($Constraint.Contains('properties'))
    {
        foreach ($key in $Constraint['properties'].Keys)
        {
            $childPointer = "$Pointer/properties/" + (ConvertTo-PointerToken $key)
            if (-not $declared.Contains($key))
            {
                Write-Fail $File $childPointer "constrains undeclared key '$key'"
                continue
            }
            $children = Get-SourceChildren $Sources $key $false
            if ($children.Count -gt 0) { Test-ConstraintKeysIn $File $Constraint['properties'][$key] $childPointer $children }
        }
    }
    if ($Constraint.Contains('items'))
    {
        $children = Get-SourceChildren $Sources '' $true
        if ($children.Count -gt 0) { Test-ConstraintKeysIn $File $Constraint['items'] "$Pointer/items" $children }
    }
    foreach ($keyword in 'allOf', 'anyOf', 'oneOf')
    {
        $elements = @($Constraint[$keyword])
        for ($i = 0; $i -lt $elements.Count; $i++)
        {
            if ($null -ne $elements[$i]) { Test-ConstraintKeysIn $File $elements[$i] "$Pointer/$keyword/$i" $all }
        }
    }
    foreach ($keyword in 'not', 'if', 'then', 'else')
    {
        if ($Constraint.Contains($keyword)) { Test-ConstraintKeysIn $File $Constraint[$keyword] "$Pointer/$keyword" $all }
    }
}

# Closure: a structural subschema with properties closes them, unless it is a *Base definition meant to be extended.
function Test-Structural([string]$File, $Node, [string]$Pointer, [bool]$IsBase)
{
    if (-not (Test-IsMap $Node)) { return }
    if ($Node.Contains('properties') -and -not $IsBase)
    {
        $closed = ($Node['additionalProperties'] -is [bool] -and -not $Node['additionalProperties']) -or
        ($Node['unevaluatedProperties'] -is [bool] -and -not $Node['unevaluatedProperties'])
        if (-not $closed) { Write-Fail $File $Pointer 'declares properties but has no additionalProperties: false or unevaluatedProperties: false' }
    }
    if ($Node.Contains('$ref') -and $Node.Contains('unevaluatedProperties') -eq $false -and $Node.Contains('properties') -eq $false -and -not $IsBase)
    {
        # a bare $ref inherits the closure of its target
    }
    $ownConstraint = [ordered]@{}
    foreach ($keyword in 'required', 'dependentRequired') { if ($Node.Contains($keyword)) { $ownConstraint[$keyword] = $Node[$keyword] } }
    Test-ConstraintKeys $File $ownConstraint $Pointer $File $Node
    $elements = @($Node['allOf'])
    for ($i = 0; $i -lt $elements.Count; $i++)
    {
        if ($null -ne $elements[$i]) { Test-ConstraintKeys $File $elements[$i] "$Pointer/allOf/$i" $File $Node }
    }
    foreach ($keyword in 'if', 'then', 'else', 'not')
    {
        if ($Node.Contains($keyword)) { Test-ConstraintKeys $File $Node[$keyword] "$Pointer/$keyword" $File $Node }
    }
    if ($Node.Contains('properties'))
    {
        foreach ($key in $Node['properties'].Keys)
        {
            Test-Structural $File $Node['properties'][$key] ("$Pointer/properties/" + (ConvertTo-PointerToken $key)) $false
        }
    }
    if ($Node.Contains('items')) { Test-Structural $File $Node['items'] "$Pointer/items" $false }
    foreach ($keyword in 'prefixItems', 'anyOf', 'oneOf')
    {
        $elements = @($Node[$keyword])
        for ($i = 0; $i -lt $elements.Count; $i++) { if ($null -ne $elements[$i]) { Test-Structural $File $elements[$i] "$Pointer/$keyword/$i" $false } }
    }
}

# Every $ref reachable from Node (all keywords but const and enum), followed transitively.
function Add-ReachableRefs([string]$File, $Node, [string]$Pointer, $Reached)
{
    if (Test-IsMap $Node)
    {
        foreach ($key in @($Node.Keys))
        {
            if ($key -cin 'const', 'enum') { continue }
            if ($key -ceq '$ref')
            {
                $target = Resolve-SchemaRef $File $Node[$key]
                if (-not $target)
                {
                    Write-Fail $File "$Pointer/`$ref" "cannot resolve `$ref '$($Node[$key])'"
                    continue
                }
                $location = "$($target.File)#$($target.Pointer)"
                if ($Reached.Add($location)) { Add-ReachableRefs $target.File $target.Node $target.Pointer $Reached }
                continue
            }
            Add-ReachableRefs $File $Node[$key] ("$Pointer/" + (ConvertTo-PointerToken $key)) $Reached
        }
    }
    elseif (Test-IsList $Node)
    {
        for ($i = 0; $i -lt $Node.Count; $i++) { Add-ReachableRefs $File $Node[$i] "$Pointer/$i" $Reached }
    }
}

# The facts an if condition tests: const (equals), enum (in), required (present), nested properties.
function Add-IfFacts([string]$File, $Node, [string]$Pointer, [string]$Instance, $Facts)
{
    if (-not (Test-IsMap $Node))
    {
        Write-Fail $File $Pointer 'an if condition must be an object'
        return $false
    }
    $ok = $true
    foreach ($key in @($Node.Keys))
    {
        if ($key -ceq 'const') { $Facts.Add(@{ Path = $Instance; Op = 'equals'; Value = $Node[$key] }) }
        elseif ($key -ceq 'enum') { $Facts.Add(@{ Path = $Instance; Op = 'in'; Value = @($Node[$key]) }) }
        elseif ($key -ceq 'required') { foreach ($name in $Node[$key]) { $Facts.Add(@{ Path = "$Instance/$name"; Op = 'present'; Value = $null }) } }
        elseif ($key -ceq 'properties')
        {
            foreach ($name in $Node[$key].Keys)
            {
                if (-not (Add-IfFacts $File $Node[$key][$name] ("$Pointer/properties/" + (ConvertTo-PointerToken $name)) "$Instance/$name" $Facts)) { $ok = $false }
            }
        }
        elseif ($key -cnotin 'description', '$comment')
        {
            Write-Fail $File "$Pointer/$key" 'an if condition may use only properties, const, enum and required'
            $ok = $false
        }
    }
    return $ok
}

function Get-NegatedFact($Fact)
{
    $op = switch ($Fact.Op) { 'equals' { 'notEquals' } 'in' { 'notIn' } 'present' { 'absent' } }
    return @{ Path = $Fact.Path; Op = $op; Value = $Fact.Value }
}

function Test-IsPlaceholder($Node)
{
    if (-not (Test-IsMap $Node)) { return $false }
    if ($Node.Count -ne 2 -or $Node['$comment'] -cne $PlaceholderComment -or -not (Test-IsMap $Node['properties'])) { return $false }
    $properties = $Node['properties']
    if ($properties.Count -ne 1 -or -not (Test-IsMap $properties['data'])) { return $false }
    $data = $properties['data']
    return $data.Count -eq 1 -and $data['type'] -ceq 'object'
}

function Add-Target([string]$Kind, [string]$Location, $Value, [bool]$HasValue, $Reach)
{
    $key = if ($HasValue) { "$Location|$(Get-Canonical $Value)" } else { $Location }
    if (-not $script:Targets.Contains($key))
    {
        $script:Targets[$key] = @{ Key = $key; Kind = $Kind; Location = $Location; Value = $Value; HasValue = $HasValue; Reaches = [System.Collections.Generic.List[object]]::new() }
    }
    $script:Targets[$key].Reaches.Add($Reach)
}

# Coverage targets: every then and else, every oneOf branch and every enum value reachable from the root, each with the
# instance paths it is reached at and the conditions (enclosing if branches and the result's command) on the way.
function Add-Reaches([string]$File, $Node, [string]$Pointer, [string]$Instance, [object[]]$Conds, $Command)
{
    if (-not (Test-IsMap $Node)) { return }
    $memo = "$File#$Pointer|$Instance|$Command|" + (($Conds | ForEach-Object { Get-FactKey $_ }) -join ';')
    if (-not $script:ReachMemo.Add($memo)) { return }
    $location = "$File#$Pointer"
    $reach = @{ Inst = $Instance; Conds = $Conds; Command = $Command }
    if ($Node.Contains('$ref'))
    {
        $target = Resolve-SchemaRef $File $Node['$ref']
        if ($target) { Add-Reaches $target.File $target.Node $target.Pointer $Instance $Conds $Command }
    }
    if ($Node.Contains('enum'))
    {
        foreach ($value in $Node['enum']) { Add-Target 'enum' $location $value $true $reach }
    }
    if ($Node.Contains('properties'))
    {
        foreach ($key in $Node['properties'].Keys)
        {
            Add-Reaches $File $Node['properties'][$key] ("$Pointer/properties/" + (ConvertTo-PointerToken $key)) "$Instance/$key" $Conds $Command
        }
    }
    if ($Node.Contains('items')) { Add-Reaches $File $Node['items'] "$Pointer/items" "$Instance/*" $Conds $Command }
    $elements = @($Node['prefixItems'])
    for ($i = 0; $i -lt $elements.Count; $i++) { if ($null -ne $elements[$i]) { Add-Reaches $File $elements[$i] "$Pointer/prefixItems/$i" "$Instance/$i" $Conds $Command } }
    foreach ($keyword in 'allOf', 'anyOf')
    {
        $elements = @($Node[$keyword])
        for ($i = 0; $i -lt $elements.Count; $i++) { if ($null -ne $elements[$i]) { Add-Reaches $File $elements[$i] "$Pointer/$keyword/$i" $Instance $Conds $Command } }
    }
    $elements = @($Node['oneOf'])
    for ($i = 0; $i -lt $elements.Count; $i++)
    {
        if ($null -eq $elements[$i]) { continue }
        Add-Target 'branch' "$location/oneOf/$i" $null $false $reach
        Add-Reaches $File $elements[$i] "$Pointer/oneOf/$i" $Instance $Conds $Command
    }
    if (-not $Node.Contains('if')) { return }

    $parsed = [System.Collections.Generic.List[object]]::new()
    if (-not (Add-IfFacts $File $Node['if'] "$Pointer/if" $Instance $parsed)) { return }
    $thenCommand = $Command
    $facts = [System.Collections.Generic.List[object]]::new()
    $commandFact = $false
    foreach ($fact in $parsed)
    {
        if ($fact.Path -eq '/results/*/command' -and $fact.Op -eq 'equals')
        {
            $commandFact = $true
            if ($null -ne $Command -and $Command -ne $fact.Value) { return }
            $thenCommand = $fact.Value
        }
        else
        {
            $facts.Add($fact)
        }
    }
    if ($Node.Contains('then') -and -not (Test-IsPlaceholder $Node['then']))
    {
        $thenConds = [object[]](@($Conds) + @($facts))
        Add-Target 'branch' "$location/then" $null $false @{ Inst = $Instance; Conds = $thenConds; Command = $thenCommand }
        Add-Reaches $File $Node['then'] "$Pointer/then" $Instance $thenConds $thenCommand
    }
    if ($Node.Contains('else'))
    {
        if ($parsed.Count -ne 1 -or $commandFact)
        {
            Write-Fail $File "$Pointer/else" 'an else needs an if with exactly one condition, not on the command'
            return
        }
        $elseConds = [object[]](@($Conds) + @(Get-NegatedFact $parsed[0]))
        Add-Target 'branch' "$location/else" $null $false @{ Inst = $Instance; Conds = $elseConds; Command = $Command }
        Add-Reaches $File $Node['else'] "$Pointer/else" $Instance $elseConds $Command
    }
}

# The keys a verbose overlay requires (Mode verbose) or a summary overlay forbids (Mode summary), relative to the result.
function Add-OverlayRows([string]$File, $Node, [string]$Pointer, [string]$Instance, [object[]]$Guard, [string]$Mode, $Rows)
{
    if (-not (Test-IsMap $Node)) { return }
    if ($Node.Contains('$ref'))
    {
        $target = Resolve-SchemaRef $File $Node['$ref']
        if ($target) { Add-OverlayRows $target.File $target.Node $target.Pointer $Instance $Guard $Mode $Rows }
    }
    if ($Node.Contains('properties'))
    {
        foreach ($key in $Node['properties'].Keys) { Add-OverlayRows $File $Node['properties'][$key] "$Pointer/properties/$key" "$Instance/$key" $Guard $Mode $Rows }
    }
    if ($Node.Contains('items')) { Add-OverlayRows $File $Node['items'] "$Pointer/items" "$Instance/*" $Guard $Mode $Rows }
    foreach ($element in @($Node['allOf'])) { if ($null -ne $element) { Add-OverlayRows $File $element $Pointer $Instance $Guard $Mode $Rows } }
    if ($Node.Contains('if'))
    {
        $facts = [System.Collections.Generic.List[object]]::new()
        if (Add-IfFacts $File $Node['if'] "$Pointer/if" $Instance $facts)
        {
            Add-OverlayRows $File $Node['then'] "$Pointer/then" $Instance ([object[]](@($Guard) + @($facts))) $Mode $Rows
        }
        if ($Node.Contains('else')) { Write-Fail $File "$Pointer/else" 'an overlay may not use else' }
    }
    if ($Mode -eq 'verbose')
    {
        foreach ($key in @($Node['required'])) { if ($null -ne $key) { $Rows.Add(@{ Path = "$Instance/$key"; Guard = $Guard }) } }
    }
    elseif ($Node.Contains('not'))
    {
        $not = $Node['not']
        foreach ($element in @($not['anyOf']) + @($not)) { foreach ($key in @($element['required'])) { if ($null -ne $key) { $Rows.Add(@{ Path = "$Instance/$key"; Guard = $Guard }) } } }
    }
}

#endregion

#region Step 1: lint

function Read-Schemas
{
    if (-not (Test-Path -LiteralPath $SchemaPath -PathType Container))
    {
        Write-Fail $SchemaPath '/' 'the schema folder does not exist'
        return
    }
    $files = @(Get-ChildItem -LiteralPath $SchemaPath -Filter '*.schema.json' -File | Sort-Object Name)
    if ($files.Count -eq 0)
    {
        Write-Fail $SchemaPath '/' 'the schema folder has no *.schema.json files'
        return
    }
    foreach ($file in $files)
    {
        $text = Get-Content -LiteralPath $file.FullName -Raw
        try
        {
            $doc = ConvertFrom-Json -InputObject $text -AsHashtable -Depth 128
        }
        catch
        {
            Write-Fail $file.Name '/' "does not parse: $($_.Exception.Message)"
            continue
        }
        $failures = $script:FailCount
        if (-not (Test-IsMap $doc)) { Write-Fail $file.Name '/' 'the document is not an object'; continue }
        if ($doc['$schema'] -cne $DraftUri) { Write-Fail $file.Name '/$schema' "must be $DraftUri" }
        if ($doc['$id'] -cne ($SchemaBase + $file.Name)) { Write-Fail $file.Name '/$id' "must be $SchemaBase$($file.Name)" }
        $metaErrors = $null
        $metaValid = Test-Json -Json $text -Schema "{`"`$ref`":`"$DraftUri`"}" -ErrorVariable metaErrors -ErrorAction SilentlyContinue
        if (-not $metaValid) { Write-Fail $file.Name '/' "fails the 2020-12 meta-schema: $($metaErrors | Select-Object -First 1)" }
        Test-KeywordAllowList $file.Name $doc ''
        $script:Docs[$file.Name] = $doc
        $script:LintFailures[$file.Name] = $script:FailCount - $failures
    }
}

function Test-SchemaSet($Manifest)
{
    if (-not $script:Docs.Contains($RootFile)) { Write-Fail $RootFile '/' 'the root schema is missing'; return $false }
    if (-not $script:Docs.Contains($CommonFile)) { Write-Fail $CommonFile '/' 'the common schema is missing'; return $false }
    if (-not $script:Docs.Contains($EventsLineFile)) { Write-Fail $EventsLineFile '/' 'the events-line root schema is missing'; return $false }
    $root = $script:Docs[$RootFile]
    $commands = @($root['$defs']['commandName']['enum'])
    $fully = @($Manifest['fullyValidated'])
    $envelopeOnly = @($Manifest['envelopeOnly'])

    # manifest lists against the command enum
    foreach ($command in $fully) { if ($command -in $envelopeOnly) { Write-Fail 'schema-coverage.json' '/fullyValidated' "'$command' is in both fullyValidated and envelopeOnly" } }
    foreach ($command in $commands) { if ($command -notin $fully -and $command -notin $envelopeOnly) { Write-Fail 'schema-coverage.json' '/' "'$command' is in neither fullyValidated nor envelopeOnly" } }
    foreach ($command in $fully + $envelopeOnly)
    {
        if ($command -notin $commands) { Write-Fail 'schema-coverage.json' '/' "'$command' is not a command in $RootFile" }
        if (@($fully + $envelopeOnly | Where-Object { $_ -ceq $command }).Count -gt 1) { Write-Fail 'schema-coverage.json' '/' "'$command' is listed twice" }
    }

    # a command file for each fully validated command, plus both root schemas and common, and no other file
    $expectedFiles = @($RootFile, $CommonFile, $EventsLineFile) + @($fully | ForEach-Object { Get-CommandFileName $_ })
    foreach ($command in $fully) { if (-not $script:Docs.Contains((Get-CommandFileName $command))) { Write-Fail (Get-CommandFileName $command) '/' "the fully validated command '$command' has no command file" } }
    foreach ($name in $script:Docs.Keys) { if ($name -notin $expectedFiles) { Write-Fail $name '/' 'is not a root schema, common, or the file of a fully validated command' } }

    # structural closure and constraint keys
    foreach ($name in $script:Docs.Keys)
    {
        $doc = $script:Docs[$name]
        if ($name -eq $RootFile -or $name -eq $EventsLineFile) { Test-Structural $name $doc '' $false }
        if (-not (Test-IsMap $doc['$defs'])) { continue }
        foreach ($def in $doc['$defs'].Keys)
        {
            if ($def -cin 'verbose', 'summary') { continue }
            Test-Structural $name $doc['$defs'][$def] "/`$defs/$def" ($def -clike '*Base')
        }
    }

    # reachability: every definition in scope is reachable from either root schema
    $reached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $rootBody = [ordered]@{}
    foreach ($key in $root.Keys) { if ($key -cne '$defs') { $rootBody[$key] = $root[$key] } }
    Add-ReachableRefs $RootFile $rootBody '' $reached
    $eventsLineRoot = $script:Docs[$EventsLineFile]
    $eventsLineBody = [ordered]@{}
    foreach ($key in $eventsLineRoot.Keys) { if ($key -cne '$defs') { $eventsLineBody[$key] = $eventsLineRoot[$key] } }
    Add-ReachableRefs $EventsLineFile $eventsLineBody '' $reached
    foreach ($name in @($RootFile, $CommonFile, $EventsLineFile) + @($fully | ForEach-Object { Get-CommandFileName $_ }))
    {
        if (-not $script:Docs.Contains($name) -or -not (Test-IsMap $script:Docs[$name]['$defs'])) { continue }
        foreach ($def in $script:Docs[$name]['$defs'].Keys)
        {
            if (-not $reached.Contains("$name#/`$defs/$def")) { Write-Fail $name "/`$defs/$def" 'is not reachable from a root schema' }
        }
    }
    $script:ReachableDefs = @($reached | Where-Object { $_ -match '#/\$defs/[^/]+$' } | Sort-Object)

    # the root: one dispatch branch per command, a placeholder exactly for the envelope-only commands, one overlay pair
    $branches = [System.Collections.Generic.List[object]]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($rootBody)
    while ($stack.Count -gt 0)
    {
        $node = $stack.Pop()
        if (Test-IsMap $node)
        {
            $command = $null
            if ((Test-IsMap $node['if']) -and (Test-IsMap $node['if']['properties']) -and (Test-IsMap $node['if']['properties']['command']))
            {
                $command = $node['if']['properties']['command']['const']
            }
            if ($null -ne $command) { $branches.Add(@{ Command = $command; Then = $node['then'] }) }
            foreach ($value in $node.Values) { $stack.Push($value) }
        }
        elseif (Test-IsList $node)
        {
            foreach ($value in $node) { $stack.Push($value) }
        }
    }
    foreach ($command in $commands)
    {
        $file = Get-CommandFileName $command
        $dispatch = @($branches | Where-Object { $_.Command -ceq $command -and (Test-IsMap $_.Then) -and $_.Then.Contains('properties') })
        $overlays = @($branches | Where-Object { $_.Command -ceq $command -and (Test-IsMap $_.Then) -and $_.Then.Contains('$ref') })
        if ($dispatch.Count -ne 1) { Write-Fail $RootFile '/allOf' "has $($dispatch.Count) data branches for '$command'; expected 1"; continue }
        $isPlaceholder = Test-IsPlaceholder $dispatch[0].Then
        if ($command -in $envelopeOnly)
        {
            if (-not $isPlaceholder) { Write-Fail $RootFile '/allOf' "the envelope-only command '$command' must have the placeholder branch" }
            if ($overlays.Count -ne 0) { Write-Fail $RootFile '/allOf' "the envelope-only command '$command' has verbosity overlays" }
            continue
        }
        if ($isPlaceholder) { Write-Fail $RootFile '/allOf' "the fully validated command '$command' has the placeholder branch"; continue }
        $then = $dispatch[0].Then
        if ($then.Count -ne 1 -or $then['properties'].Count -ne 1 -or -not (Test-IsMap $then['properties']['data']) -or
            $then['properties']['data'].Count -ne 1 -or $then['properties']['data']['$ref'] -cne "$file#/`$defs/data")
        {
            Write-Fail $RootFile '/allOf' "the '$command' branch must be exactly {properties: {data: {`$ref: $file#/`$defs/data}}}"
        }
        foreach ($overlay in 'verbose', 'summary')
        {
            $count = @($overlays | Where-Object { $_.Then['$ref'] -ceq "$file#/`$defs/$overlay" }).Count
            if ($count -ne 1) { Write-Fail $RootFile '/allOf' "has $count '$overlay' overlay branches for '$command'; expected 1" }
        }
    }
    foreach ($branch in $branches) { if ($branch.Command -notin $commands) { Write-Fail $RootFile '/allOf' "has a branch for unknown command '$($branch.Command)'" } }

    # one diagnostic branch per diagnostic code
    $common = $script:Docs[$CommonFile]['$defs']
    $codes = @($common['diagnosticCode']['enum'])
    $branchCodes = @($common['diagnostic']['allOf'] | ForEach-Object { $_['if']['properties']['code']['const'] })
    foreach ($code in $codes) { $n = @($branchCodes | Where-Object { $_ -ceq $code }).Count; if ($n -ne 1) { Write-Fail $CommonFile '/$defs/diagnostic/allOf' "has $n branches for code '$code'; expected 1" } }
    foreach ($code in $branchCodes) { if ($code -cnotin $codes) { Write-Fail $CommonFile '/$defs/diagnostic/allOf' "has a branch for unknown code '$code'" } }

    # verbosity overlays: declared keys only, and the same keys as the manifest's verboseOnly rows
    $script:OverlayRows = @{}
    foreach ($command in $fully)
    {
        $file = Get-CommandFileName $command
        if (-not $script:Docs.Contains($file)) { continue }
        $defs = $script:Docs[$file]['$defs']
        $resultSchema = @{ properties = @{ data = @{ '$ref' = "#/`$defs/data" } } }
        $paths = @{}
        foreach ($overlay in 'verbose', 'summary')
        {
            if (-not (Test-IsMap $defs[$overlay])) { Write-Fail $file "/`$defs/$overlay" 'is missing'; continue }
            $target = @{ File = $file; Pointer = "/`$defs/$overlay"; Node = $defs[$overlay] }
            if ($defs[$overlay].Contains('$ref')) { $target = Resolve-SchemaRef $file $defs[$overlay]['$ref'] }
            Test-ConstraintKeys $target.File $target.Node $target.Pointer $file $resultSchema
            $rows = [System.Collections.Generic.List[object]]::new()
            Add-OverlayRows $target.File $target.Node $target.Pointer '' @() $overlay $rows
            $paths[$overlay] = @($rows | ForEach-Object { $_.Path })
            foreach ($duplicate in ($paths[$overlay] | Group-Object | Where-Object Count -gt 1)) { Write-Fail $file "/`$defs/$overlay" "names $($duplicate.Name) more than once" }
            if ($overlay -eq 'verbose') { $script:OverlayRows[$command] = $rows }
        }
        $manifestPaths = @($Manifest['verboseOnly'] | Where-Object { $command -cin @($_['commands']) } | ForEach-Object { $_['path'] })
        foreach ($pair in @(@('verbose', $paths['verbose']), @('summary', $paths['summary'])))
        {
            foreach ($path in $pair[1]) { if ($path -cnotin $manifestPaths) { Write-Fail 'schema-coverage.json' '/verboseOnly' "the $($pair[0]) overlay of '$command' names $path, which is not a verboseOnly row" } }
            foreach ($path in $manifestPaths) { if ($path -cnotin $pair[1]) { Write-Fail $file "/`$defs/$($pair[0])" "does not name the verboseOnly row $path for '$command'" } }
        }
    }
    foreach ($row in @($Manifest['verboseOnly'])) { foreach ($command in @($row['commands'])) { if ($command -notin $fully) { Write-Fail 'schema-coverage.json' '/verboseOnly' "row $($row['path']) names '$command', which is not fully validated" } } }
    return $true
}

function Resolve-WherePath([string[]]$Base, [string]$Path)
{
    if ($Path.StartsWith('/')) { return , (Split-JsonPointer $Path) }
    $segments = [System.Collections.Generic.List[string]]::new([string[]]$Base)
    foreach ($token in $Path.Split('/'))
    {
        if ($token -eq '..') { if ($segments.Count -gt 0) { $segments.RemoveAt($segments.Count - 1) } }
        elseif ($token -ne '.' -and $token -ne '') { $segments.Add($token) }
    }
    return , [string[]]$segments.ToArray()
}

$WhereOps = @('equals', 'notEquals', 'in', 'notIn', 'present')

# The facts a predicate asserts, as template paths: its own (equals or present at instancePath) and its where clauses.
function Get-PredicateFacts($Predicate)
{
    $facts = [System.Collections.Generic.List[object]]::new()
    $base = Split-JsonPointer $Predicate['instancePath']
    if ($Predicate.Contains('equals')) { $facts.Add(@{ Path = $Predicate['instancePath']; Op = 'equals'; Value = $Predicate['equals'] }) }
    else { $facts.Add(@{ Path = $Predicate['instancePath']; Op = 'present'; Value = $null }) }
    foreach ($clause in @($Predicate['where']))
    {
        if ($null -eq $clause) { continue }
        $ops = @($clause.Keys | Where-Object { $_ -cne 'path' })
        if ($ops.Count -ne 1 -or $ops[0] -cnotin $WhereOps) { return $null }
        $op = $ops[0]
        $value = $clause[$op]
        if ($op -eq 'present') { $op = if ($value) { 'present' } else { 'absent' }; $value = $null }
        $facts.Add(@{ Path = (Join-JsonPointer (Resolve-WherePath $base $clause['path'])); Op = $op; Value = $value; Clause = $clause })
    }
    return , $facts
}

function Test-FactImplied($Condition, $Facts)
{
    $canonical = Get-Canonical $Condition.Value
    $set = @($Condition.Value | ForEach-Object { Get-Canonical $_ })
    foreach ($fact in $Facts)
    {
        $samePath = $fact.Path -ceq $Condition.Path
        switch ($Condition.Op)
        {
            'present'
            {
                if ($fact.Op -ne 'absent' -and ($samePath -or $fact.Path.StartsWith($Condition.Path + '/', [System.StringComparison]::Ordinal))) { return $true }
            }
            'absent' { if ($samePath -and $fact.Op -eq 'absent') { return $true } }
            'equals'
            {
                if ($samePath -and $fact.Op -eq 'equals' -and (Get-Canonical $fact.Value) -ceq $canonical) { return $true }
                if ($samePath -and $fact.Op -eq 'in' -and @($fact.Value).Count -eq 1 -and (Get-Canonical @($fact.Value)[0]) -ceq $canonical) { return $true }
            }
            'in'
            {
                if ($samePath -and $fact.Op -eq 'equals' -and (Get-Canonical $fact.Value) -cin $set) { return $true }
                if ($samePath -and $fact.Op -eq 'in' -and -not @(@($fact.Value) | Where-Object { (Get-Canonical $_) -cnotin $set })) { return $true }
            }
            'notEquals'
            {
                if ($samePath -and $fact.Op -eq 'notEquals' -and (Get-Canonical $fact.Value) -ceq $canonical) { return $true }
                if ($samePath -and $fact.Op -eq 'equals' -and (Get-Canonical $fact.Value) -cne $canonical) { return $true }
                if ($samePath -and $fact.Op -eq 'in' -and $canonical -cnotin @(@($fact.Value) | ForEach-Object { Get-Canonical $_ })) { return $true }
            }
            'notIn'
            {
                if ($samePath -and $fact.Op -eq 'equals' -and (Get-Canonical $fact.Value) -cnotin $set) { return $true }
                if ($samePath -and $fact.Op -eq 'in' -and -not @(@($fact.Value) | Where-Object { (Get-Canonical $_) -cin $set })) { return $true }
                if ($samePath -and $fact.Op -eq 'notIn' -and -not @($set | Where-Object { $_ -cnotin @(@($fact.Value) | ForEach-Object { Get-Canonical $_ }) })) { return $true }
            }
        }
    }
    return $false
}

function Test-PredicateMatchesReach($Predicate, $Facts, $Reach)
{
    if ($null -ne $Reach.Command -and $Predicate['command'] -cne $Reach.Command) { return $false }
    if ($Predicate['instancePath'] -cne $Reach.Inst) { return $false }
    foreach ($condition in $Reach.Conds) { if (-not (Test-FactImplied $condition $Facts)) { return $false } }
    return $true
}

function Test-Manifest($Manifest)
{
    $file = 'schema-coverage.json'
    foreach ($key in 'fullyValidated', 'envelopeOnly', 'captureFloors', 'requiredConformance', 'verboseOnly', 'predicates', 'knownGaps')
    {
        if (-not $Manifest.Contains($key)) { Write-Fail $file '/' "is missing '$key'" }
    }
    foreach ($class in 'conformance', 'helper')
    {
        $floor = $Manifest['captureFloors'][$class]
        if ($floor -isnot [long] -and $floor -isnot [int] -or $floor -lt 0) { Write-Fail $file "/captureFloors/$class" 'must be a count' }
    }
    $pairs = @($Manifest['requiredConformance'])
    for ($i = 0; $i -lt $pairs.Count; $i++)
    {
        if ($pairs[$i]['command'] -cnotin @($Manifest['fullyValidated']) -or $pairs[$i]['verbose'] -isnot [bool]) { Write-Fail $file "/requiredConformance/$i" 'needs a fully validated command and a boolean verbose' }
    }

    $ids = @{}
    $predicates = @($Manifest['predicates'])
    $script:Predicates = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $predicates.Count; $i++)
    {
        $predicate = $predicates[$i]
        $pointer = "/predicates/$i"
        $id = $predicate['id']
        if ([string]::IsNullOrEmpty($id)) { Write-Fail $file $pointer 'needs an id'; continue }
        if ($ids.ContainsKey($id)) { Write-Fail $file $pointer "repeats the id '$id'"; continue }
        $ids[$id] = $true
        $extra = @($predicate.Keys | Where-Object { $_ -cnotin 'id', 'schemaLocation', 'command', 'instancePath', 'equals', 'present', 'where' })
        if ($extra.Count -gt 0 -or [string]::IsNullOrEmpty($predicate['schemaLocation']) -or [string]::IsNullOrEmpty($predicate['command']) -or
            $null -eq $predicate['instancePath'] -or ($predicate.Contains('equals') -eq $predicate.Contains('present')) -or
            ($predicate.Contains('present') -and -not ($predicate['present'] -is [bool] -and $predicate['present'])))
        {
            Write-Fail $file $pointer "'$id' needs schemaLocation, command, instancePath, and equals or present: true, and nothing else"
            continue
        }
        if ($predicate['command'] -cne '*' -and $predicate['command'] -cnotin @($Manifest['fullyValidated']) + @($Manifest['envelopeOnly'])) { Write-Fail $file "$pointer/command" "'$id' names an unknown command"; continue }
        $facts = Get-PredicateFacts $predicate
        if ($null -eq $facts) { Write-Fail $file "$pointer/where" "'$id' has a where clause without exactly one of $($WhereOps -join ', ')"; continue }
        if (@($facts | Where-Object { $_.Clause -and $_.Clause['path'].StartsWith('/') -and $_.Clause['path'].Contains('*') }).Count -gt 0)
        {
            Write-Fail $file "$pointer/where" "'$id' has an absolute where path with a wildcard; use a relative path"
            continue
        }
        $key = if ($predicate.Contains('equals')) { "$($predicate['schemaLocation'])|$(Get-Canonical $predicate['equals'])" } else { $predicate['schemaLocation'] }
        if (-not $script:Targets.Contains($key))
        {
            $alternative = if ($predicate.Contains('equals')) { $predicate['schemaLocation'] } else { $null }
            if ($alternative -and $script:Targets.Contains($alternative)) { $key = $alternative }
            else { Write-Fail $file $pointer "'$id' names no coverage target (a then, else, oneOf branch, or enum value) at $($predicate['schemaLocation'])"; continue }
        }
        $target = $script:Targets[$key]
        $matched = @($target.Reaches | Where-Object { Test-PredicateMatchesReach $predicate $facts $_ })
        if ($matched.Count -eq 0)
        {
            Write-Fail $file $pointer "'$id' matches no path to its schema location: the command, the instancePath, or a where clause restating an enclosing condition is wrong or missing"
            continue
        }
        $script:Predicates.Add(@{ Index = $i; Id = $id; Predicate = $predicate; Facts = $facts; TargetKey = $key })
    }

    $script:GapTargets = @{}
    $script:GapRows = @{}
    $gaps = @($Manifest['knownGaps'])
    for ($i = 0; $i -lt $gaps.Count; $i++)
    {
        $gap = $gaps[$i]
        if ([string]::IsNullOrWhiteSpace($gap['reason'])) { Write-Fail $file "/knownGaps/$i" 'needs a reason' }
        if ($gap.Contains('verboseOnly'))
        {
            $script:GapRows["$($gap['command'])|$($gap['verboseOnly'])"] = $i
            continue
        }
        $key = if ($gap.Contains('value')) { "$($gap['schemaLocation'])|$(Get-Canonical $gap['value'])" } else { $gap['schemaLocation'] }
        if (-not $script:Targets.Contains($key)) { Write-Fail $file "/knownGaps/$i" "names no coverage target: $key"; continue }
        $script:GapTargets[$key] = $i
    }

    $script:MissingTargets = [System.Collections.Generic.List[object]]::new()
    $named = @{}
    foreach ($predicate in $script:Predicates) { $named[$predicate.TargetKey] = $true }
    foreach ($target in $script:Targets.Values)
    {
        if (-not $named.ContainsKey($target.Key) -and -not $script:GapTargets.ContainsKey($target.Key))
        {
            $value = if ($target.HasValue) { " value $(Get-Canonical $target.Value)" } else { '' }
            Write-Fail $file '/predicates' "no predicate or knownGaps entry names $($target.Location)$value"
            $script:MissingTargets.Add($target)
        }
    }
}

#endregion

#region Step 2: bundle

function New-Bundle([string]$RootRef, [string]$BaseFile = $RootFile)
{
    $bundle = [ordered]@{ '$schema' = $DraftUri }
    if ($RootRef)
    {
        $bundle['$id'] = $SchemaBase + 'envelope-bundle.json'
        $bundle['$ref'] = $RootRef
        $bundle['$defs'] = [ordered]@{}
        $others = $script:Docs.Keys
    }
    else
    {
        foreach ($key in $script:Docs[$BaseFile].Keys) { $bundle[$key] = $script:Docs[$BaseFile][$key] }
        $bundle['$defs'] = [ordered]@{}
        if (Test-IsMap $script:Docs[$BaseFile]['$defs'])
        {
            foreach ($key in $script:Docs[$BaseFile]['$defs'].Keys) { $bundle['$defs'][$key] = $script:Docs[$BaseFile]['$defs'][$key] }
        }
        $others = @($script:Docs.Keys | Where-Object { $_ -ne $BaseFile })
    }
    foreach ($name in $others)
    {
        $embedded = [ordered]@{}
        foreach ($key in $script:Docs[$name].Keys) { if ($key -cne '$schema') { $embedded[$key] = $script:Docs[$name][$key] } }
        $bundle['$defs']["_bundled_$name"] = $embedded
    }
    return ConvertTo-Json -InputObject $bundle -Depth 100
}

function Test-Bundle([string]$Name, [string]$Bundle)
{
    try
    {
        $null = Test-Json -Json '{}' -Schema $Bundle -ErrorAction SilentlyContinue
        return $true
    }
    catch
    {
        Write-Fail $Name '/' "the bundled schema does not load: $($_.Exception.Message)"
        return $false
    }
}

#endregion

#region Steps 3, 4 and 6: captures and real reports

function Test-CrossChecks([string]$Name, $Doc)
{
    $ok = $true
    $requested = @((Find-JsonNodes $Doc @('run', 'requestedCommands', '*')) | ForEach-Object { Get-NodeScalar $_.Node })
    foreach ($match in (Find-JsonNodes $Doc @('results', '*', 'command')))
    {
        $command = Get-NodeScalar $match.Node
        if ($command -cnotin $requested)
        {
            if ($Name) { Write-Fail $Name (Join-JsonPointer $match.Segs) "command '$command' is not in run.requestedCommands" }
            $ok = $false
        }
    }
    return $ok
}

function Test-ReportFile([string]$Name, [string]$Path, [string]$Bundle)
{
    $text = Get-Content -LiteralPath $Path -Raw
    try
    {
        $doc = (Read-JsonNode $text).Node
    }
    catch
    {
        Write-Fail $Name '/' "does not parse: $($_.Exception.Message)"
        return $null
    }
    $result = Test-Document $text $Bundle
    foreach ($e in $result.Errors) { Write-Fail $Name $e.Pointer $e.Message }
    $crossOk = Test-CrossChecks $Name $doc
    if ($result.Valid -and $crossOk) { Write-Pass $Name }
    return @{ Name = $Name; Doc = $doc; Valid = ($result.Valid -and $crossOk); Text = $text }
}

function Test-JsonLinesFile([string]$Name, [string]$Path, [string]$Bundle)
{
    try
    {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.UTF8Encoding]::new($false, $true))
    }
    catch
    {
        Write-Fail $Name '/' "could not read UTF-8 text: $($_.Exception.Message)"
        return $false
    }
    if ([string]::IsNullOrEmpty($raw))
    {
        Write-Fail $Name '/' 'the JSONL file is empty'
        return $false
    }
    $lines = $raw -split "`r?`n"
    $count = $lines.Count
    if ($count -gt 0 -and $lines[$count - 1] -eq '')
    {
        $count--
    }
    if ($count -eq 0)
    {
        Write-Fail $Name '/' 'the JSONL file has no records'
        return $false
    }

    $ok = $true
    $expectedSequence = 1L
    $hasStarted = $false
    $hasFinished = $false
    $requestedCommands = @()
    $eventCount = 0L
    $diagnosticCount = 0L

    for ($index = 0; $index -lt $count; $index++)
    {
        $lineNumber = $index + 1
        $line = $lines[$index]
        if ([string]::IsNullOrWhiteSpace($line))
        {
            Write-Fail $Name "/line/$lineNumber" 'blank line in JSONL stream'
            $ok = $false
            continue
        }
        try
        {
            $doc = (Read-JsonNode $line).Node
        }
        catch
        {
            Write-Fail $Name "/line/$lineNumber" "does not parse: $($_.Exception.Message)"
            $ok = $false
            continue
        }
        $result = Test-Document $line $Bundle
        if (-not $result.Valid)
        {
            $ok = $false
            foreach ($e in $result.Errors) { Write-Fail $Name "/line/$lineNumber$($e.Pointer)" $e.Message }
            continue
        }

        $recordType = Get-NodeScalar $doc['recordType']
        $sequence = [long](Get-NodeScalar $doc['sequence'])
        if ($sequence -ne $expectedSequence)
        {
            Write-Fail $Name "/line/$lineNumber/sequence" "expected sequence $expectedSequence, got $sequence"
            $ok = $false
        }
        $expectedSequence = $sequence + 1L

        if ($hasFinished)
        {
            Write-Fail $Name "/line/$lineNumber/recordType" "record '$recordType' appears after capture_finished"
            $ok = $false
        }

        if ($lineNumber -eq 1)
        {
            if ($recordType -cne 'capture_started')
            {
                Write-Fail $Name "/line/1/recordType" "first JSONL record must be 'capture_started', got '$recordType'"
                $ok = $false
            }
            else
            {
                $hasStarted = $true
                $requestedCommands = @((Find-JsonNodes $doc @('requestedCommands', '*')) | ForEach-Object { Get-NodeScalar $_.Node })
            }
        }
        elseif ($recordType -ceq 'capture_started')
        {
            Write-Fail $Name "/line/$lineNumber/recordType" 'duplicate capture_started record in JSONL stream'
            $ok = $false
        }
        elseif ($recordType -ceq 'event')
        {
            $eventCount++
            $source = Get-NodeScalar $doc['source']
            if ($hasStarted -and $source -cnotin $requestedCommands)
            {
                Write-Fail $Name "/line/$lineNumber/source" "event source '$source' is not in capture_started.requestedCommands"
                $ok = $false
            }
        }
        elseif ($recordType -ceq 'diagnostic')
        {
            $diagnosticCount++
            $source = Get-NodeScalar $doc['source']
            if ($hasStarted -and $source -cne 'capture' -and $source -cnotin $requestedCommands)
            {
                Write-Fail $Name "/line/$lineNumber/source" "diagnostic source '$source' is not 'capture' or in capture_started.requestedCommands"
                $ok = $false
            }
        }
        elseif ($recordType -ceq 'capture_finished')
        {
            $hasFinished = $true
            $reportedEvents = [long](Get-NodeScalar $doc['eventCount'])
            $reportedDiagnostics = [long](Get-NodeScalar $doc['diagnosticCount'])
            if ($reportedEvents -ne $eventCount)
            {
                Write-Fail $Name "/line/$lineNumber/eventCount" "capture_finished.eventCount is $reportedEvents, but stream contained $eventCount event record(s)"
                $ok = $false
            }
            if ($reportedDiagnostics -ne $diagnosticCount)
            {
                Write-Fail $Name "/line/$lineNumber/diagnosticCount" "capture_finished.diagnosticCount is $reportedDiagnostics, but stream contained $diagnosticCount diagnostic record(s)"
                $ok = $false
            }
        }
    }

    if (-not $hasStarted -and $ok)
    {
        Write-Fail $Name '/' 'missing capture_started record'
        $ok = $false
    }
    if ($ok -and -not $hasFinished)
    {
        Write-Note "$Name has no capture_finished line (incomplete capture)"
    }
    if ($ok) { Write-Pass $Name }
    return $ok
}

function Initialize-WorkPath
{
    if (Test-Path -LiteralPath $WorkPath)
    {
        $entries = @(Get-ChildItem -LiteralPath $WorkPath -Force)
        if (-not (Test-Path -LiteralPath (Join-Path $WorkPath $WorkMarker)) -and $entries.Count -gt 0)
        {
            Write-Fail $WorkPath '/' "is not empty and was not created by this script (no $WorkMarker); choose another -WorkPath"
            return $false
        }
        # delete only what this script creates: the marker, test-exe.log and the synthetic capture folder
        $unexpected = @($entries | Where-Object {
                $isLink = ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                $expected = ($_.Name -ceq $WorkMarker -and -not $_.PSIsContainer) -or ($_.Name -ceq 'test-exe.log' -and -not $_.PSIsContainer) -or
                    ($_.Name -ceq 'synthetic' -and $_.PSIsContainer) -or ($_.Name -ceq 'synthetic-jsonl' -and $_.PSIsContainer)
                $isLink -or -not $expected
            } | ForEach-Object Name)
        if ($unexpected.Count -gt 0)
        {
            Write-Fail $WorkPath '/' "holds entries this script did not create ($($unexpected -join ', ')); remove them or choose another -WorkPath"
            return $false
        }
        Remove-Item -LiteralPath $WorkPath -Recurse -Force
    }
    $null = New-Item -ItemType Directory -Path $WorkPath -Force
    $null = New-Item -ItemType File -Path (Join-Path $WorkPath $WorkMarker) -Force
    return $true
}

function Invoke-TestExe([string]$Folder, [string]$JsonlFolder)
{
    if (-not (Test-Path -LiteralPath $TestExe -PathType Leaf))
    {
        Write-Fail $TestExe '/' 'the test exe was not found; build NetDropJsonReportTests or pass -CapturePath'
        return $false
    }
    $null = New-Item -ItemType Directory -Path $Folder -Force
    $null = New-Item -ItemType Directory -Path $JsonlFolder -Force
    $previous = [Environment]::GetEnvironmentVariable($CaptureVariable)
    $previousJsonl = [Environment]::GetEnvironmentVariable($JsonlCaptureVariable)
    $log = Join-Path $WorkPath 'test-exe.log'
    try
    {
        [Environment]::SetEnvironmentVariable($CaptureVariable, $Folder)
        [Environment]::SetEnvironmentVariable($JsonlCaptureVariable, $JsonlFolder)
        & $TestExe *> $log
        $exitCode = $LASTEXITCODE
    }
    finally
    {
        [Environment]::SetEnvironmentVariable($CaptureVariable, $previous)
        [Environment]::SetEnvironmentVariable($JsonlCaptureVariable, $previousJsonl)
    }
    if ($exitCode -ne 0)
    {
        Write-Fail (Split-Path $TestExe -Leaf) '/' "exited with $exitCode; see $log"
        return $false
    }
    Write-Pass (Split-Path $TestExe -Leaf)
    return $true
}

function Test-Captures([string]$Folder, $Manifest)
{
    $captures = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $Folder -PathType Container))
    {
        Write-Fail $Folder '/' 'the capture folder does not exist'
        return , $captures
    }
    $numbers = [System.Collections.Generic.List[int]]::new()
    $scenarios = @{}
    $counts = @{ conformance = 0; helper = 0 }
    $parsed = [System.Collections.Generic.List[object]]::new()
    foreach ($file in Get-ChildItem -LiteralPath $Folder -File -Force | Sort-Object Name)
    {
        if ($file.Name -notmatch '^(\d{4})-([a-z]+)-(.+)\.json$')
        {
            Write-Fail $file.Name '/' 'is not named <NNNN>-<class>-<scenarioId>.json'
            continue
        }
        $number = [int]$Matches[1]
        $class = $Matches[2]
        $scenario = $Matches[3]
        if ($class -cnotin 'conformance', 'helper') { Write-Fail $file.Name '/' "has unknown class '$class'"; continue }
        if ($scenario -cnotmatch '^[a-z0-9][a-z0-9-]{0,79}$') { Write-Fail $file.Name '/' "has an invalid scenario ID '$scenario'"; continue }
        if ($scenarios.ContainsKey($scenario)) { Write-Fail $file.Name '/' "repeats the scenario ID of $($scenarios[$scenario])"; continue }
        $scenarios[$scenario] = $file.Name
        $numbers.Add($number)
        $counts[$class]++
        $parsed.Add(@{ File = $file; Class = $class; Scenario = $scenario })
    }
    $sorted = @($numbers | Sort-Object)
    for ($i = 0; $i -lt $sorted.Count; $i++)
    {
        if ($sorted[$i] -ne $i + 1)
        {
            Write-Fail (Split-Path $Folder -Leaf) '/' "the capture sequence numbers are not exactly 1..$($sorted.Count) (found $($sorted[$i]) at position $($i + 1))"
            break
        }
    }
    foreach ($class in 'conformance', 'helper')
    {
        $floor = [int]$Manifest['captureFloors'][$class]
        if ($counts[$class] -lt $floor) { Write-Fail (Split-Path $Folder -Leaf) '/' "has $($counts[$class]) $class captures; the floor is $floor" }
    }
    Write-Note "captures: $($counts['conformance']) conformance, $($counts['helper']) helper"
    foreach ($entry in $parsed)
    {
        $bundle = if ($entry.Class -eq 'conformance') { $script:FullBundle } else { $script:EnvelopeBundle }
        $report = Test-ReportFile $entry.File.Name $entry.File.FullName $bundle
        if ($report)
        {
            $report.Class = $entry.Class
            $captures.Add($report)
        }
    }
    $pairs = @($Manifest['requiredConformance'])
    for ($i = 0; $i -lt $pairs.Count; $i++)
    {
        $command = $pairs[$i]['command']
        $verbose = [bool]$pairs[$i]['verbose']
        $found = @($captures | Where-Object {
                $_.Class -eq 'conformance' -and (Get-NodeScalar (Get-JsonAt $_.Doc @('run', 'verbose')).Node) -eq $verbose -and
                @((Find-JsonNodes $_.Doc @('results', '*', 'command')) | Where-Object { (Get-NodeScalar $_.Node) -ceq $command }).Count -gt 0
            })
        if ($found.Count -eq 0) { Write-Fail 'schema-coverage.json' "/requiredConformance/$i" "no conformance capture has a '$command' result with run.verbose $($verbose.ToString().ToLowerInvariant())" }
    }
    return , $captures
}

#endregion

#region Step 5: mutations

$script:MutationCount = 0

function Test-Mutation($Capture, [string]$Label, [object[]]$Edits, [bool]$ExpectValid = $false, [switch]$CrossCheck)
{
    $clone = $Capture.Doc.DeepClone()
    foreach ($edit in $Edits)
    {
        if (-not (Invoke-JsonEdit $clone $edit[0] $edit[1] $edit[2])) { return }
    }
    $script:MutationCount++
    $pointer = Join-JsonPointer $Edits[0][1]
    if ($CrossCheck)
    {
        if (Test-CrossChecks $null $clone) { Write-Fail $Capture.Name $pointer "mutation '$Label' passed the cross-checks" }
        return
    }
    $result = Test-Document $clone.ToJsonString() $script:FullBundle
    if ($ExpectValid -and -not $result.Valid)
    {
        Write-Fail $Capture.Name $pointer "mutation '$Label' should be accepted but was rejected: $($result.Errors[0].Pointer) $($result.Errors[0].Message)"
    }
    elseif (-not $ExpectValid -and $result.Valid)
    {
        Write-Fail $Capture.Name $pointer "mutation '$Label' was accepted"
    }
}

function Get-ResultIndex($Doc, [string]$Command)
{
    foreach ($match in (Find-JsonNodes $Doc @('results', '*', 'command')))
    {
        if ((Get-NodeScalar $match.Node) -ceq $Command) { return [int]$match.Segs[1] }
    }
    return -1
}

# The first node, across the captures, that matches a template and the optional filter ($Where gets the node).
function Find-FirstNode($Captures, [string[]]$Template, [scriptblock]$Where)
{
    foreach ($capture in $Captures)
    {
        foreach ($found in (Find-JsonNodes $capture.Doc $Template))
        {
            if (-not $Where -or (& $Where $found.Node)) { return @{ Capture = $capture; Found = $found } }
        }
    }
    return $null
}

# Whether any node under $Node (at any depth) is an object with one of $Keys: an entry with a failed derivation.
function Test-HasFailedEntry($Node, [string[]]$Keys = @('nameResolution', 'descriptionResolution', 'packageIdFailures'))
{
    if ($Node -is [System.Text.Json.Nodes.JsonObject])
    {
        foreach ($key in $Keys) { if ($Node.ContainsKey($key)) { return $true } }
        foreach ($member in $Node) { if (Test-HasFailedEntry $member.Value $Keys) { return $true } }
    }
    elseif ($Node -is [System.Text.Json.Nodes.JsonArray])
    {
        foreach ($item in $Node) { if (Test-HasFailedEntry $item $Keys) { return $true } }
    }
    return $false
}

function Get-Diagnostics($Docs)
{
    $samples = [ordered]@{}
    foreach ($doc in $Docs)
    {
        foreach ($entry in (Get-JsonEntries $doc @()))
        {
            if ($entry.Kind -ne 'object' -or $entry.Template -notmatch '/diagnostics/\*$|/diagnostic$') { continue }
            $code = Get-NodeScalar $entry.Node['code']
            if ($null -ne $code -and -not $samples.Contains($code)) { $samples[$code] = $entry.Node.ToJsonString() }
        }
    }
    return $samples
}

function Invoke-Mutations($Captures, $Reports, $Manifest)
{
    $conformance = @($Captures | Where-Object { $_.Class -eq 'conformance' -and $_.Valid })
    if ($conformance.Count -eq 0)
    {
        Write-Note 'no valid conformance capture; the mutation step did not run'
        return
    }
    $allCommands = @($Manifest['fullyValidated']) + @($Manifest['envelopeOnly'])
    # JsonObject is enumerable, so a pipeline would split each document into its members; collect them with foreach.
    $sources = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($conformance) + @($Reports | Where-Object Valid)) { $sources.Add($item.Doc) }
    $diagnostics = Get-Diagnostics $sources
    $envelopeDone = @{}

    # envelope mutations, on one capture per command
    foreach ($command in $allCommands)
    {
        $capture = $conformance | Where-Object { (Get-ResultIndex $_.Doc $command) -ge 0 } | Select-Object -First 1
        if (-not $capture) { Write-Note "no conformance capture has a '$command' result; its envelope mutations did not run"; continue }
        $i = Get-ResultIndex $capture.Doc $command
        Test-Mutation $capture 'unknown property in the result' @(, @('set', [string[]]@('results', "$i", '__unknownProperty'), '1'))
        foreach ($key in 'command', 'status', 'data', 'diagnostics') { Test-Mutation $capture "delete result $key" @(, @('remove', [string[]]@('results', "$i", $key), $null)) }
        Test-Mutation $capture 'result status bogus' @(, @('set', [string[]]@('results', "$i", 'status'), '"bogus"'))
        if ($envelopeDone.ContainsKey($capture.Name)) { continue }
        $envelopeDone[$capture.Name] = $true
        Test-Mutation $capture 'unknown top-level property' @(, @('set', [string[]]@('__unknownProperty'), '1'))
        Test-Mutation $capture 'unknown property in run' @(, @('set', [string[]]@('run', '__unknownProperty'), '1'))
        foreach ($key in 'schemaVersion', 'tool', 'run', 'results', 'diagnostics') { Test-Mutation $capture "delete $key" @(, @('remove', [string[]]@($key), $null)) }
        foreach ($key in 'id', 'startedAt', 'finishedAt', 'requestedCommands', 'verbose', 'status', 'exitCode') { Test-Mutation $capture "delete run $key" @(, @('remove', [string[]]@('run', $key), $null)) }
        Test-Mutation $capture 'run status bogus' @(, @('set', [string[]]@('run', 'status'), '"bogus"'))
        $startedAt = Get-NodeScalar (Get-JsonAt $capture.Doc @('run', 'startedAt')).Node
        Test-Mutation $capture 'timestamp without milliseconds' @(, @('set', [string[]]@('run', 'startedAt'), (ConvertTo-Json ($startedAt -replace '\.\d+Z$', 'Z'))))
        Test-Mutation $capture 'timestamp without Z' @(, @('set', [string[]]@('run', 'startedAt'), (ConvertTo-Json ($startedAt -replace 'Z$', ''))))
        $id = Get-NodeScalar (Get-JsonAt $capture.Doc @('run', 'id')).Node
        if ($id -cmatch '[A-F]') { Test-Mutation $capture 'lowercase run id' @(, @('set', [string[]]@('run', 'id'), (ConvertTo-Json $id.ToLowerInvariant()))) }
        Test-Mutation $capture 'run id without braces' @(, @('set', [string[]]@('run', 'id'), (ConvertTo-Json $id.Trim('{', '}'))))
        Test-Mutation $capture 'exitCode E_ACCESSDENIED' @(, @('set', [string[]]@('run', 'exitCode'), '-2147024891')) $true
        Test-Mutation $capture 'exitCode 2147483648' @(, @('set', [string[]]@('run', 'exitCode'), '2147483648'))
        $other = $allCommands | Where-Object { $_ -cnotin @((Find-JsonNodes $capture.Doc @('results', '*', 'command')) | ForEach-Object { Get-NodeScalar $_.Node }) } | Select-Object -First 1
        if ($other) { Test-Mutation $capture 'result command not requested' @(, @('set', [string[]]@('run', 'requestedCommands'), "[`"$other`"]")) -CrossCheck }

        # diagnostics: unknown property, unknown code, and every known code with its own and another code's subject
        $first = @(Find-JsonNodes $capture.Doc @('diagnostics', '*')) + @(Find-JsonNodes $capture.Doc @('results', '*', 'diagnostics', '*')) | Select-Object -First 1
        if ($first)
        {
            Test-Mutation $capture 'unknown property in a diagnostic' @(, @('set', [string[]]($first.Segs + '__unknownProperty'), '1'))
            Test-Mutation $capture 'diagnostic code bogus_code' @(, @('set', [string[]]($first.Segs + 'code'), '"bogus_code"'))
        }
        $appendAt = [string[]]@('diagnostics')
        # item 15: each code's operation names the APIs (or steps) that code's producer records
        $allowedOperations = @{}
        foreach ($rule in @($script:Docs[$CommonFile]['$defs']['diagnostic']['allOf']))
        {
            $operation = $rule['then']['properties']['operation']
            if ($operation) { $allowedOperations[$rule['if']['properties']['code']['const']] = @(if ($operation.Contains('enum')) { $operation['enum'] } else { $operation['const'] }) }
        }
        foreach ($code in $diagnostics.Keys)
        {
            $sample = $diagnostics[$code]
            Test-Mutation $capture "run-level $code diagnostic" @(, @('append', $appendAt, $sample)) $true
            $sampleObject = ConvertFrom-Json $sample -AsHashtable
            $subjectKeys = (@($sampleObject['subject'].Keys) | Sort-Object) -join ','
            $otherCode = $diagnostics.Keys | Where-Object { ((@((ConvertFrom-Json $diagnostics[$_] -AsHashtable)['subject'].Keys) | Sort-Object) -join ',') -ne $subjectKeys } | Select-Object -First 1
            if ($otherCode)
            {
                $swapped = (Read-JsonNode $sample).Node
                $swapped['subject'] = (Read-JsonNode $diagnostics[$otherCode]).Node['subject'].DeepClone()
                Test-Mutation $capture "$code with the subject of $otherCode" @(, @('append', $appendAt, $swapped.ToJsonString()))
            }
            $wrongOperation = 'FwpmFilterEnum0', 'IWbemServices::ExecQuery', 'collect_firewall_profiles' | Where-Object { $_ -cnotin $allowedOperations[$code] } | Select-Object -First 1
            if ($allowedOperations.Contains($code))
            {
                $bad = (Read-JsonNode $sample).Node
                $bad['operation'] = [System.Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json $wrongOperation))
                Test-Mutation $capture "$code with operation $wrongOperation" @(, @('append', $appendAt, $bad.ToJsonString()))
            }
            if ($code -eq 'referenced_callout_not_found')
            {
                foreach ($filterId in '"18446744073709551616"', '1')
                {
                    $bad = (Read-JsonNode $sample).Node
                    $bad['subject']['filterId'] = [System.Text.Json.Nodes.JsonNode]::Parse($filterId)
                    Test-Mutation $capture "referenced_callout_not_found filterId $filterId" @(, @('append', $appendAt, $bad.ToJsonString()))
                }
            }
            if ($code -eq 'local_profile_name_not_resolved')
            {
                $nameFailureEdits = [ordered]@{
                    'severity error'              = { param($d) $d['severity'] = [System.Text.Json.Nodes.JsonNode]::Parse('"error"') }
                    'operation read_profile_list' = { param($d) $d['operation'] = [System.Text.Json.Nodes.JsonNode]::Parse('"read_profile_list"') }
                    'null error'                  = { param($d) $d['error'] = $null }
                    'no localProfileSid'          = { param($d) [void]$d['subject'].Remove('localProfileSid') }
                    'empty localProfileSid'       = { param($d) $d['subject']['localProfileSid'] = [System.Text.Json.Nodes.JsonNode]::Parse('""') }
                    'subject property rules'      = { param($d) $d['subject']['property'] = [System.Text.Json.Nodes.JsonNode]::Parse('"rules"') }
                }
                foreach ($label in $nameFailureEdits.Keys)
                {
                    $bad = (Read-JsonNode $sample).Node
                    & $nameFailureEdits[$label] $bad
                    Test-Mutation $capture "local_profile_name_not_resolved with $label" @(, @('append', $appendAt, $bad.ToJsonString()))
                }
            }
        }
    }
    foreach ($code in @($script:Docs[$CommonFile]['$defs']['diagnosticCode']['enum'])) { if (-not $diagnostics.Contains($code)) { Write-Note "no report has a '$code' diagnostic; its subject mutations did not run" } }

    # local_profile_name_not_resolved is allowed only in a SID-owner section whose local profile check completed
    $nameFailureSample = $diagnostics['local_profile_name_not_resolved']
    $ownerSections = @(foreach ($capture in $conformance) { foreach ($found in (Find-JsonNodes $capture.Doc @('results', '*', 'data', 'stores', '*', 'userOwnerAnalysis'))) { @{ Capture = $capture; Found = $found } } })
    $nameFailureOwner = $ownerSections | Where-Object { $codes = Find-JsonNodes $_.Capture.Doc ([string[]]($_.Found.Segs + 'diagnostics', '*', 'code')); @($codes | Where-Object { (Get-NodeScalar $_.Node) -ceq 'local_profile_name_not_resolved' }).Count -gt 0 } | Select-Object -First 1
    if ($nameFailureOwner)
    {
        $segs = $nameFailureOwner.Found.Segs
        Test-Mutation $nameFailureOwner.Capture 'local_profile_name_not_resolved with localProfileCheck not_applicable' @(
            @('set', [string[]]($segs + 'localProfileCheck'), '"not_applicable"'),
            @('set', [string[]]($segs + 'missingLocalProfileRulesRecreated'), 'false'),
            @('remove', [string[]]($segs + 'missingLocalProfileRuleCount'), $null))
    }
    else { Write-Note 'no conformance capture has a local_profile_name_not_resolved diagnostic in a SID-owner section; its placement mutations did not run' }
    $failed = $ownerSections | Where-Object { (Get-NodeScalar $_.Found.Node['localProfileCheck']) -ceq 'failed' } | Select-Object -First 1
    if ($failed -and $nameFailureSample)
    {
        Test-Mutation $failed.Capture 'local_profile_name_not_resolved with localProfileCheck failed' @(, @('append', [string[]]($failed.Found.Segs + 'diagnostics'), $nameFailureSample))
    }
    elseif ($nameFailureSample) { Write-Note 'no conformance capture has a failed local profile check; its local_profile_name_not_resolved mutation did not run' }

    # item 14.3: owner lookups that failed operationally (uncheckedSidRules) and the FindFirstFileExW operation on application entries
    $checkedOwner = $ownerSections | Where-Object { (Get-NodeScalar $_.Found.Node['uncheckedSidRuleCount']) -eq 0 -and (Get-NodeScalar $_.Found.Node['localProfileCheck']) -cin 'completed', 'not_applicable' } | Select-Object -First 1
    if ($checkedOwner)
    {
        $segs = $checkedOwner.Found.Segs
        Test-Mutation $checkedOwner.Capture 'userOwnerAnalysis status completed with uncheckedSidRuleCount 1' @(, @('set', [string[]]($segs + 'uncheckedSidRuleCount'), '1'))
        Test-Mutation $checkedOwner.Capture 'userOwnerAnalysis status partial with uncheckedSidRuleCount 0 and a completed check' @(, @('set', [string[]]($segs + 'status'), '"partial"'))
        Test-Mutation $checkedOwner.Capture 'userOwnerAnalysis without uncheckedSidRules' @(, @('remove', [string[]]($segs + 'uncheckedSidRules'), $null))
        $uncheckedSample = '{"ruleId":"{mutation}","name":null,"localUserOwnerSid":"S-1-5-21-1-2-3-1001","operation":"LookupAccountSidW","error":{"domain":"hresult","code":2147944122,"hex":"0x800706BA"}}'
        Test-Mutation $checkedOwner.Capture 'uncheckedSidRuleCount 0 with a non-empty uncheckedSidRules' @(, @('append', [string[]]($segs + 'uncheckedSidRules'), $uncheckedSample))
    }
    else { Write-Note 'no conformance capture has a SID-owner section with uncheckedSidRuleCount 0 and a completed or not_applicable check; its unchecked-count mutations did not run' }
    $uncheckedOwner = @(foreach ($section in $ownerSections) { foreach ($found in (Find-JsonNodes $section.Capture.Doc ([string[]]($section.Found.Segs + 'uncheckedSidRules', '*')))) { @{ Capture = $section.Capture; Found = $found } } }) | Select-Object -First 1
    if ($uncheckedOwner)
    {
        $segs = $uncheckedOwner.Found.Segs
        Test-Mutation $uncheckedOwner.Capture 'uncheckedSidEntry without error' @(, @('remove', [string[]]($segs + 'error'), $null))
        Test-Mutation $uncheckedOwner.Capture 'uncheckedSidEntry without operation' @(, @('remove', [string[]]($segs + 'operation'), $null))
        Test-Mutation $uncheckedOwner.Capture 'uncheckedSidEntry operation FindFirstFileExW' @(, @('set', [string[]]($segs + 'operation'), '"FindFirstFileExW"'))
        Test-Mutation $uncheckedOwner.Capture 'uncheckedSidEntry with a reason' @(, @('set', [string[]]($segs + 'reason'), '"account_lookup_failed"'))
    }
    else { Write-Note 'no conformance capture has an uncheckedSidRules entry; its entry mutations did not run' }

    $applicationEntries = @(foreach ($capture in $conformance) { foreach ($list in 'missingApplicationRules', 'uncheckedApplicationRules') { foreach ($found in (Find-JsonNodes $capture.Doc @('results', '*', 'data', 'stores', '*', 'applicationAnalysis', $list, '*'))) { @{ Capture = $capture; Found = $found; List = $list; Reason = (Get-NodeScalar $found.Node['reason']) } } } })
    foreach ($list in 'missingApplicationRules', 'uncheckedApplicationRules')
    {
        $lookupEntry = $applicationEntries | Where-Object { $_.List -ceq $list -and $_.Reason -ceq 'file_lookup_failed' } | Select-Object -First 1
        if ($lookupEntry)
        {
            Test-Mutation $lookupEntry.Capture "$list file_lookup_failed entry without operation" @(, @('remove', [string[]]($lookupEntry.Found.Segs + 'operation'), $null))
            Test-Mutation $lookupEntry.Capture "$list file_lookup_failed entry with operation ConvertStringSidToSidW" @(, @('set', [string[]]($lookupEntry.Found.Segs + 'operation'), '"ConvertStringSidToSidW"'))
            Test-Mutation $lookupEntry.Capture "$list entry with operation and no reason or error" @(
                @('remove', [string[]]($lookupEntry.Found.Segs + 'reason'), $null),
                @('remove', [string[]]($lookupEntry.Found.Segs + 'error'), $null))
        }
        else { Write-Note "no conformance capture has a $list entry with reason file_lookup_failed; its operation mutations did not run" }
    }
    foreach ($reason in 'per_user_environment_variable', 'environment_expansion_failed')
    {
        $otherEntry = $applicationEntries | Where-Object { $_.Reason -ceq $reason } | Select-Object -First 1
        if ($otherEntry)
        {
            Test-Mutation $otherEntry.Capture "$reason entry with operation FindFirstFileExW" @(, @('set', [string[]]($otherEntry.Found.Segs + 'operation'), '"FindFirstFileExW"'))
        }
        else { Write-Note "no conformance capture has a $reason application entry; its operation mutation did not run" }
    }
    $expansionEntry = $applicationEntries | Where-Object { $_.Reason -ceq 'environment_expansion_failed' } | Select-Object -First 1
    if ($expansionEntry)
    {
        Test-Mutation $expansionEntry.Capture 'environment_expansion_failed entry without operation' @(, @('remove', [string[]]($expansionEntry.Found.Segs + 'operation'), $null))
    }
    $lookupEntry = $applicationEntries | Where-Object { $_.Reason -ceq 'file_lookup_failed' } | Select-Object -First 1
    if ($lookupEntry)
    {
        Test-Mutation $lookupEntry.Capture 'file_lookup_failed entry with operation ExpandEnvironmentStringsW' @(, @('set', [string[]]($lookupEntry.Found.Segs + 'operation'), '"ExpandEnvironmentStringsW"'))
    }

    # section rule (JSON-OUTPUT.md, "Sections and stores"): a section that writes an entry with a failed derivation is partial
    $storesTemplate = @('results', '*', 'data', 'stores', '*')
    $sectionMutations = @(
        @{ Section = 'duplicateAnalysis'; Label = 'duplicateAnalysis status failed'; Status = 'failed'; Where = { param($n) $true } },
        @{ Section = 'duplicateAnalysis'; Label = 'verbose duplicateAnalysis completed with a failed rule'; Status = 'completed'; Where = { param($n) $n.ContainsKey('duplicateSets') -and (Test-HasFailedEntry $n['duplicateSets']) } },
        @{ Section = 'duplicateAnalysis'; Label = 'verbose duplicateAnalysis partial with no failed rule'; Status = 'partial'; Where = { param($n) $n.ContainsKey('duplicateSets') -and $n['duplicateSets'].Count -gt 0 -and -not (Test-HasFailedEntry $n['duplicateSets']) } },
        @{ Section = 'applicationAnalysis'; Label = 'applicationAnalysis completed with a failed missingApplicationRules entry'; Status = 'completed'; Where = { param($n) $n.ContainsKey('missingApplicationRules') -and (Test-HasFailedEntry $n['missingApplicationRules']) -and (Get-NodeScalar $n['uncheckedApplicationRuleCount']) -eq 0 } },
        @{ Section = 'packageAnalysis'; Label = 'packageAnalysis completed with a failed missingPackageFamilyNameRules entry'; Status = 'completed'; Where = { param($n) -not $n.ContainsKey('diagnostics') -and $n.ContainsKey('missingPackageFamilyNameRules') -and (Test-HasFailedEntry $n['missingPackageFamilyNameRules']) } },
        @{ Section = 'userOwnerAnalysis'; Label = 'userOwnerAnalysis completed with a failed unresolvedSidRules entry'; Status = 'completed'; Where = { param($n) $n.ContainsKey('unresolvedSidRules') -and (Test-HasFailedEntry $n['unresolvedSidRules']) -and (Get-NodeScalar $n['uncheckedSidRuleCount']) -eq 0 } },
        @{ Section = 'cleanup'; Label = 'cleanup completed with a delete_rule action carrying nameResolution'; Status = 'completed'; Where = { param($n) (Get-NodeScalar $n['counts']['failedCount']) -eq 0 -and -not $n.ContainsKey('diagnostics') -and @($n['actions'] | Where-Object { (Get-NodeScalar $_['action']) -ceq 'delete_rule' -and $_.ContainsKey('nameResolution') }).Count -gt 0 } },
        @{ Section = 'cleanup'; Label = 'cleanup completed with a duplicate rules[] record carrying packageIdFailures'; Status = 'completed'; Where = { param($n) (Get-NodeScalar $n['counts']['failedCount']) -eq 0 -and -not $n.ContainsKey('diagnostics') -and @($n['actions'] | Where-Object { $_.ContainsKey('rules') -and (Test-HasFailedEntry $_['rules'] @('packageIdFailures')) }).Count -gt 0 } },
        @{ Section = 'cleanup'; Label = 'cleanup partial with failedCount 0, no diagnostics and no failed entry'; Status = 'partial'; Where = { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' -and (Get-NodeScalar $n['counts']['failedCount']) -eq 0 -and -not $n.ContainsKey('diagnostics') -and -not (Test-HasFailedEntry $n['actions']) } },
        @{ Section = 'inboundRuleAnalysis'; Label = 'inboundRuleAnalysis completed with a rule carrying userResolution'; Status = 'completed'; Where = { param($n) Test-HasFailedEntry $n @('userResolution') } }
    )
    foreach ($mutation in $sectionMutations)
    {
        $target = Find-FirstNode $conformance ([string[]]($storesTemplate + $mutation.Section)) $mutation.Where
        if ($target) { Test-Mutation $target.Capture $mutation.Label @(, @('set', [string[]]($target.Found.Segs + 'status'), "`"$($mutation.Status)`"")) }
        else { Write-Note "no conformance capture fits '$($mutation.Label)'; the mutation did not run" }
    }

    # Batch A packageIdFailures (section 3.9) and the derivation-failure diagnostics (section 7)
    $packageIdFailed = Find-FirstNode $conformance @('results', '*', 'data', 'stores', '*', 'duplicateAnalysis', 'duplicateSets', '*', 'rules', '*') { param($n) $n.ContainsKey('packageIdFailures') }
    if ($packageIdFailed)
    {
        $segs = $packageIdFailed.Found.Segs
        Test-Mutation $packageIdFailed.Capture 'packageIdFailures without packageIdSource' @(, @('remove', [string[]]($segs + 'packageIdSource'), $null))
        Test-Mutation $packageIdFailed.Capture 'packageIdFailures with a packageId string' @(, @('set', [string[]]($segs + 'packageId'), '"S-1-15-2-1-2-3-4-5-6-7"'))
        Test-Mutation $packageIdFailed.Capture 'package_id_not_derived without error' @(, @('remove', [string[]]($segs + 'packageIdFailures', 'diagnostic', 'error'), $null))
    }
    else { Write-Note 'no conformance capture has a rule entry with packageIdFailures; its mutations did not run' }
    $ownerFailure = Find-FirstNode $conformance @('results', '*', 'data', 'stores', '*', 'propertyFailures', '*') { param($n) (Get-NodeScalar $n['property']) -ceq 'localUserOwner' }
    if ($ownerFailure)
    {
        Test-Mutation $ownerFailure.Capture 'local_user_owner_not_resolved with operation derive_app_container_sid' @(, @('set', [string[]]($ownerFailure.Found.Segs + 'diagnostic', 'operation'), '"derive_app_container_sid"'))
        Test-Mutation $ownerFailure.Capture 'localUserOwner property failure with a package_id_not_derived code' @(, @('set', [string[]]($ownerFailure.Found.Segs + 'diagnostic', 'code'), '"package_id_not_derived"'))
    }
    else { Write-Note 'no conformance capture has a localUserOwner property failure; its mutations did not run' }

    # Batch A store rollup (section 7) and item 17 (section 5)
    $completedStore = Find-FirstNode $conformance $storesTemplate { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' -and $n.ContainsKey('applicationAnalysis') -and (Get-NodeScalar $n['applicationAnalysis']['status']) -ceq 'completed' }
    $failureSample = Find-FirstNode $conformance @('results', '*', 'data', 'stores', '*', 'ruleTextResolutionFailures', '*')
    if ($completedStore)
    {
        $segs = $completedStore.Found.Segs
        Test-Mutation $completedStore.Capture 'completed store with a partial section' @(, @('set', [string[]]($segs + 'applicationAnalysis', 'status'), '"partial"'))
        Test-Mutation $completedStore.Capture 'completed analyzed store without diagnostics' @(, @('remove', [string[]]($segs + 'diagnostics'), $null))
        if ($failureSample)
        {
            Test-Mutation $completedStore.Capture 'completed store with a non-empty failure list' @(, @('append', [string[]]($segs + 'ruleTextResolutionFailures'), $failureSample.Found.Node.ToJsonString()))
        }
    }
    else { Write-Note 'no conformance capture has a completed store with a completed applicationAnalysis; its rollup mutations did not run' }
    $completedCleanup = Find-FirstNode $conformance ([string[]]($storesTemplate + 'cleanup')) { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' }
    if ($completedCleanup)
    {
        Test-Mutation $completedCleanup.Capture 'completed cleanup with failedCount 1' @(, @('set', [string[]]($completedCleanup.Found.Segs + 'counts', 'failedCount'), '1'))
    }
    $completedInbound = Find-FirstNode $conformance $storesTemplate { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' -and $n.ContainsKey('inboundRuleAnalysis') }
    if ($completedInbound)
    {
        Test-Mutation $completedInbound.Capture 'completed inbound store with a partial analysis' @(, @('set', [string[]]($completedInbound.Found.Segs + 'inboundRuleAnalysis', 'status'), '"partial"'))
    }
    else { Write-Note 'no conformance capture has a completed inbound store; its rollup mutation did not run' }
    $skippedStore = Find-FirstNode $conformance $storesTemplate { param($n) (Get-NodeScalar $n['status']) -ceq 'skipped' }
    if ($skippedStore) { Test-Mutation $skippedStore.Capture 'skipped store with diagnostics' @(, @('set', [string[]]($skippedStore.Found.Segs + 'diagnostics'), '[]')) }
    else { Write-Note 'no conformance capture has a skipped store; its item 17 mutation did not run' }
    $countedStore = Find-FirstNode $conformance $storesTemplate { param($n) $n.ContainsKey('ruleCount') }
    if ($countedStore) { Test-Mutation $countedStore.Capture 'ruleCount store with diagnostics' @(, @('set', [string[]]($countedStore.Found.Segs + 'diagnostics'), '[]')) }
    else { Write-Note 'no conformance capture has a store with ruleCount; its item 17 mutation did not run' }

    # Batch C result shapes: what a completed result must carry, and what no result may carry
    $findResult = { param([string]$Command, [scriptblock]$Filter) Find-FirstNode $conformance @('results', '*') { param($n) (Get-NodeScalar $n['command']) -ceq $Command -and (& $Filter $n) }.GetNewClosure() }
    $wfpCompleted = & $findResult 'analyze_wfp' { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' -and $n.ContainsKey('data') -and $n['data'].ContainsKey('collection') }
    if ($wfpCompleted)
    {
        Test-Mutation $wfpCompleted.Capture 'completed analyze_wfp with data {}' @(, @('set', [string[]]($wfpCompleted.Found.Segs + 'data'), '{}'))
        Test-Mutation $wfpCompleted.Capture 'completed analyze_wfp without summary' @(, @('remove', [string[]]($wfpCompleted.Found.Segs + 'data', 'summary'), $null))
        Test-Mutation $wfpCompleted.Capture 'completed analyze_wfp without collection' @(, @('remove', [string[]]($wfpCompleted.Found.Segs + 'data', 'collection'), $null))
    }
    else { Write-Note 'no conformance capture has a completed analyze_wfp result; its Batch C mutations did not run' }
    $wfpInterrupted = & $findResult 'analyze_wfp' { param($n) (Get-NodeScalar $n['status']) -ceq 'failed' -and $n.ContainsKey('data') -and $n['data'].Count -eq 0 }
    if ($wfpInterrupted)
    {
        Test-Mutation $wfpInterrupted.Capture 'interrupted analyze_wfp with data {}' @(, @('set', [string[]]($wfpInterrupted.Found.Segs + 'data'), '{}')) $true
        Test-Mutation $wfpInterrupted.Capture 'interrupted analyze_wfp with a partial status and data {}' @(, @('set', [string[]]($wfpInterrupted.Found.Segs + 'status'), '"partial"'))
    }
    else { Write-Note 'no conformance capture has an interrupted analyze_wfp result; its Batch C mutations did not run' }
    $shieldsUpCompleted = & $findResult 'shields_up_change' { param($n) (Get-NodeScalar $n['status']) -ceq 'completed' -and $n['data'].ContainsKey('change') }
    if ($shieldsUpCompleted)
    {
        $changeSegs = [string[]]($shieldsUpCompleted.Found.Segs + 'data', 'change')
        Test-Mutation $shieldsUpCompleted.Capture 'completed Shields Up result without change' @(, @('remove', $changeSegs, $null))
        Test-Mutation $shieldsUpCompleted.Capture 'Shields Up change failed beside succeeded outcomes' @(, @('set', [string[]]($changeSegs + 'status'), '"failed"'))
        Test-Mutation $shieldsUpCompleted.Capture 'Shields Up observedMatchesRequest null while observed' @(, @('set', [string[]]($changeSegs + 'profiles', '0', 'observedMatchesRequest'), 'null'))
        Test-Mutation $shieldsUpCompleted.Capture 'Shields Up observedMatchesRequest string' @(, @('set', [string[]]($changeSegs + 'profiles', '0', 'observedMatchesRequest'), '"true"'))
        Test-Mutation $shieldsUpCompleted.Capture 'Shields Up observedStateStatus unavailable with observedMatchesRequest' @(, @('set', [string[]]($changeSegs + 'profiles', '0', 'observedStateStatus'), '"unavailable"'))
    }
    else { Write-Note 'no conformance capture has a completed Shields Up result; its Batch C mutations did not run' }
    $shieldsUpInterrupted = & $findResult 'shields_up_change' { param($n) $n['data'].ContainsKey('firewallProfiles') -and -not $n['data'].ContainsKey('change') -and (Get-NodeScalar $n['status']) -ceq 'partial' }
    if ($shieldsUpInterrupted)
    {
        Test-Mutation $shieldsUpInterrupted.Capture 'partial Shields Up result without change' @(, @('set', [string[]]($shieldsUpInterrupted.Found.Segs + 'status'), '"completed"'))
    }
    $summaryCallout = Find-FirstNode $conformance @('results', '*', 'data', 'summary', 'thirdPartyCallouts', '*')
    if ($summaryCallout)
    {
        Test-Mutation $summaryCallout.Capture 'symbolicName in a summary callout' @(, @('set', [string[]]($summaryCallout.Found.Segs + 'symbolicName'), '"x"'))
    }

    # Batch 8 R2 (F2) rules: list_app_packages result.status must match inventory.status and appContainers.status
    $listAppAcFailed = & $findResult 'list_app_packages' {
        param($n)
        $n['data'].ContainsKey('inventory') -and $n['data'].ContainsKey('appContainers') -and
            (Get-NodeScalar $n['data']['appContainers']['status']) -ceq 'failed' -and
            (Get-NodeScalar $n['data']['inventory']['status']) -cne 'failed'
    }
    if ($listAppAcFailed)
    {
        Test-Mutation $listAppAcFailed.Capture 'list_app_packages completed result when appContainers is failed' @(, @('set', [string[]]($listAppAcFailed.Found.Segs + 'status'), '"completed"'))
    }
    else { Write-Note 'no conformance capture has list_app_packages with appContainers failed and inventory non-failed; its F2 mutation did not run' }

    $listAppAcCompleted = & $findResult 'list_app_packages' {
        param($n)
        $n['data'].ContainsKey('inventory') -and $n['data'].ContainsKey('appContainers') -and
            (Get-NodeScalar $n['data']['appContainers']['status']) -ceq 'completed' -and
            (Get-NodeScalar $n['data']['inventory']['status']) -cne 'completed'
    }
    if ($listAppAcCompleted)
    {
        Test-Mutation $listAppAcCompleted.Capture 'list_app_packages failed result when appContainers is completed' @(, @('set', [string[]]($listAppAcCompleted.Found.Segs + 'status'), '"failed"'))
    }
    else { Write-Note 'no conformance capture has list_app_packages with appContainers completed and inventory non-completed; its F2 mutation did not run' }

    $listAppBothCompleted = & $findResult 'list_app_packages' {
        param($n)
        $n['data'].ContainsKey('inventory') -and $n['data'].ContainsKey('appContainers') -and
            (Get-NodeScalar $n['data']['inventory']['status']) -ceq 'completed' -and
            (Get-NodeScalar $n['data']['appContainers']['status']) -ceq 'completed'
    }
    if ($listAppBothCompleted)
    {
        Test-Mutation $listAppBothCompleted.Capture 'list_app_packages partial result when inventory and appContainers are completed' @(, @('set', [string[]]($listAppBothCompleted.Found.Segs + 'status'), '"partial"'))
    }
    else { Write-Note 'no conformance capture has list_app_packages with both inventory and appContainers completed; its F2 mutation did not run' }

    $listAppInvPartial = & $findResult 'list_app_packages' {
        param($n)
        $n['data'].ContainsKey('inventory') -and $n['data'].ContainsKey('appContainers') -and
            (Get-NodeScalar $n['data']['inventory']['status']) -ceq 'partial' -and
            (Get-NodeScalar $n['data']['appContainers']['status']) -ceq 'completed'
    }
    if ($listAppInvPartial)
    {
        Test-Mutation $listAppInvPartial.Capture 'list_app_packages completed result when inventory is partial and appContainers is completed' @(, @('set', [string[]]($listAppInvPartial.Found.Segs + 'status'), '"completed"'))
    }
    else { Write-Note 'no conformance capture has list_app_packages with inventory partial and appContainers completed; its F2 mutation did not run' }

    # Batch 2 rules: clean_rules forbids filterRankings, cleanup remainingDuplicate* counts are mutually required,
    # and analyze_rules packageAnalysis forbids full-name (info) app_container_sid_not_derived diagnostics.
    $cleanCaptures = @($conformance | Where-Object { (Get-ResultIndex $_.Doc 'clean_rules') -ge 0 })
    $cleanStore = Find-FirstNode $cleanCaptures @('results', '*', 'data', 'stores', '*') {
        param($n)
        $n.ContainsKey('cleanup') -and $n['cleanup'].ContainsKey('remainingDuplicateSetCount') -and $n['cleanup'].ContainsKey('remainingDuplicateRuleCount')
    }
    if ($cleanStore)
    {
        Test-Mutation $cleanStore.Capture 'clean_rules store with filterRankings' @(, @('set', [string[]]($cleanStore.Found.Segs + 'filterRankings'), '{"status":"completed","correlationMethod":"rule_name","filterScope":"all_wfp_filters","limit":3,"byFilterCount":[],"byFilterConditionCount":[]}'))
        Test-Mutation $cleanStore.Capture 'clean_rules cleanup without remainingDuplicateSetCount' @(, @('remove', [string[]]($cleanStore.Found.Segs + 'cleanup', 'remainingDuplicateSetCount'), $null))
        Test-Mutation $cleanStore.Capture 'clean_rules cleanup without remainingDuplicateRuleCount' @(, @('remove', [string[]]($cleanStore.Found.Segs + 'cleanup', 'remainingDuplicateRuleCount'), $null))
    }
    else { Write-Note 'no conformance capture has a clean_rules store with remainingDuplicate counts; its Batch 2 mutations did not run' }

    $analyzeCaptures = @($conformance | Where-Object { (Get-ResultIndex $_.Doc 'analyze_rules') -ge 0 })
    $analyzePkgWithDiags = Find-FirstNode $analyzeCaptures @('results', '*', 'data', 'stores', '*', 'packageAnalysis') {
        param($n)
        $n.ContainsKey('diagnostics') -and (Get-NodeScalar $n['status']) -ceq 'partial'
    }
    if ($analyzePkgWithDiags)
    {
        $fullNameDiagJson = '{"severity":"info","code":"app_container_sid_not_derived","message":"App-container SID could not be derived from package full name.","operation":"DeriveAppContainerSidFromAppContainerName","subject":{"property":"installedPackages","packageFullName":"Bad.Full_1.0.0.0_x64__x"},"error":{"domain":"hresult","code":2147942487,"hex":"0x80070057"}}'
        Test-Mutation $analyzePkgWithDiags.Capture 'analyze_rules packageAnalysis with full-name info diagnostic' @(, @('set', [string[]]($analyzePkgWithDiags.Found.Segs + 'diagnostics'), "[$fullNameDiagJson]"))
    }
    else { Write-Note 'no conformance capture has a partial analyze_rules packageAnalysis with diagnostics; its Batch 2 mutation did not run' }

    # Batch 3 (Issue 3) rules:
    # - partial cleanup with only missing_package_not_confirmed (failedCount 0, no cleanup_interrupted, no failed derivation) is rejected
    # - completed cleanup with cleanup_interrupted diagnostic is rejected
    # - delete_rule with reason missing_package_family_name requires packageFamilyName and forbids application / localUserOwnerSid
    $partialNotConfirmedCleanup = Find-FirstNode $cleanCaptures @('results', '*', 'data', 'stores', '*', 'cleanup') {
        param($n)
        if ((Get-NodeScalar $n['status']) -cne 'partial') { return $false }
        if ((Get-NodeScalar $n['counts']['failedCount']) -ne 0) { return $false }
        if (Test-HasFailedEntry $n['actions']) { return $false }
        if (-not $n.ContainsKey('diagnostics')) { return $false }
        $codes = @($n['diagnostics'] | ForEach-Object { Get-NodeScalar $_['code'] })
        ($codes -ccontains 'missing_package_not_confirmed') -and ($codes -ccontains 'cleanup_interrupted')
    }
    if ($partialNotConfirmedCleanup)
    {
        $notConfirmedOnly = @($partialNotConfirmedCleanup.Found.Node['diagnostics'] | Where-Object { (Get-NodeScalar $_['code']) -ceq 'missing_package_not_confirmed' })
        $notConfirmedJson = '[' + (($notConfirmedOnly | ForEach-Object { $_.ToJsonString() }) -join ',') + ']'
        Test-Mutation $partialNotConfirmedCleanup.Capture 'clean_rules partial cleanup with only missing_package_not_confirmed diagnostic' @(, @('set', [string[]]($partialNotConfirmedCleanup.Found.Segs + 'diagnostics'), $notConfirmedJson))
    }
    else { Write-Note 'no conformance capture has a partial cleanup with both missing_package_not_confirmed and cleanup_interrupted (and failedCount 0); its Issue 3 mutation did not run' }

    $completedCleanup = Find-FirstNode $cleanCaptures @('results', '*', 'data', 'stores', '*', 'cleanup') {
        param($n)
        (Get-NodeScalar $n['status']) -ceq 'completed' -and (Get-NodeScalar $n['counts']['failedCount']) -eq 0 -and -not (Test-HasFailedEntry $n['actions'])
    }
    if ($completedCleanup)
    {
        $interruptedDiagJson = '{"severity":"error","code":"cleanup_interrupted","message":"An error stopped the cleanup of this store; the actions taken before it are listed.","operation":"clean_rules","subject":{"property":"cleanup"},"error":{"domain":"hresult","code":2147500037,"hex":"0x80004005"}}'
        Test-Mutation $completedCleanup.Capture 'clean_rules completed cleanup with cleanup_interrupted diagnostic' @(, @('set', [string[]]($completedCleanup.Found.Segs + 'diagnostics'), "[$interruptedDiagJson]"))
    }
    else { Write-Note 'no conformance capture has a completed cleanup; its Issue 3 cleanup_interrupted mutation did not run' }

    $missingPkgAction = Find-FirstNode $cleanCaptures @('results', '*', 'data', 'stores', '*', 'cleanup', 'actions', '*') {
        param($n)
        (Get-NodeScalar $n['action']) -ceq 'delete_rule' -and (Get-NodeScalar $n['reason']) -ceq 'missing_package_family_name' -and $n.ContainsKey('packageFamilyName')
    }
    if ($missingPkgAction)
    {
        Test-Mutation $missingPkgAction.Capture 'delete_rule missing_package_family_name with application' @(, @('set', [string[]]($missingPkgAction.Found.Segs + 'application'), '"C:\\Program Files\\Contoso\\app.exe"'))
        Test-Mutation $missingPkgAction.Capture 'delete_rule missing_package_family_name with localUserOwnerSid' @(, @('set', [string[]]($missingPkgAction.Found.Segs + 'localUserOwnerSid'), '"S-1-5-21-1-2-3-1001"'))
        $removePkgEdits = @()
        foreach ($pkgKey in 'packageFamilyName', 'packageId', 'packageIdSource')
        {
            if ($missingPkgAction.Found.Node.ContainsKey($pkgKey))
            {
                $removePkgEdits += , @('remove', [string[]]($missingPkgAction.Found.Segs + $pkgKey), $null)
            }
        }
        Test-Mutation $missingPkgAction.Capture 'delete_rule missing_package_family_name without packageFamilyName' $removePkgEdits
    }
    else { Write-Note 'no conformance capture has a missing_package_family_name delete_rule action; its Issue 3 mutations did not run' }

    # structural mutations, per fully validated command: each object, status, count and typed field at its first occurrence
    foreach ($command in @($Manifest['fullyValidated']))
    {
        $seen = @{}
        foreach ($capture in $conformance)
        {
            $i = Get-ResultIndex $capture.Doc $command
            if ($i -lt 0) { continue }
            foreach ($entry in (Get-JsonEntries (Get-JsonAt $capture.Doc @('results', "$i", 'data')).Node ([string[]]@('results', "$i", 'data'))))
            {
                $key = "$($entry.Kind) $($entry.Template)"
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $segs = $entry.Segs
                $name = $segs[-1]
                $value = Get-NodeScalar $entry.Node
                if ($entry.Kind -eq 'object')
                {
                    Test-Mutation $capture "unknown property at $($entry.Template)" @(, @('set', [string[]]($segs + '__unknownProperty'), '1'))
                    if ($entry.Node.ContainsKey('code') -and $entry.Node.ContainsKey('state') -and $entry.Node.Count -eq 2)
                    {
                        Test-Mutation $capture 'coded value null code with a state' @(, @('set', $segs, '{"code":null,"state":"true"}'))
                        Test-Mutation $capture 'coded value code with unavailable' @(, @('set', $segs, '{"code":1,"state":"unavailable"}'))
                        $state = Get-NodeScalar $entry.Node['state']
                        if ($state -cin 'true', 'false') { Test-Mutation $capture 'boolean coded value with an action state' @(, @('set', [string[]]($segs + 'state'), '"block"')) }
                        if ($state -cin 'allow', 'block') { Test-Mutation $capture 'action coded value with a boolean state' @(, @('set', [string[]]($segs + 'state'), '"true"')) }
                    }
                    if ($entry.Node.ContainsKey('hex') -and $entry.Node.ContainsKey('domain'))
                    {
                        Test-Mutation $capture 'lowercase error.hex' @(, @('set', [string[]]($segs + 'hex'), '"0xdeadbeef"'))
                        Test-Mutation $capture 'error.code 4294967295' @(, @('set', [string[]]($segs + 'code'), '4294967295')) $true
                        Test-Mutation $capture 'error.code -1' @(, @('set', [string[]]($segs + 'code'), '-1'))
                    }
                }
                elseif ($entry.Kind -eq 'scalar')
                {
                    if ($name -ceq 'status' -and $value -is [string]) { Test-Mutation $capture "status bogus at $($entry.Template)" @(, @('set', $segs, '"bogus"')) }
                    if ($name -cmatch '(Count|^count|^limit)$' -and $value -is [double])
                    {
                        Test-Mutation $capture "count -1 at $($entry.Template)" @(, @('set', $segs, '-1'))
                        Test-Mutation $capture "count 1.5 at $($entry.Template)" @(, @('set', $segs, '1.5'))
                    }
                    if ($name -ceq 'localUserOwnerSid')
                    {
                        Test-Mutation $capture "number localUserOwnerSid at $($entry.Template)" @(, @('set', $segs, '5'))
                        Test-Mutation $capture "free-text localUserOwnerSid at $($entry.Template)" @(, @('set', $segs, '"not-a-sid"')) $true
                        # a diagnostic subject names the SID that failed, and an inbound rule writes the SID only when it has one
                        $nullAccepted = $entry.Template -notmatch '/diagnostic/subject/localUserOwnerSid$|/inboundRuleAnalysis/'
                        Test-Mutation $capture "null localUserOwnerSid at $($entry.Template)" @(, @('set', $segs, 'null')) $nullAccepted
                    }
                    if ($entry.Template -match '/ruleIds/\*$')
                    {
                        Test-Mutation $capture "null ruleIds item at $($entry.Template)" @(, @('set', $segs, 'null')) $true
                        Test-Mutation $capture "number ruleIds item at $($entry.Template)" @(, @('set', $segs, '5'))
                    }
                }
            }
        }
        if ($seen.Count -eq 0) { Write-Note "no conformance capture has a '$command' result; its structural mutations did not run" }
    }

    # verbosity, per verboseOnly row
    foreach ($row in @($Manifest['verboseOnly']))
    {
        foreach ($command in @($row['commands']))
        {
            if ($command -cnotin @($Manifest['fullyValidated'])) { continue }
            $rowPath = Split-JsonPointer $row['path']
            $parentPath = Get-ParentSegments $rowPath
            $guard = @($script:OverlayRows[$command] | Where-Object { $_.Path -ceq $row['path'] } | Select-Object -First 1)
            $exercised = $false
            foreach ($capture in $conformance)
            {
                $i = Get-ResultIndex $capture.Doc $command
                if ($i -lt 0) { continue }
                $verbose = Get-NodeScalar (Get-JsonAt $capture.Doc @('run', 'verbose')).Node
                if ($verbose)
                {
                    $found = Find-JsonNodes $capture.Doc ([string[]](@('results', "$i") + $rowPath))
                    if ($found.Count -eq 0) { continue }
                    $exercised = $true
                    Test-Mutation $capture "delete verbose-only $($row['path'])" @($found | ForEach-Object { , @('remove', $_.Segs, $null) })
                    Test-Mutation $capture "run.verbose false with $($row['path'])" @(, @('set', [string[]]@('run', 'verbose'), 'false'))
                }
                else
                {
                    $parents = Find-JsonNodes $capture.Doc ([string[]](@('results', "$i") + $parentPath))
                    $guarded = @($parents | Where-Object { Test-Guard $capture.Doc $_.Segs $parentPath $guard })
                    if ($parents.Count -gt 0)
                    {
                        Test-Mutation $capture "insert verbose-only $($row['path'])" @(, @('set', [string[]]($parents[0].Segs + $rowPath[-1]), '[]'))
                    }
                    if ($guarded.Count -gt 0)
                    {
                        Test-Mutation $capture "run.verbose true without $($row['path'])" @(, @('set', [string[]]@('run', 'verbose'), 'true'))
                    }
                }
                if ($exercised) { break }
            }
            if (-not $exercised)
            {
                if ($script:GapRows.ContainsKey("$command|$($row['path'])")) { Write-Note "known gap: no verbose conformance capture has $($row['path']) for '$command'" }
                else { Write-Fail 'schema-coverage.json' '/verboseOnly' "no verbose conformance capture has $($row['path']) for '$command'; the row is not exercised" }
            }
        }
    }
    Write-Note "mutations: $($script:MutationCount) checked"
}

# Whether an overlay row's guard (the if conditions above it) holds at a concrete parent path.
function Test-Guard($Doc, [string[]]$ParentSegs, [string[]]$ParentTemplate, $Row)
{
    if (-not $Row -or $Row.Count -eq 0 -or -not $Row[0] -or @($Row[0].Guard).Count -eq 0) { return $true }
    foreach ($fact in $Row[0].Guard)
    {
        $template = Split-JsonPointer $fact.Path
        $concrete = [System.Collections.Generic.List[string]]::new()
        $prefix = $ParentSegs.Count - $ParentTemplate.Count
        for ($k = 0; $k -lt $prefix; $k++) { $concrete.Add($ParentSegs[$k]) }
        for ($k = 0; $k -lt $template.Count; $k++)
        {
            $concrete.Add($(if ($k -lt $ParentTemplate.Count -and $template[$k] -ceq $ParentTemplate[$k]) { $ParentSegs[$prefix + $k] } else { $template[$k] }))
        }
        if (-not (Test-FactAt $Doc ([string[]]$concrete.ToArray()) $fact)) { return $false }
    }
    return $true
}

#endregion

#region Step 7: coverage

function Test-FactAt($Doc, [string[]]$Segments, $Fact)
{
    $at = Get-JsonAt $Doc $Segments
    switch ($Fact.Op)
    {
        'present' { return $at.Exists }
        'absent' { return -not $at.Exists }
        'equals' { return $at.Exists -and (Get-Canonical (Get-NodeScalar $at.Node)) -ceq (Get-Canonical $Fact.Value) }
        'notEquals' { return $at.Exists -and (Get-Canonical (Get-NodeScalar $at.Node)) -cne (Get-Canonical $Fact.Value) }
        'in' { return $at.Exists -and (Get-Canonical (Get-NodeScalar $at.Node)) -cin @(@($Fact.Value) | ForEach-Object { Get-Canonical $_ }) }
        'notIn' { return $at.Exists -and (Get-Canonical (Get-NodeScalar $at.Node)) -cnotin @(@($Fact.Value) | ForEach-Object { Get-Canonical $_ }) }
    }
    return $false
}

function Test-PredicateOnDocument($Predicate, $Doc)
{
    $command = $Predicate['command']
    foreach ($match in (Find-JsonNodes $Doc (Split-JsonPointer $Predicate['instancePath'])))
    {
        if ($command -cne '*')
        {
            if ($match.Segs.Count -lt 2 -or $match.Segs[0] -cne 'results') { continue }
            if ((Get-NodeScalar (Get-JsonAt $Doc @('results', $match.Segs[1], 'command')).Node) -cne $command) { continue }
        }
        if ($Predicate.Contains('equals') -and (Get-Canonical (Get-NodeScalar $match.Node)) -cne (Get-Canonical $Predicate['equals'])) { continue }
        $ok = $true
        foreach ($clause in @($Predicate['where']))
        {
            if ($null -eq $clause) { continue }
            $op = @($clause.Keys | Where-Object { $_ -cne 'path' })[0]
            $value = $clause[$op]
            if ($op -eq 'present') { $op = if ($value) { 'present' } else { 'absent' }; $value = $null }
            if (-not (Test-FactAt $Doc (Resolve-WherePath $match.Segs $clause['path']) @{ Op = $op; Value = $value })) { $ok = $false; break }
        }
        if ($ok) { return $true }
    }
    return $false
}

function Get-RelativePath([string[]]$From, [string[]]$To)
{
    $common = 0
    while ($common -lt $From.Count -and $common -lt $To.Count -and $From[$common] -ceq $To[$common]) { $common++ }
    $tokens = @(for ($k = $common; $k -lt $From.Count; $k++) { '..' }) + @(for ($k = $common; $k -lt $To.Count; $k++) { $To[$k] })
    return $tokens -join '/'
}

function New-Suggestion($Target, $Reach)
{
    $location = $Target.Location
    $stem = ($location -replace '\.schema\.json#', ':' -replace '/\$defs/', '' -replace '/properties/', '.' -replace '/', '.')
    $id = if ($Target.HasValue) { "$stem=$(if ($null -eq $Target.Value) { 'null' } else { $Target.Value })" } else { $stem }
    $suggestion = [ordered]@{ id = $id; schemaLocation = $location; command = $(if ($Reach.Command) { $Reach.Command } else { '*' }); instancePath = $Reach.Inst }
    if ($Target.HasValue) { $suggestion['equals'] = $Target.Value } else { $suggestion['present'] = $true }
    $where = @()
    $base = Split-JsonPointer $Reach.Inst
    foreach ($condition in $Reach.Conds)
    {
        $path = if ($condition.Path.Contains('*')) { Get-RelativePath $base (Split-JsonPointer $condition.Path) } else { $condition.Path }
        $clause = [ordered]@{ path = $path }
        switch ($condition.Op)
        {
            'absent' { $clause['present'] = $false }
            'present' { $clause['present'] = $true }
            default { $clause[$condition.Op] = $condition.Value }
        }
        $where += $clause
    }
    if ($where.Count -gt 0) { $suggestion['where'] = $where }
    return $suggestion
}

function Invoke-Coverage($Eligible)
{
    $docs = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Eligible) { $docs.Add($item.Doc) }
    $covered = 0
    foreach ($entry in $script:Predicates)
    {
        $hit = $false
        foreach ($doc in $docs) { if (Test-PredicateOnDocument $entry.Predicate $doc) { $hit = $true; break } }
        $gap = $script:GapTargets.ContainsKey($entry.TargetKey)
        if ($hit)
        {
            $covered++
            if ($gap) { Write-Note "known gap is now covered by '$($entry.Id)'; remove knownGaps/$($script:GapTargets[$entry.TargetKey])" }
        }
        elseif (-not $gap)
        {
            Write-Fail 'schema-coverage.json' "/predicates/$($entry.Index)" "'$($entry.Id)' is not met by any conformance capture"
        }
    }
    Write-Note "coverage: $covered of $($script:Predicates.Count) predicates met; $($script:GapTargets.Count) known gaps; $($docs.Count) conformance captures"
    foreach ($target in $script:MissingTargets)
    {
        $suggestion = $null
        foreach ($reach in $target.Reaches)
        {
            $candidate = New-Suggestion $target $reach
            $hashtable = ConvertFrom-Json (ConvertTo-Json $candidate -Depth 10 -Compress) -AsHashtable
            $met = $false
            foreach ($doc in $docs) { if (Test-PredicateOnDocument $hashtable $doc) { $met = $true; break } }
            if ($met) { $suggestion = $candidate; break }
        }
        if (-not $suggestion) { $suggestion = New-Suggestion $target $target.Reaches[0] }
        Write-Host "SUGGEST $(ConvertTo-Json $suggestion -Depth 10 -Compress)"
    }
}

#endregion

#region Main

$SchemaPath = [System.IO.Path]::GetFullPath($SchemaPath)
$WorkPath = [System.IO.Path]::GetFullPath($WorkPath)
$TestExe = [System.IO.Path]::GetFullPath($TestExe)
$script:LintFailures = @{}
$script:Predicates = [System.Collections.Generic.List[object]]::new()
$script:MissingTargets = [System.Collections.Generic.List[object]]::new()
$script:GapTargets = @{}
$script:GapRows = @{}
$script:OverlayRows = @{}

if ($ReportsOnly)
{
    if ($CapturePath)
    {
        Write-Fail 'Test-NetDropJsonSchemas.ps1' '/' '-ReportsOnly cannot be combined with -CapturePath'
        Write-Host "NOTE $($script:FailCount) failure(s)"
        exit 1
    }
    if ($ReportPath.Count -eq 0 -or @($ReportPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -eq 0)
    {
        Write-Fail 'Test-NetDropJsonSchemas.ps1' '/' '-ReportsOnly requires -ReportPath'
        Write-Host "NOTE $($script:FailCount) failure(s)"
        exit 1
    }
    if (@($ReportPath | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0)
    {
        Write-Fail 'Test-NetDropJsonSchemas.ps1' '/' '-ReportPath contains an empty path'
        Write-Host "NOTE $($script:FailCount) failure(s)"
        exit 1
    }
}

# Step 1
$manifest = $null
try
{
    $manifest = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $ManifestPath -Raw) -AsHashtable -Depth 64
}
catch
{
    Write-Fail (Split-Path $ManifestPath -Leaf) '/' "does not load: $($_.Exception.Message)"
}
Read-Schemas
$setOk = $false
if ($manifest -and $script:Docs.Count -gt 0)
{
    $failuresBefore = $script:FailCount
    $setOk = Test-SchemaSet $manifest
    if ($setOk)
    {
        Add-Reaches $RootFile $script:Docs[$RootFile] '' '' @() $null
        Test-Manifest $manifest
    }
    if ($script:FailCount -eq $failuresBefore)
    {
        foreach ($name in $script:Docs.Keys) { if ($script:LintFailures[$name] -eq 0) { Write-Pass $name } }
        Write-Pass (Split-Path $ManifestPath -Leaf)
    }
}
Write-Note "reachable definitions: $($script:ReachableDefs.Count); coverage targets: $($script:Targets.Count)"

$step1Ok = ($script:FailCount -eq 0)

# Step 2
$bundled = $false
if ($setOk)
{
    $script:FullBundle = New-Bundle $null $RootFile
    $script:EnvelopeBundle = New-Bundle "$RootFile#/`$defs/envelopeReport" $RootFile
    $script:EventsLineBundle = New-Bundle $null $EventsLineFile
    $bundled = (Test-Bundle 'full bundle' $script:FullBundle) -and
        (Test-Bundle 'envelope bundle' $script:EnvelopeBundle) -and
        (Test-Bundle 'events-line bundle' $script:EventsLineBundle)
}

$captures = [System.Collections.Generic.List[object]]::new()
$reports = [System.Collections.Generic.List[object]]::new()
$jsonLinesOnly = ($JsonLinesPath.Count -gt 0 -and -not $CapturePath -and $ReportPath.Count -eq 0)
if ($bundled)
{
    # Step 3
    if (-not $jsonLinesOnly -and -not $ReportsOnly)
    {
        if ($CapturePath)
        {
            $captures = Test-Captures ([System.IO.Path]::GetFullPath($CapturePath)) $manifest
        }
        elseif (Initialize-WorkPath)
        {
            $synthetic = Join-Path $WorkPath 'synthetic'
            $syntheticJsonl = Join-Path $WorkPath 'synthetic-jsonl'
            if (Invoke-TestExe $synthetic $syntheticJsonl)
            {
                $captures = Test-Captures $synthetic $manifest
                foreach ($file in Get-ChildItem -LiteralPath $syntheticJsonl -Filter '*.jsonl' -File | Sort-Object Name)
                {
                    $null = Test-JsonLinesFile $file.FullName $file.FullName $script:EventsLineBundle
                }
            }
        }
    }

    # Step 4
    foreach ($path in $ReportPath)
    {
        if (Test-Path -LiteralPath $path -PathType Container)
        {
            $reportFiles = @(Get-ChildItem -LiteralPath $path -Filter '*.json' -File -Recurse | Sort-Object FullName)
            if ($ReportsOnly -and $reportFiles.Count -eq 0)
            {
                Write-Fail $path '/' 'the report folder contains no *.json files'
            }
            foreach ($file in $reportFiles)
            {
                $report = Test-ReportFile $file.FullName $file.FullName $script:FullBundle
                if ($report) { $reports.Add($report) }
            }
        }
        elseif (Test-Path -LiteralPath $path -PathType Leaf)
        {
            $report = Test-ReportFile $path $path $script:FullBundle
            if ($report) { $reports.Add($report) }
        }
        else
        {
            Write-Fail $path '/' 'the report path does not exist'
        }
    }

    # Step 4b: live event JSON Lines streams
    foreach ($path in $JsonLinesPath)
    {
        if (Test-Path -LiteralPath $path -PathType Container)
        {
            $jsonlFiles = @(Get-ChildItem -LiteralPath $path -Filter '*.jsonl' -File -Recurse | Sort-Object FullName)
            if ($jsonlFiles.Count -eq 0)
            {
                Write-Fail $path '/' 'the JSONL folder contains no *.jsonl files'
            }
            foreach ($file in $jsonlFiles)
            {
                $null = Test-JsonLinesFile $file.FullName $file.FullName $script:EventsLineBundle
            }
        }
        elseif (Test-Path -LiteralPath $path -PathType Leaf)
        {
            $null = Test-JsonLinesFile $path $path $script:EventsLineBundle
        }
        else
        {
            Write-Fail $path '/' 'the JSONL path does not exist'
        }
    }

    # Steps 5 and 7 (step 6 runs with each report above)
    if ($ReportsOnly)
    {
        Write-Note '-ReportsOnly: skipped capture validation, mutations, and coverage'
    }
    elseif (-not $jsonLinesOnly)
    {
        if ($step1Ok) { Invoke-Mutations $captures $reports $manifest }
        # Coverage counts only conformance captures, so it does not depend on the machine; real reports are validated above.
        Invoke-Coverage @($captures | Where-Object { $_.Class -eq 'conformance' -and $_.Valid })
    }
}
elseif ($script:FailCount -eq 0)
{
    Write-Fail $SchemaPath '/' 'the schemas were not bundled, so nothing was validated'
}

if ($script:FailCount -gt 0)
{
    Write-Host "NOTE $($script:FailCount) failure(s)"
    exit 1
}
Write-Host 'NOTE no failures'
exit 0

#endregion
