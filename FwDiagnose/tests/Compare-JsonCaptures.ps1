<#
.SYNOPSIS
Compares two folders of ProfileJsonReportTests captures, ignoring run timestamps and run ids.

.DESCRIPTION
Run ProfileJsonReportTests.exe with FWDIAGNOSE_JSON_CAPTURE_DIR set once from a base build and once from a head
build, then compare the two folders. The captures come from fixtures, so a refactor that must not change the JSON
output produces identical captures apart from the run timestamps (startedAt, finishedAt), the run id, and WIL
failure messages, which embed source lines, addresses and thread ids. Any other
difference, a missing capture, or an extra capture fails the comparison.

.EXAMPLE
.\Compare-JsonCaptures.ps1 -BasePath ..\..\x64\Debug\captures-base -HeadPath ..\..\x64\Debug\captures-head
#>
param(
    [Parameter(Mandatory)] [string]$BasePath,
    [Parameter(Mandatory)] [string]$HeadPath
)

$ErrorActionPreference = 'Stop'

function Get-NormalizedText([string]$Path)
{
    $text = [System.IO.File]::ReadAllText($Path)
    $text = $text -replace '"(startedAt|finishedAt)": "[^"]*"', '"$1": "<time>"'
    $text = $text -replace '"id": "\{[0-9A-Fa-f-]{36}\}"', '"id": "<run id>"'
    # WIL failure text embeds the source line, code addresses, the thread id and an exception counter
    $text = $text -replace '"(?:[^"\\]|\\.)*\.cpp\(\d+\)\\\\[^"]*?\(caller: (?:[^"\\]|\\.)*"', '"<wil failure message>"'
    return $text
}

$baseFiles = @(Get-ChildItem -LiteralPath $BasePath -File | Sort-Object Name)
$headFiles = @(Get-ChildItem -LiteralPath $HeadPath -File | Sort-Object Name)
$headByName = @{}
foreach ($file in $headFiles) { $headByName[$file.Name] = $file }

$failures = 0
foreach ($file in $baseFiles)
{
    $head = $headByName[$file.Name]
    if (-not $head)
    {
        Write-Host "missing in head: $($file.Name)"
        $failures++
        continue
    }
    $headByName.Remove($file.Name)
    if ((Get-NormalizedText $file.FullName) -cne (Get-NormalizedText $head.FullName))
    {
        Write-Host "differs: $($file.Name)"
        $failures++
    }
}
foreach ($name in $headByName.Keys | Sort-Object)
{
    Write-Host "extra in head: $name"
    $failures++
}

Write-Host "compared $($baseFiles.Count) base captures with $($headFiles.Count) head captures: $failures failure(s)"
if ($failures -ne 0) { exit 1 }
