param(
    [Parameter(Mandatory)] [string] $Etl2md,
    [Parameter(Mandatory)] [string] $Trace,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [Parameter(Mandatory)] [uint32] $ProcessId,
    [Parameter(Mandatory)] [uint64] $FromNs,
    [Parameter(Mandatory)] [uint64] $ToNs,
    [string] $ToolkitRoot = (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Windows Performance Toolkit')
)

$ErrorActionPreference = 'Stop'
if ($FromNs -ge $ToNs) {
    throw 'Expected an increasing time range'
}

$executable = (Resolve-Path -LiteralPath $Etl2md).Path
$source = (Resolve-Path -LiteralPath $Trace).Path
$exporter = Join-Path $ToolkitRoot 'wpaexporter.exe'
$template = Join-Path $ToolkitRoot 'Catalog\FastStartup.wpaprofile'
[xml] $profile = Get-Content -LiteralPath $template -Raw
$cpu = $profile.SelectSingleNode("//*[local-name()='CpuSamplingGraphTreeItem']")
if ($null -eq $cpu) {
    throw 'The installed WPA profile has no CPU sampling graph'
}

$view = $cpu.ParentNode
foreach ($other in @($profile.SelectNodes("//*[local-name()='AnalysisView']"))) {
    if ($other -ne $view) {
        [void] $other.ParentNode.RemoveChild($other)
    }
}
foreach ($child in @($view.ChildNodes)) {
    if ($child -ne $cpu -and $child.LocalName -notin @('AnalysisView.Title', 'AnalysisView.UISessionRef')) {
        [void] $view.RemoveChild($child)
    }
}
$preset = $cpu.SelectSingleNode(".//*[local-name()='HdvViewModelPreset']")
foreach ($attribute in @('InitialFilterQuery', 'InitialFilterShouldKeep', 'InitialSelectionQuery')) {
    $preset.RemoveAttribute($attribute)
}
$preset.SetAttribute('KeyColumnCount', '0')
$columns = $preset.SelectSingleNode("./*[local-name()='HdvViewModelPreset.ConfigurableColumns']")
foreach ($name in @('Process', 'Thread ID', 'CPU', 'Address', 'TimeStamp', 'Count')) {
    $column = $columns.SelectSingleNode("./*[@Name='$name']")
    if ($null -eq $column) {
        throw "The installed WPA CPU profile has no $name column"
    }
    $column.SetAttribute('IsVisible', 'True')
}
foreach ($stackColumn in $columns.SelectNodes("./*[@Name='Stack']")) {
    $stackColumn.RemoveAttribute('IsVisible')
}
foreach ($reference in @($profile.SelectNodes("//*[local-name()='ExternalFileReference']"))) {
    [void] $reference.ParentNode.RemoveChild($reference)
}

$target = New-Item -ItemType Directory -Path $OutputDirectory
$profilePath = Join-Path $target.FullName 'cpu-validation.wpaProfile'
$profile.Save($profilePath)
& $exporter -i $source -range $FromNs.ToString() $ToNs.ToString() -profile $profilePath -outputfolder $target.FullName 2>&1 |
    Set-Content -LiteralPath (Join-Path $target.FullName 'export.log')
if ($LASTEXITCODE -ne 0) {
    throw "WPA Exporter failed. See $($target.FullName)\export.log"
}

$tables = @(Get-ChildItem -LiteralPath $target.FullName -Filter 'CPU_Usage_(Sampled)_*.csv')
if ($tables.Count -ne 1) {
    throw "Expected one WPA CPU sampling table. See $($target.FullName)\export.log"
}
$processPattern = "\(\s*$ProcessId\)$"
$processRows = @(Import-Csv -LiteralPath $tables[0].FullName |
    Where-Object { $_.Process -match $processPattern })
if ($processRows.Count -eq 0) {
    throw "WPA returned no rows for PID $ProcessId"
}
$wpaVisibleSamples = 0L
$culture = Get-Culture
function Format-SampleKey([uint64] $TimestampNs, [uint32] $ThreadId, [uint16] $Cpu, [uint64] $Address) {
    '{0}:{1}:{2}:{3:x}' -f $TimestampNs, $ThreadId, $Cpu, $Address
}

$wpaKeys = @(
    foreach ($row in $processRows) {
        if ([string]::IsNullOrWhiteSpace($row.'TimeStamp (s)')) {
            throw 'The WPA export has a row without a sample timestamp'
        }
        $timestampNs = [decimal]::Parse($row.'TimeStamp (s)', $culture) * 1000000000
        $count = [long] $row.Count
        $wpaVisibleSamples += $count
        # WPA zoom can include part of the weight of a sample outside the range.
        if ($count -eq 1 -and $FromNs -le $timestampNs -and $timestampNs -lt $ToNs) {
            Format-SampleKey $timestampNs $row.'Thread ID' $row.CPU ([Convert]::ToUInt64($row.Address, 16))
        } elseif ($count -lt 0 -or $count -gt 1) {
            throw 'Expected individual samples in the WPA export'
        }
    }
)

$exportPath = Join-Path $target.FullName 'etl2md'
& $executable export $source --out $exportPath --pid $ProcessId --from-ns $FromNs --to-ns $ToNs `
    --provider ce1dbfb4-137e-4da6-87b0-3f59aa102cbc --opcode 46 2>&1 |
    Set-Content -LiteralPath (Join-Path $target.FullName 'etl2md.log')
if ($LASTEXITCODE -ne 0) {
    throw "etl2md export failed. See $($target.FullName)\etl2md.log"
}
$manifest = Get-Content -Raw -LiteralPath (Join-Path $exportPath 'manifest.json') | ConvertFrom-Json
$etl2mdKeys = @(
    foreach ($part in $manifest.parts) {
        foreach ($line in Get-Content -LiteralPath (Join-Path $exportPath $part.file)) {
            if ($line -match '^\| E\d+ \|') {
                $fields = $line.Trim('|') -split '\s*\|\s*'
                # Event Markdown stores time, CPU, sampled TID and IP in these columns.
                Format-SampleKey $fields[1] $fields[11] $fields[9] ([Convert]::ToUInt64($fields[12], 16))
            }
        }
    }
)
[pscustomobject] @{
    ProcessId = $ProcessId
    FromNs = $FromNs
    ToNs = $ToNs
    WpaVisibleSamples = $wpaVisibleSamples
    WpaSamples = $wpaKeys.Count
    Etl2mdSamples = $etl2mdKeys.Count
}
if ($wpaKeys.Count -ne $etl2mdKeys.Count -or $manifest.items -ne $etl2mdKeys.Count) {
    throw 'The WPA and etl2md sample counts by timestamp differ'
}
if ($wpaKeys.Count -gt 0) {
    $difference = Compare-Object ($wpaKeys | Sort-Object) ($etl2mdKeys | Sort-Object) -SyncWindow 0 |
        Select-Object -First 1
    if ($difference) {
        throw "A timestamp/TID/CPU/IP tuple differs: $($difference.InputObject) $($difference.SideIndicator)"
    }
}
