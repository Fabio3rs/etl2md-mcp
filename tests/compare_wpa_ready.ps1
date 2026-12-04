param(
    [Parameter(Mandatory)] [string] $Etl2md,
    [Parameter(Mandatory)] [string] $Trace,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [Parameter(Mandatory)] [uint32] $ThreadId,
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
$template = Join-Path $ToolkitRoot 'Catalog\AppLaunch.wpaProfile'
[xml] $profile = Get-Content -LiteralPath $template -Raw
$guid = 'c58f5fea-0319-4046-932d-e695ebe20b47'
$graph = $profile.SelectSingleNode("//*[local-name()='Graph' and @Guid='$guid']")
$reference = $profile.SelectSingleNode(
    "//*[local-name()='GraphSchema' and @Guid='$guid']//*[local-name()='Preset' and @Name='Thread Delays']")
if (!$graph -or !$reference) {
    throw 'The installed WPA profile has no CPU Usage (Precise) Thread Delays preset'
}

$view = $graph.ParentNode.ParentNode
foreach ($other in @($view.ParentNode.ChildNodes)) {
    if ($other -ne $view) {
        [void] $other.ParentNode.RemoveChild($other)
    }
}
foreach ($other in @($graph.ParentNode.ChildNodes)) {
    if ($other -ne $graph) {
        [void] $other.ParentNode.RemoveChild($other)
    }
}
foreach ($fileReference in @($profile.SelectNodes("//*[local-name()='FileReference']"))) {
    [void] $fileReference.ParentNode.RemoveChild($fileReference)
}
foreach ($old in @($graph.ChildNodes)) {
    [void] $graph.RemoveChild($old)
}
$preset = $reference.CloneNode($true)
[void] $graph.AppendChild($preset)
$preset.SetAttribute('KeyColumnCount', '0')
foreach ($attribute in @('InitialFilterQuery', 'InitialFilterShouldKeep', 'InitialSelectionQuery', 'InitialExpansionQuery')) {
    $preset.RemoveAttribute($attribute)
}
$columns = $preset.SelectSingleNode("./*[local-name()='Columns']")
$required = @('New Thread Id', 'Switch-In Time', 'Ready Time', 'Ready', 'Cpu')
$visible = foreach ($name in $required) {
    $column = $columns.SelectSingleNode("./*[@Name='$name']")
    if (!$column) {
        throw "The WPA preset has no $name column"
    }
    $column
}
foreach ($column in $columns.ChildNodes) {
    if ($column -in $visible) {
        $column.SetAttribute('IsVisible', 'true')
    } else {
        $column.RemoveAttribute('IsVisible')
    }
}

$target = New-Item -ItemType Directory -Path $OutputDirectory
$profilePath = Join-Path $target.FullName 'ready.wpaProfile'
$profile.Save($profilePath)
& $exporter -i $source -range $FromNs.ToString() $ToNs.ToString() -profile $profilePath -outputfolder $target.FullName 2>&1 |
    Set-Content -LiteralPath (Join-Path $target.FullName 'export.log')
$tables = @(Get-ChildItem -LiteralPath $target.FullName -Filter 'CPU_Usage_(Precise)_Thread_Delays*.csv')
if ($LASTEXITCODE -ne 0 -or $tables.Count -ne 1) {
    throw "Expected one WPA Thread Delays table. See $($target.FullName)\export.log"
}

$culture = Get-Culture
function New-ReadyRow([uint64] $Ready, [uint64] $SwitchIn, [uint64] $Duration, [uint16] $Cpu) {
    if ($SwitchIn -lt $Ready -or $SwitchIn - $Ready -ne $Duration) {
        throw "Inconsistent ready interval: $Ready to $SwitchIn, duration $Duration"
    }
    [pscustomobject] @{
        Key = '{0}:{1}:{2}:{3}' -f $Ready, $SwitchIn, $Duration, $Cpu
        DurationNs = $Duration
    }
}

$reader = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($tables[0].FullName)
try {
    $reader.SetDelimiters(',')
    $header = $reader.ReadFields()
    $positions = @{}
    foreach ($name in @('New Thread Id', 'Switch-In Time (s)', 'Ready Time (s)', 'Ready (µs)', 'CPU')) {
        $position = [array]::IndexOf($header, $name)
        if ($position -lt 0) {
            throw "The WPA table has no $name column"
        }
        $positions[$name] = $position
    }
    $wpa = @(
        while (!$reader.EndOfData) {
            $row = $reader.ReadFields()
            if ($row[$positions['New Thread Id']] -ne [string]$ThreadId) {
                continue
            }
            $duration = [decimal]::Parse($row[$positions['Ready (µs)']], $culture) * 1000
            $switchIn = [decimal]::Parse($row[$positions['Switch-In Time (s)']], $culture) * 1000000000
            if ($duration -gt 0 -and $FromNs -le $switchIn -and $switchIn -lt $ToNs) {
                $ready = [decimal]::Parse($row[$positions['Ready Time (s)']], $culture) * 1000000000
                New-ReadyRow $ready $switchIn $duration $row[$positions['CPU']]
            }
        }
    )
} finally {
    $reader.Dispose()
}

$baseArgs = @('query', $source, '--storage', 'disk', '--view', 'scheduler.ready', '--tid', "$ThreadId",
    '--from-ns', "$FromNs", '--to-ns', "$ToNs", '--sort', 'duration_desc', '--limit', '250')
$seen = [System.Collections.Generic.HashSet[string]]::new()
$cursor = ''
$page = 0
$actual = @(
    do {
        $queryArgs = $baseArgs
        if ($cursor) {
            $queryArgs += @('--cursor', $cursor)
        }
        $markdown = & $executable @queryArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'etl2md scheduler.ready query failed'
        }
        $page++
        $markdown | Set-Content -LiteralPath (Join-Path $target.FullName "etl2md-$page.md") -Encoding utf8
        $cursor = ''
        foreach ($line in $markdown) {
            if ($line -match '^Next cursor: (.+)$') {
                $cursor = $Matches[1]
                if (!$seen.Add($cursor)) {
                    throw 'The etl2md cursor repeated'
                }
            } elseif ($line -match '^\| \d+ \|') {
                $fields = $line.Trim('|').Split('|').Trim()
                if ([uint64]$fields[2] -gt 0) {
                    New-ReadyRow $fields[0] $fields[1] $fields[2] $fields[5]
                }
            }
        }
    } while ($cursor)
)
if ($wpa.Count -eq 0 -and $actual.Count -eq 0) {
    throw 'The selected thread has no positive ready intervals in the window'
}
$wpaCounts, $etl2mdCounts = @{}, @{}
foreach ($row in $wpa) { $wpaCounts[$row.Key]++ }
foreach ($row in $actual) { $etl2mdCounts[$row.Key]++ }
$differences = @(
    foreach ($key in (@($wpaCounts.Keys) + @($etl2mdCounts.Keys) | Sort-Object -Unique)) {
        $wpaCount = [int]$wpaCounts[$key]
        $etl2mdCount = [int]$etl2mdCounts[$key]
        if ($wpaCount -ne $etl2mdCount) {
            $ready, $switchIn, $duration, $cpu = $key.Split(':')
            [pscustomobject] @{
                ReadyNs = $ready
                SwitchInNs = $switchIn
                DurationNs = $duration
                Cpu = $cpu
                Wpa = $wpaCount
                Etl2md = $etl2mdCount
            }
        }
    }
)
if ($differences) {
    $differencePath = Join-Path $target.FullName 'differences.csv'
    $differences | Export-Csv -LiteralPath $differencePath -NoTypeInformation
    throw "Ready interval tuples differ: WPA=$($wpa.Count), etl2md=$($actual.Count). See $differencePath"
}
$durations = @($wpa.DurationNs | Sort-Object)
[pscustomobject] @{
    ThreadId = $ThreadId
    MatchedPositiveWaits = $durations.Count
    P50Ns = $durations[[math]::Ceiling(0.50 * $durations.Count) - 1]
    P95Ns = $durations[[math]::Ceiling(0.95 * $durations.Count) - 1]
    P99Ns = $durations[[math]::Ceiling(0.99 * $durations.Count) - 1]
    MaxNs = $durations[-1]
}
