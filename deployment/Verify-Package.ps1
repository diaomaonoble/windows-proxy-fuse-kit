param([string]$Root = (Join-Path $PSScriptRoot '..'))
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
    $RootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    $ManifestPath = Join-Path $RootPath 'manifest.json'
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($Manifest.schema_version -ne '1.0' -or $null -eq $Manifest.files -or @($Manifest.files).Count -lt 1) {
        throw 'Missing or unsupported package manifest.'
    }
    $Seen = @{}
    $Count = 0
    foreach ($Entry in $Manifest.files) {
        $Relative = [string]$Entry.path
        if ([string]::IsNullOrWhiteSpace($Relative) -or $Relative.Contains(':') -or $Relative.Contains('\') -or
            $Relative.StartsWith('/') -or $Relative -match '(^|/)\.\.?(/|$)' -or $Relative.Contains('//') -or
            $Entry.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw "Unsafe manifest entry: $Relative" }
        if ($Seen.ContainsKey($Relative)) { throw "Duplicate manifest entry: $Relative" }
        $Seen[$Relative] = $true
        $File = [IO.Path]::GetFullPath((Join-Path $RootPath $Relative))
        if (-not $File.StartsWith($RootPath + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Manifest path escaped package root.' }
        $Cursor = $File
        while ($Cursor.Length -gt $RootPath.Length) {
            $Item = Get-Item -LiteralPath $Cursor -Force
            if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse points are not allowed in package entries.' }
            $Cursor = [IO.Path]::GetDirectoryName($Cursor)
        }
        $Info = Get-Item -LiteralPath $File -Force
        if ($Info.PSIsContainer -or $Info.Length -ne [long]$Entry.bytes) { throw "File size differs: $Relative" }
        $Hash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
        if ($Hash -ne $Entry.sha256) { throw "SHA256 differs: $Relative" }
        $Count += 1
    }
    [ordered]@{ok=$true; verified_files=$Count; integrity_only_not_authenticity=$true;
        note='Compares packaged files against the supplied manifest. This is not a publisher signature and does not validate recipient runtime configuration.'} | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
