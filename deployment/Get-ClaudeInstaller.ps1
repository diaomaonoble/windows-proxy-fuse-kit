param(
    [switch]$Fetch,
    [switch]$VerifyOnly,
    [string]$PackagePath = (Join-Path $PSScriptRoot '..\downloads\Claude-Desktop-x64.msix')
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$SourceUrl = 'https://claude.ai/api/desktop/win32/x64/msix/latest/redirect'
$OfficialDocs = 'https://support.claude.com/en/articles/12622703-deploy-claude-desktop-for-windows'
try {
    if ($Fetch -and $VerifyOnly) { throw 'Choose Fetch or VerifyOnly, not both.' }
    if (-not $Fetch -and -not $VerifyOnly) {
        [ordered]@{ mode='plan_only'; installed=$false; source_url=$SourceUrl; official_docs=$OfficialDocs;
            action='Use -Fetch to download and verify, or -VerifyOnly -PackagePath FILE. This script never installs or launches applications.' } | ConvertTo-Json -Compress
        exit 0
    }
    $Target = [IO.Path]::GetFullPath($PackagePath)
    if ($Fetch) {
        $Curl = Join-Path $env:SystemRoot 'System32\curl.exe'
        if (-not (Test-Path -LiteralPath $Curl -PathType Leaf)) { throw 'Windows curl.exe is missing. No alternate download path was attempted.' }
        if (Test-Path -LiteralPath $Target) { throw 'Target already exists; verify it or explicitly choose a new path. Existing file was not overwritten.' }
        $null = New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($Target)) -Force
        $Partial = $Target + '.partial'
        if (Test-Path -LiteralPath $Partial) { throw 'A partial download already exists. Inspect it before explicitly removing or resuming it.' }
        & $Curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 20 --max-time 600 --output $Partial $SourceUrl
        if ($LASTEXITCODE -ne 0) { throw "Official download failed (curl exit $LASTEXITCODE); partial file preserved. No install was attempted." }
        Move-Item -LiteralPath $Partial -Destination $Target
    }
    if (-not (Test-Path -LiteralPath $Target -PathType Leaf)) { throw 'Package file does not exist.' }
    $Signature = Get-AuthenticodeSignature -LiteralPath $Target
    if ($Signature.Status -ne 'Valid') { throw "Signature is not Valid: $($Signature.Status). Do not install." }
    if ($Signature.SignerCertificate.Subject -notmatch 'CN="?Anthropic, PBC"?(,|$)') { throw 'Signer is not the expected Anthropic publisher. Do not install.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Archive = [IO.Compression.ZipFile]::OpenRead($Target)
    try {
        $Entries = @($Archive.Entries | Where-Object { $_.FullName -eq 'AppxManifest.xml' })
        if ($Entries.Count -ne 1) { throw 'Not a single MSIX manifest; package format unsupported.' }
        $Stream = $Entries[0].Open()
        try {
            $Settings = New-Object System.Xml.XmlReaderSettings
            $Settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $Settings.XmlResolver = $null
            $Reader = [System.Xml.XmlReader]::Create($Stream,$Settings)
            try {
                $Document = New-Object System.Xml.XmlDocument
                $Document.XmlResolver = $null
                $Document.Load($Reader)
            } finally { $Reader.Dispose() }
        } finally { $Stream.Dispose() }
        $Identity = $Document.SelectSingleNode("/*[local-name()='Package']/*[local-name()='Identity']")
        if ($null -eq $Identity -or $Identity.Name -ne 'Claude' -or $Identity.ProcessorArchitecture -ne 'x64') {
            throw 'MSIX identity is not Claude x64. Do not substitute a different product or architecture.'
        }
        $Version = $Identity.Version
    } finally { $Archive.Dispose() }
    [ordered]@{ mode='verified'; installed=$false; source_url=$SourceUrl; official_docs=$OfficialDocs;
        package_path=$Target; identity='Claude'; architecture='x64'; version=$Version;
        signature_status=$Signature.Status.ToString(); publisher=$Signature.SignerCertificate.Subject;
        sha256=(Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash.ToLowerInvariant();
        bytes=(Get-Item -LiteralPath $Target).Length;
        next_action='Read AI_DEPLOYMENT.md and complete the closed-gate/P0 prerequisites before any installation or first launch.' } | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
