param([string]$DataDir = (Join-Path $env:LOCALAPPDATA 'ClaudeEnvironmentKit\guard'))
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ExitCode = 1
$Changed = $false
try {
    $ConfigPath = Join-Path $DataDir 'guard.json'
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw 'guard.json is missing; initialize and approve this recipient configuration first.' }
    $Config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $Variable = [string]$Config.controller_secret_env
    if ([string]::IsNullOrWhiteSpace($Variable)) { $Variable = 'GUARD_CONTROLLER_SECRET' }
    if ($Variable -notmatch '^GUARD_[A-Za-z0-9_]{1,94}$') { throw 'Unsupported controller environment variable name.' }
    $Previous = [Environment]::GetEnvironmentVariable($Variable,'Process')
    $SecretFile = Join-Path $DataDir 'controller-secret.txt'
    if ([string]::IsNullOrEmpty($Previous) -and (Test-Path -LiteralPath $SecretFile -PathType Leaf)) {
        $Secret = [IO.File]::ReadAllText([IO.Path]::GetFullPath($SecretFile)).Trim()
        if ([string]::IsNullOrEmpty($Secret) -or $Secret.Length -gt 4096 -or $Secret -match '[\r\n]') { throw 'Invalid private controller secret file; contents were not printed.' }
        [Environment]::SetEnvironmentVariable($Variable,$Secret,'Process')
        $Changed = $true
    }
    $Exe = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\bin\guard.exe'))
    if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw 'Bundled guard.exe is missing.' }
    & $Exe --data-dir ([IO.Path]::GetFullPath($DataDir)) run
    $ExitCode = $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
} finally {
    if ($Changed) { [Environment]::SetEnvironmentVariable($Variable,$Previous,'Process') }
    $Secret = $null
}
exit $ExitCode
