param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$vendor = Join-Path $root 'tools\vendor\hexstrike\external\go'
$env:GOBIN = Join-Path $vendor 'bin'
$env:GOMODCACHE = Join-Path $vendor 'modcache'
$env:GOCACHE = Join-Path $vendor 'buildcache'
New-Item -ItemType Directory -Force -Path $env:GOBIN,$env:GOMODCACHE,$env:GOCACHE | Out-Null

$packages = [ordered]@{
    dnsx = 'github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.0'
    naabu = 'github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.7.0'
    nuclei = 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1'
    uncover = 'github.com/projectdiscovery/uncover/cmd/uncover@v1.2.1'
    alterx = 'github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0'
    gowitness = 'github.com/sensepost/gowitness@3.1.0'
}

$failed = @()
foreach ($item in $packages.GetEnumerator()) {
    Write-Output "Installing $($item.Key) from $($item.Value)"
    & go install $item.Value
    $binary = Join-Path $env:GOBIN "$($item.Key).exe"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $binary)) {
        $failed += $item.Key
        Write-Output "FAILED: $($item.Key)"
        continue
    }
    & go version -m $binary | Select-Object -First 3
}

if ($failed.Count -gt 0) {
    throw "Recon binary installation failed: $($failed -join ', ')"
}
