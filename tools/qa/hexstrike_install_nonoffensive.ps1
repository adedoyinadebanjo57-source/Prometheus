param([switch]$GoOnly, [switch]$PythonOnly, [switch]$RustOnly)

$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$installRoot = Join-Path $root 'tools\vendor\hexstrike\external'
$logPath = Join-Path $root 'state\hexstrike-dependency-install.jsonl'
$script:installFailures = 0
New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
New-Item -ItemType Directory -Path (Split-Path $logPath) -Force | Out-Null

function Record-Install($group, $name, $status, $detail) {
    if ($status -eq 'failed') { $script:installFailures++ }
    $summary = (($detail -split "`n" | Select-Object -Last 3) -join ' ').Trim()
    if ($summary.Length -gt 600) { $summary = $summary.Substring(0,600) }
    [pscustomobject]@{time=(Get-Date).ToUniversalTime().ToString('o');group=$group;name=$name;status=$status;detail=$summary} |
        ConvertTo-Json -Compress | Add-Content -LiteralPath $logPath
    Write-Output "$group $name`: $status"
}

$goPackages = [ordered]@{
    'subfinder'='github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0'
    'httpx'='github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0'
    'katana'='github.com/projectdiscovery/katana/cmd/katana@v1.8.0'
    'ffuf'='github.com/ffuf/ffuf/v2@v2.3.0'
    'gobuster'='github.com/OJ/gobuster/v3@v3.8.2'
    'gau'='github.com/lc/gau/v2/cmd/gau@v2.2.4'
    'waybackurls'='github.com/tomnomnom/waybackurls@v0.1.0'
    'hakrawler'='github.com/hakluke/hakrawler@v0.0.0-20260805040537-52a16fe61bd1'
    'anew'='github.com/tomnomnom/anew@v0.1.1'
    'qsreplace'='github.com/tomnomnom/qsreplace@v0.0.3'
    'amass'='github.com/owasp-amass/amass/v5/cmd/amass@v5.1.3'
    'trivy'='github.com/aquasecurity/trivy/cmd/trivy@v0.76.2'
    'kube-bench'='github.com/aquasecurity/kube-bench@v0.16.0'
}
$pythonPackages = [ordered]@{
    'arjun'='arjun==2.2.7'
    'checkov'='checkov==3.4.6'
    'dirsearch'='dirsearch==0.5.0'
    'paramspider'=(Join-Path $installRoot 'sources\paramspider')
    'wafw00f'='wafw00f==2.4.2'
    'prowler'='prowler==3.11.3'
    'scout-suite'='scoutsuite==5.14.0'
    'volatility3'='volatility3==2.28.2'
    'binwalk'='binwalk==2.1.0'
    'uro'='uro==1.0.2'
}
$rustPackages = [ordered]@{
    'rustscan'='rustscan@2.4.1'
}

if (-not $PythonOnly -and -not $RustOnly) {
    $env:GOBIN = Join-Path $installRoot 'go\bin'
    $env:GOMODCACHE = Join-Path $installRoot 'go\modcache'
    $env:GOCACHE = Join-Path $installRoot 'go\buildcache'
    New-Item -ItemType Directory -Path $env:GOBIN,$env:GOMODCACHE,$env:GOCACHE -Force | Out-Null
    foreach ($item in $goPackages.GetEnumerator()) {
        $output = & go install $item.Value 2>&1 | Out-String
        $installed = Test-Path (Join-Path $env:GOBIN "$($item.Key).exe")
        Record-Install 'go' $item.Key $(if ($LASTEXITCODE -eq 0 -and $installed) {'installed'} else {'failed'}) ($output.Trim() | Select-Object -Last 1)
    }
    $terraSource = Join-Path $installRoot 'sources\terrascan'
    if (-not (Test-Path $terraSource)) { & git clone --depth 1 --branch v1.19.9 https://github.com/tenable/terrascan.git $terraSource }
    if ((Test-Path $terraSource) -and ((& git -C $terraSource rev-parse HEAD).Trim() -eq 'bd6d393de9800a8777029e3920d6e432a11fcfcd')) {
        Push-Location $terraSource
        try {
            $output = & go build -o (Join-Path $env:GOBIN 'terrascan.exe') ./cmd/terrascan 2>&1 | Out-String
            Record-Install 'go' 'terrascan' $(if ($LASTEXITCODE -eq 0) {'installed'} else {'failed'}) $output
        } finally { Pop-Location }
    } else { Record-Install 'go' 'terrascan' 'failed' 'Pinned source revision unavailable' }
}

if (-not $GoOnly -and -not $RustOnly) {
    $paramSource = Join-Path $installRoot 'sources\paramspider'
    if (-not (Test-Path $paramSource)) { & git clone https://github.com/devanshbatham/ParamSpider.git $paramSource }
    if (Test-Path $paramSource) { & git -C $paramSource checkout c44bdaae54789b237028e309b603d1aa5ad52e5e | Out-Null }
    foreach ($item in $pythonPackages.GetEnumerator()) {
        if ($item.Key -eq 'paramspider' -and ((-not (Test-Path $paramSource)) -or ((& git -C $paramSource rev-parse HEAD).Trim() -ne 'c44bdaae54789b237028e309b603d1aa5ad52e5e'))) {
            Record-Install 'python-isolated' 'paramspider' 'failed' 'Pinned source revision unavailable'
            continue
        }
        $venv = Join-Path $installRoot "python\$($item.Key)"
        if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) { & py -3.14 -m venv $venv }
        $python = Join-Path $venv 'Scripts\python.exe'
        $env:PYTHONUTF8 = '1'
        $output = & $python -m pip install --disable-pip-version-check --timeout 60 --retries 3 $item.Value 2>&1 | Out-String
        $installOk = $LASTEXITCODE -eq 0
        $check = & $python -m pip check 2>&1 | Out-String
        $checkOk = $LASTEXITCODE -eq 0
        Record-Install 'python-isolated' $item.Key $(if ($installOk -and $checkOk) {'installed'} else {'failed'}) "$output`n$check"
    }
}

if (-not $GoOnly -and -not $PythonOnly) {
    $cargoRoot = Join-Path $installRoot 'rust'
    New-Item -ItemType Directory -Path $cargoRoot -Force | Out-Null
    foreach ($item in $rustPackages.GetEnumerator()) {
        $output = & cargo install --locked --root $cargoRoot $item.Value 2>&1 | Out-String
        $installed = Test-Path (Join-Path $cargoRoot "bin\$($item.Key).exe")
        Record-Install 'rust' $item.Key $(if ($LASTEXITCODE -eq 0 -and $installed) {'installed'} else {'failed'}) ($output.Trim() | Select-Object -Last 1)
    }
}

if ($script:installFailures -gt 0) { exit 1 }
