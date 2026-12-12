# Secondary Windows portable build. The primary host-native bundle is produced
# by tools/build_bundle.py on Kali/Debian; use this script only when the
# Windows compatibility artifact is intentionally required.
param(
    [string]$Python = '.\.venv\Scripts\python.exe'
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonPath = (Resolve-Path (Join-Path $repo $Python)).Path
$dist = Join-Path $repo 'dist'
$work = Join-Path $repo 'build\pyinstaller'
$bundle = Join-Path $dist 'prometheus'

# PyInstaller replaces an existing distribution. Refuse to erase operator data
# if someone has already used the build folder as their working installation.
foreach ($name in @('.env', 'state', 'recon_data', 'reports', 'evidence', 'knowledge', 'user_docs', 'learning_material')) {
    if (Test-Path -LiteralPath (Join-Path $bundle $name)) {
        throw "Portable build contains local data ($name). Move or back up the distribution before rebuilding."
    }
}

& $pythonPath -m PyInstaller --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Install the portable build extra first: python -m pip install -e ".[portable]"' }

& $pythonPath -m PyInstaller --noconfirm --clean --onedir --console `
    --name prometheus `
    --distpath $dist --workpath $work `
    --specpath (Join-Path $repo 'build') `
    --paths (Join-Path $repo 'src') `
    --collect-submodules prometheus `
    --collect-all mcp `
    (Join-Path $repo 'tools\portable_entry.py')
if ($LASTEXITCODE -ne 0) { throw 'Portable build failed.' }

Copy-Item -LiteralPath (Join-Path $repo 'config') -Destination (Join-Path $bundle 'config') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $repo 'skills') -Destination (Join-Path $bundle 'skills') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $repo 'docs\first-run-windows.md') -Destination (Join-Path $bundle 'FIRST_RUN.md') -Force
foreach ($name in @('LICENSE', 'AUTHORS.md', 'NOTICE', 'DISCLAIMER.md', 'RESPONSIBLE_USE.md')) {
    Copy-Item -LiteralPath (Join-Path $repo $name) -Destination (Join-Path $bundle $name) -Force
}
foreach ($name in @('THIRD_PARTY_NOTICES.md', 'AGPL_COMPLIANCE.md')) {
    Copy-Item -LiteralPath (Join-Path $repo "docs\$name") -Destination (Join-Path $bundle $name) -Force
}
Compress-Archive -LiteralPath $bundle -DestinationPath (Join-Path $dist 'prometheus-windows-x64.zip') -CompressionLevel Optimal -Force
Write-Output "Portable distribution: $bundle"
Write-Output "Transfer archive: $(Join-Path $dist 'prometheus-windows-x64.zip')"
