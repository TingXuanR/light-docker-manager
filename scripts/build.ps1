param(
    [string]$Version = "1.0.0",
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path "$root\assets\app.ico")) {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        python "$root\assets\gen_icon.py"
    }
}

$syso = "$root\cmd\light-docker-manager\rsrc_windows_amd64.syso"
if (Get-Command windres -ErrorAction SilentlyContinue) {
    Write-Host "Embedding icon & version resource via windres (v$Version)..."
    $numParts = @(($Version -replace '^v', '').Split('.') | ForEach-Object {
        if ($_ -match '^(\d+)') { [int]$Matches[1] } else { 0 }
    })
    while ($numParts.Count -lt 4) { $numParts += 0 }
    $verComma = ($numParts[0..3] -join ',')
    $rcContent = Get-Content "$root\assets\app.rc" -Raw
    $rcContent = $rcContent -replace 'FILEVERSION\s+[\d,]+', "FILEVERSION $verComma"
    $rcContent = $rcContent -replace 'PRODUCTVERSION\s+[\d,]+', "PRODUCTVERSION $verComma"
    $rcContent = $rcContent -replace 'VALUE "OriginalFilename"', ("VALUE `"FileVersion`", `"$Version\0`"`r`n      VALUE `"ProductVersion`", `"$Version\0`"`r`n      VALUE `"OriginalFilename`"")
    $tmpRc = "$root\assets\_build_app.rc"
    Set-Content -Path $tmpRc -Value $rcContent -Encoding ASCII
    try {
        windres -I "$root\assets" -F pe-x86-64 -i $tmpRc -O coff -o $syso
        if ($LASTEXITCODE -ne 0) { throw "windres failed" }
    } finally {
        Remove-Item $tmpRc -Force -ErrorAction SilentlyContinue
    }
} else {
    if (Test-Path $syso) {
        Write-Warning "windres not found; reusing existing embedded icon resource ($syso)."
    } else {
        Write-Warning "windres not found; building without embedded icon resource."
    }
}

if (-not $SkipTests) {
    if (Get-Command node -ErrorAction SilentlyContinue) {
        node --check "$root\internal\server\web\app.js"
        if ($LASTEXITCODE -ne 0) { throw "JS syntax check failed" }
    }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }
}

New-Item -ItemType Directory -Force -Path "$root\dist" | Out-Null
$outExe = "$root\dist\light-docker-manager.exe"
$ldflags = "-s -w -H windowsgui -X main.AppVersion=$Version"
go build -ldflags $ldflags -o $outExe ./cmd/light-docker-manager
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

$item = Get-Item $outExe
Write-Host ("Built {0} ({1:N2} MB, v{2})" -f $item.FullName, ($item.Length / 1MB), $Version)
