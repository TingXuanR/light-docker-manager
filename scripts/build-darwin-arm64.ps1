$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Host "==> 1. Checking frontend static hygiene (CSP & DOM IDs)..." -ForegroundColor Cyan
$indexHtml = Get-Content -Raw "internal/server/web/index.html"
$appJs = Get-Content -Raw "internal/server/web/app.js"

if ($indexHtml -match '\sstyle\s*=') {
    throw "CSP violation: inline style= attribute found in index.html"
}
if ($appJs -match '\.style\.' -or $appJs -match "setAttribute\s*\(\s*['""]style") {
    throw "CSP violation: dynamic inline style assignment found in app.js"
}

$idMatches = [regex]::Matches($appJs, '\$\("([^"]+)"\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
foreach ($id in $idMatches) {
    if ($indexHtml -notmatch "id=""$([regex]::Escape($id))""") {
        throw "DOM ID mismatch: app.js references `$($id) missing from index.html"
    }
}

if (Get-Command node -ErrorAction SilentlyContinue) {
    node --check internal/server/web/app.js
    if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax check failed" }
}

if ((Get-Content -Raw "scripts/build-macos.sh") -notmatch '<key>LSUIElement</key>') {
    throw "scripts/build-macos.sh Info.plist must include <key>LSUIElement</key> to avoid endless Dock icon bounce"
}

Write-Host "==> 2. Checking for Windows/WSL leftovers & personal path leaks..." -ForegroundColor Cyan
$tracked = git ls-files --cached --others --exclude-standard | Where-Object { $_ -ne "scripts/build-darwin-arm64.ps1" }
foreach ($file in $tracked) {
    if (-not (Test-Path $file)) { continue }
    $ext = [System.IO.Path]::GetExtension($file)
    if ($ext -in @(".go", ".html", ".js", ".css", ".sh", ".yml", ".yaml", ".md")) {
        $text = Get-Content -Raw $file
        foreach ($bad in @("wsl.exe", "kernel32", "advapi32", "CreateFileW", "SetNamedSecurityInfoW", "C:\Users\rao", "/Users/rao", "D:\Software")) {
            if ($text -match [regex]::Escape($bad)) {
                throw "Disallowed string '$bad' found in $file"
            }
        }
    }
}

Write-Host "==> 3. Running host tests (go vet & go test)..." -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }

if (Get-Command gcc -ErrorAction SilentlyContinue) {
    $env:CGO_ENABLED = "1"
    go test -race -count=1 ./...
    $rc = $LASTEXITCODE
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    if ($rc -ne 0) { throw "go test -race failed" }
} else {
    Write-Warning "gcc not found; running host tests without -race (GitHub Actions macos-latest runs -race)"
    go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }
}

Write-Host "==> 4. Cross-compiling for macOS Apple Silicon (darwin/arm64)..." -ForegroundColor Cyan
$env:GOOS = "darwin"
$env:GOARCH = "arm64"
$env:CGO_ENABLED = "0"

go vet ./...
if ($LASTEXITCODE -ne 0) { throw "darwin/arm64 go vet failed" }

$testDir = Join-Path $RootDir "dist\darwin-test-bins"
New-Item -ItemType Directory -Force -Path $testDir | Out-Null
foreach ($pkg in @("./internal/security", "./internal/config", "./internal/host", "./internal/docker", "./internal/backup", "./internal/server")) {
    $pkgName = ($pkg -split "/")[-1]
    go test -c -o (Join-Path $testDir "$pkgName.test") $pkg
    if ($LASTEXITCODE -ne 0) { throw "darwin/arm64 test compilation failed for $pkg" }
}
Remove-Item -Recurse -Force $testDir

$binOut = Join-Path $RootDir "dist\light-docker-manager-darwin-arm64"
go build -trimpath -ldflags="-s -w -X main.AppVersion=1.0.0-mac" -o $binOut ./cmd/light-docker-manager
if ($LASTEXITCODE -ne 0) { throw "darwin/arm64 binary build failed" }

Remove-Item Env:GOOS
Remove-Item Env:GOARCH
Remove-Item Env:CGO_ENABLED

Write-Host "==> 5. Generating AppIcon.icns & assembling dist\Light Docker Manager.app..." -ForegroundColor Cyan
if (Get-Command python -ErrorAction SilentlyContinue) {
    python assets/gen_icon.py
} elseif (Get-Command python3 -ErrorAction SilentlyContinue) {
    python3 assets/gen_icon.py
} else {
    throw "python/python3 required to generate AppIcon.icns"
}

$appBundle = Join-Path $RootDir "dist\Light Docker Manager.app"
if (Test-Path $appBundle) { Remove-Item -Recurse -Force $appBundle }
$macOsDir = Join-Path $appBundle "Contents\MacOS"
$resDir = Join-Path $appBundle "Contents\Resources"
New-Item -ItemType Directory -Force -Path $macOsDir, $resDir | Out-Null

Copy-Item $binOut (Join-Path $macOsDir "light-docker-manager")
Copy-Item "assets\AppIcon.icns" (Join-Path $resDir "AppIcon.icns")

$plist = @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Light Docker Manager</string>
  <key>CFBundleDisplayName</key>
  <string>Light Docker Manager</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.light-docker-manager.macos</string>
  <key>CFBundleVersion</key>
  <string>1.0.0-mac</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0-mac</string>
  <key>CFBundleExecutable</key>
  <string>light-docker-manager</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>LSArchitecturePriority</key>
  <array>
    <string>arm64</string>
  </array>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
"@
[System.IO.File]::WriteAllText((Join-Path $appBundle "Contents\Info.plist"), $plist, [System.Text.UTF8Encoding]::new($false))

Write-Host "==> Verified darwin/arm64 build: $binOut and $appBundle" -ForegroundColor Green
