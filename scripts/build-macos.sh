#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RAW_VER="${1:-1.0.0-mac}"
VERSION="${RAW_VER#v}"
if [[ ! "$VERSION" =~ ^[0-9A-Za-z._-]+$ ]]; then
  echo "Invalid version: $VERSION" >&2
  exit 1
fi
DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/Light Docker Manager.app"
BIN_PATH="$DIST_DIR/light-docker-manager-darwin-arm64"

if [[ "${SKIP_TESTS:-0}" != "1" ]]; then
  echo "==> Running unit tests..."
  go test -race -count=1 ./...
fi

echo "==> Generating macOS AppIcon.icns..."
python3 "$ROOT_DIR/assets/gen_icon.py"

echo "==> Building darwin/arm64 binary..."
mkdir -p "$DIST_DIR"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.AppVersion=${VERSION}" -o "$BIN_PATH" ./cmd/light-docker-manager

echo "==> Assembling Light Docker Manager.app..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$BIN_PATH" "$APP_DIR/Contents/MacOS/light-docker-manager"
chmod +x "$APP_DIR/Contents/MacOS/light-docker-manager"
cp "$ROOT_DIR/assets/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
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
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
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
EOF

if command -v codesign >/dev/null 2>&1; then
  echo "==> Applying ad-hoc codesign..."
  codesign --force --deep --sign - "$APP_DIR"
fi

echo "==> Build complete: $APP_DIR"
