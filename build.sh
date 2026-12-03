#!/bin/sh
# Build the single-file native executables into dist/ (no Python needed to run them).
#   dist/SonicWallAudit.exe        Windows x64
#   dist/SonicWallAudit-arm64.exe  Windows on ARM
#   dist/SonicWallAudit-mac        macOS universal (Apple Silicon + Intel)
set -eu
cd "$(dirname "$0")"
mkdir -p dist
export CGO_ENABLED=0
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS="-s -w -X main.version=$VERSION"

GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o dist/SonicWallAudit.exe .
GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" -o dist/SonicWallAudit-arm64.exe .
GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" -o dist/.mac-arm64 .
GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o dist/.mac-amd64 .

if command -v lipo >/dev/null 2>&1; then
  lipo -create -output dist/SonicWallAudit-mac dist/.mac-arm64 dist/.mac-amd64
  rm dist/.mac-arm64 dist/.mac-amd64
  # Ad-hoc sign so Apple Silicon will run the merged binary.
  command -v codesign >/dev/null 2>&1 && codesign -s - -f dist/SonicWallAudit-mac
else
  mv dist/.mac-arm64 dist/SonicWallAudit-mac-arm64
  mv dist/.mac-amd64 dist/SonicWallAudit-mac-amd64
fi
chmod +x dist/SonicWallAudit-mac* 2>/dev/null || true
ls -lh dist
