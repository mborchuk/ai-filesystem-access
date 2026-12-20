#!/usr/bin/env bash
# Build release archives for every supported platform into dist/.
# Run it from the root of the source tree to build (it may be a checkout of an
# older tag that does not contain this script):
#
#   scripts/package.sh v0.2.2
#
# Produces ai-filesystem-access_<version>_<os>_<arch>.tar.gz (zip on Windows),
# each holding the binary, LICENSE and README.md, plus SHA256SUMS.
# Builds are static (CGO_ENABLED=0) and reproducible (-trimpath, no build ID).
set -euo pipefail

tag="${1:?usage: scripts/package.sh vX.Y.Z}"
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "tag must look like vX.Y.Z, got: $tag" >&2; exit 2 ;; esac
version="${tag#v}"
name=ai-filesystem-access
module=github.com/mborchuk/ai-filesystem-access
targets="darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64"

grep -q "^module $module\$" go.mod 2>/dev/null || { echo "run from the root of the $name source tree" >&2; exit 2; }
rm -rf dist && mkdir -p dist

for target in $targets; do
  os="${target%/*}"; arch="${target#*/}"
  stage="dist/${name}_${version}_${os}_${arch}"
  bin="$name"; [ "$os" = windows ] && bin="$name.exe"
  mkdir -p "$stage"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -buildid= -X $module/internal/mcpserver.Version=$version" \
    -o "$stage/$bin" ./cmd/$name
  cp LICENSE README.md "$stage/"
  if [ "$os" = windows ]; then
    (cd dist && zip -qrX "$(basename "$stage").zip" "$(basename "$stage")")
  else
    tar -C dist -czf "$stage.tar.gz" "$(basename "$stage")"
  fi
  rm -rf "$stage"
done

(cd dist && if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz ./*.zip; else shasum -a 256 ./*.tar.gz ./*.zip; fi | sed 's# \./# #' > SHA256SUMS)
ls -l dist
