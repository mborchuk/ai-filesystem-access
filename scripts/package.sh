#!/usr/bin/env bash
# Build release archives for every supported platform into dist/.
# Run it from the root of the source tree to build (it may be a checkout of an
# older tag that does not contain this script):
#
#   scripts/package.sh v0.2.2
#
# Produces ai-filesystem-access_<version>_<os>_<arch>.tar.gz (zip on Windows),
# each holding the binary, LICENSE and README.md, plus SHA256SUMS. Sources that
# have packaging/ also get ai-filesystem-access_<version>.mcpb, one bundle with
# the binaries for every platform, and server.json for the MCP Registry.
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
bundle=""
if [ -d packaging/mcpb ]; then bundle=dist/bundle; mkdir -p "$bundle/server"; fi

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
  if [ -n "$bundle" ]; then
    case "$target" in
      darwin/*) cp "$stage/$bin" "dist/$os-$arch" ;;
      linux/*) cp "$stage/$bin" "$bundle/server/$name-linux-$arch" ;;
      windows/amd64) cp "$stage/$bin" "$bundle/server/$bin" ;; # also runs on ARM
    esac
  fi
  rm -rf "$stage"
done

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

if [ -n "$bundle" ]; then
  go run ./scripts/universal -o "$bundle/server/$name" dist/darwin-amd64 dist/darwin-arm64
  rm dist/darwin-amd64 dist/darwin-arm64
  sed "s/\"version\": \"0\.0\.0\"/\"version\": \"$version\"/" packaging/mcpb/manifest.json > "$bundle/manifest.json"
  cp packaging/mcpb/linux.sh "$bundle/server/"
  cp LICENSE "$bundle/"
  chmod 755 "$bundle"/server/*
  # Fixed times and order keep the bundle reproducible.
  TZ=UTC find "$bundle" -exec touch -t 202001010000 {} +
  mcpb="${name}_${version}.mcpb"
  (cd "$bundle" && find . -type f | sed 's#^\./##' | LC_ALL=C sort | TZ=UTC zip -qX "../$mcpb" -@)
  rm -rf "$bundle"
  sum="$(sha256 "dist/$mcpb" | cut -d' ' -f1)"
  sed -e "s/0\.0\.0/$version/g" -e "s/0\{64\}/$sum/" packaging/registry/server.json > dist/server.json
fi

(cd dist && for f in *.tar.gz *.zip *.mcpb; do [ ! -f "$f" ] || sha256 "$f"; done > SHA256SUMS)
ls -l dist
