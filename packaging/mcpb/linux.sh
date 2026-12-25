#!/bin/sh
# An MCP bundle cannot select a binary by processor type, so do it here.
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "ai-filesystem-access: unsupported processor: $(uname -m)" >&2; exit 1 ;;
esac
exec "$(dirname "$0")/ai-filesystem-access-linux-$arch" "$@"
