#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
# Pin a deployment target so a newer toolchain still produces a binary for macOS 14+.
ARCH="${ARCH:-$(uname -m)}"
swiftc -target "$ARCH-apple-macos14.0" -O -framework AppKit -framework ApplicationServices Guard.swift -o build/ClaudeOfficialGuard
