#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

curl -fsSL "https://codeload.github.com/dbamman/litbank/zip/3e50db0ffc033d7ccbb94f4d88f6b99210328ed8" \
  -o "$DIR/raw/lit.zip"
echo "Downloaded LitBank archive into $DIR/raw/lit.zip"
