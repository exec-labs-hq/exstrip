#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

BASE="https://raw.githubusercontent.com/UniversalNER/UNER_English-EWT/master"
for split in train dev test; do
  curl -fsSL "$BASE/en_ewt-ud-$split.iob2" -o "$DIR/raw/en_ewt-ud-$split.iob2"
done
echo "Downloaded UniversalNER EWT into $DIR/raw/"
