#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

BASE="https://raw.githubusercontent.com/NorskRegnesentral/text-anonymization-benchmark/master"
for split in train dev test; do
  curl -fsSL "$BASE/echr_$split.json" -o "$DIR/raw/echr_$split.json"
done
echo "Downloaded TAB ECHR splits into $DIR/raw/"
