#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

curl -fsSL "https://raw.githubusercontent.com/microsoft/presidio-research/master/data/synth_dataset_v2.json" \
  -o "$DIR/raw/synth_dataset_v2.json"
echo "Downloaded Presidio synth_dataset_v2.json into $DIR/raw/"
