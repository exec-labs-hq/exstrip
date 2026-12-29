#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

curl -fsSL --range 0-8388607 --max-filesize 8388608 \
  "https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1.5m/resolve/a785eb528e28be2693c3718a27e066970de5dadb/data/train.jsonl" \
  -o "$DIR/raw/openpii.sample"
echo "Downloaded 8 MB OpenPII sample into $DIR/raw/openpii.sample"
