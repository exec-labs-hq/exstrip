#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

BASE="https://raw.githubusercontent.com/rajpurkar/SQuAD-explorer/master/dataset"
curl -fsSL "$BASE/train-v2.0.json" -o "$DIR/raw/squad_train.json"
curl -fsSL "$BASE/dev-v2.0.json" -o "$DIR/raw/squad_dev.json"
echo "Downloaded SQuAD v2.0 into $DIR/raw/"
