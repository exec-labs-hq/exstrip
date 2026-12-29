#!/usr/bin/env sh
# Download all external datasets into their own raw/ directories.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

sh "$ROOT/datasets/external/tab-echr/fetch.sh"
sh "$ROOT/datasets/external/squad-v2-wikipedia/fetch.sh"
sh "$ROOT/datasets/external/universal-ner-ewt/fetch.sh"
sh "$ROOT/datasets/external/presidio-synth-v2/fetch.sh"
sh "$ROOT/datasets/external/litbank-coref/fetch.sh"
sh "$ROOT/datasets/external/openpii-1.5m-sample/fetch.sh"
sh "$ROOT/datasets/external/fairness-name-origins/fetch.sh"
python3 "$ROOT/datasets/external/wikidata-family-probe/generate.py"

echo "Done. All external datasets are ready under datasets/external/."
