#!/usr/bin/env sh
# Move files from the old local data/ folder into datasets/, artifacts/, benchmarks/, and .envs/,
# then remove the old data/ folder.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OLD="$ROOT/data"

if [ ! -d "$OLD" ]; then
  echo "No old data/ folder found at $OLD. Nothing to migrate."
  exit 0
fi

move_if_exists() {
  src="$1"
  dst_dir="$2"
  if [ -e "$src" ]; then
    mkdir -p "$dst_dir"
    mv "$src" "$dst_dir/"
  fi
}

# 1. External raw & processed datasets
for split in train dev test; do
  move_if_exists "$OLD/public/echr_$split.json" "$ROOT/datasets/external/tab-echr/raw"
  move_if_exists "$OLD/public/en_ewt-ud-$split.iob2" "$ROOT/datasets/external/universal-ner-ewt/raw"
done
move_if_exists "$OLD/eval/tab_train.jsonl" "$ROOT/datasets/external/tab-echr/processed"
move_if_exists "$OLD/eval/tab_dev.jsonl" "$ROOT/datasets/external/tab-echr/processed"
move_if_exists "$OLD/eval/tab.jsonl" "$ROOT/datasets/external/tab-echr/processed"
move_if_exists "$OLD/v3/echr_dev.json" "$ROOT/datasets/external/tab-echr/raw"
move_if_exists "$OLD/v3/tab-dev.jsonl" "$ROOT/datasets/external/tab-echr/processed"

move_if_exists "$OLD/public/squad_train.json" "$ROOT/datasets/external/squad-v2-wikipedia/raw"
move_if_exists "$OLD/public/squad_dev.json" "$ROOT/datasets/external/squad-v2-wikipedia/raw"
move_if_exists "$OLD/eval/wiki_dev.jsonl" "$ROOT/datasets/external/squad-v2-wikipedia/processed"
move_if_exists "$OLD/eval/wikipedia.jsonl" "$ROOT/datasets/external/squad-v2-wikipedia/processed"

move_if_exists "$OLD/eval/email_dev.jsonl" "$ROOT/datasets/external/universal-ner-ewt/processed"
move_if_exists "$OLD/eval/email_test.jsonl" "$ROOT/datasets/external/universal-ner-ewt/processed"

move_if_exists "$OLD/public/synth_dataset_v2.json" "$ROOT/datasets/external/presidio-synth-v2/raw"
move_if_exists "$OLD/eval/presidio_dev.jsonl" "$ROOT/datasets/external/presidio-synth-v2/processed"
move_if_exists "$OLD/eval/presidio_test.jsonl" "$ROOT/datasets/external/presidio-synth-v2/processed"

move_if_exists "$OLD/v3/lit.zip" "$ROOT/datasets/external/litbank-coref/raw"
for split in train dev test; do
  move_if_exists "$OLD/v3/lit-$split.jsonl" "$ROOT/datasets/external/litbank-coref/processed"
done

move_if_exists "$OLD/v3/openpii.sample" "$ROOT/datasets/external/openpii-1.5m-sample/raw"
move_if_exists "$OLD/v3/open.jsonl" "$ROOT/datasets/external/openpii-1.5m-sample/processed"

if [ -d "$OLD/fairness_sources" ]; then
  mkdir -p "$ROOT/datasets/external/fairness-name-origins/raw"
  mv "$OLD/fairness_sources"/* "$ROOT/datasets/external/fairness-name-origins/raw/" 2>/dev/null || true
fi
move_if_exists "$OLD/eval/fair_dev.jsonl" "$ROOT/datasets/external/fairness-name-origins/processed"
move_if_exists "$OLD/eval/fair_test.jsonl" "$ROOT/datasets/external/fairness-name-origins/processed"

move_if_exists "$OLD/v3/wiki-probe.jsonl" "$ROOT/datasets/external/wikidata-family-probe/processed"

for f in "$OLD"/eval/public_*.jsonl; do
  [ -e "$f" ] && move_if_exists "$f" "$ROOT/datasets/external/universal-ner-pud-and-loghub/processed"
done

# 2. Synthetic datasets
move_if_exists "$OLD/train.jsonl" "$ROOT/datasets/synthetic/detector-base/output"
move_if_exists "$OLD/eval/synth_dev.jsonl" "$ROOT/datasets/synthetic/detector-base/output"
move_if_exists "$OLD/eval/synth_test.jsonl" "$ROOT/datasets/synthetic/detector-base/output"

move_if_exists "$OLD/refine.jsonl" "$ROOT/datasets/synthetic/detector-refinement/output"

for split in train dev test; do
  move_if_exists "$OLD/v3/$split.jsonl" "$ROOT/datasets/synthetic/v3-identity-graphs/output"
  move_if_exists "$OLD/v3/challenge-$split.jsonl" "$ROOT/datasets/synthetic/v3-collision-challenge/output"
done
move_if_exists "$OLD/v3/diverse.jsonl" "$ROOT/datasets/synthetic/v3-collision-challenge/output"
move_if_exists "$OLD/v3/blind.jsonl" "$ROOT/datasets/synthetic/v3-collision-challenge/output"

for name in gold_dev gold_test clean_dev redteam_dev; do
  move_if_exists "$OLD/eval/$name.jsonl" "$ROOT/datasets/synthetic/handcrafted-eval/output"
done

# 3. Non-dataset artifacts, caches, benchmarks, and virtualenvs
for f in "$OLD"/*.bin "$OLD"/eval/*.bin "$OLD"/v3/*.npz; do
  [ -e "$f" ] && move_if_exists "$f" "$ROOT/artifacts/caches"
done
for f in "$OLD"/v3/*.bin "$OLD"/v3/*.json "$OLD"/v3/*.log "$OLD"/v3/*.pt; do
  [ -e "$f" ] && move_if_exists "$f" "$ROOT/artifacts/checkpoints"
done
for f in baseline pre-packs post-repeat; do
  move_if_exists "$OLD/$f" "$ROOT/artifacts/baselines"
done
for d in predictions predictions_fair tld; do
  move_if_exists "$OLD/$d" "$ROOT/benchmarks/runs"
done
move_if_exists "$OLD/footprint.json" "$ROOT/benchmarks/runs"

for env_dir in venv compare transformer; do
  move_if_exists "$OLD/$env_dir" "$ROOT/.envs"
done

# 4. Remove the old data/ folder completely
rm -rf "$OLD"
echo "Migration complete. Old data/ directory has been removed."
