#!/usr/bin/env sh
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/raw"

RAW="https://raw.githubusercontent.com"
curl -fsSL "$RAW/sigpwned/popular-names-by-country-dataset/main/common-forenames-by-country.csv" -o "$DIR/raw/common-forenames-by-country.csv"
curl -fsSL "$RAW/sigpwned/popular-names-by-country-dataset/main/common-surnames-by-country.csv" -o "$DIR/raw/common-surnames-by-country.csv"
curl -fsSL "$RAW/fivethirtyeight/data/master/most-common-name/surnames.csv" -o "$DIR/raw/surnames.csv"
curl -fsSL "$RAW/hadley/data-baby-names/master/baby-names.csv" -o "$DIR/raw/baby-names.csv"
echo "Downloaded fairness source CSVs into $DIR/raw/"
