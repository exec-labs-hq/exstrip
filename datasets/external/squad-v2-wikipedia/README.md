# SQuAD v2.0 (Clean Wikipedia Prose)

- **Source:** https://github.com/rajpurkar/SQuAD-explorer
- **License:** CC BY-SA 4.0
- **Role:** Clean public encyclopedic text with zero private PII. 14,000 paragraphs from `squad_train.json` (excluding the last 25 articles) teach the detector not to redact public text. The last 25 articles (`wiki_dev`) and `squad_dev.json` (`wikipedia`) measure false-positive damage.

Run `sh fetch.sh` to download into `raw/`.
