# Detector Base Synthetic Dataset

- **Role:** Primary training corpus for the 1.40 MB `v1` int8 dilated CNN detector (`output/train.jsonl`, ~140,554 documents), plus strictly held-out synthetic dev and test splits (`output/synth_dev.jsonl`, `output/synth_test.jsonl`, 2,000 docs each).
- **Generator:** Built from `train/make_data.py` and `train/make_names.py` (archived in local `tmp/` at commit `c67958ac`, or available at git commit `19f6094a`).
- **Mix:** 65k core synthetic docs + 25k conversation/story/form/tech docs + 14k SQuAD clean paragraphs + 10k status updates + 8k technical docs + 2k technical notes + short clean updates + TAB train + UniversalNER EWT train.
