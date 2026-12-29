# Detector Refinement Dataset

- **Role:** Short post-training refinement pass (`output/refine.jsonl`, 43,200 documents) that reduces false positives on terse status updates and technical notes, blended at 37.5% (`torch.lerp`) into the base detector weights.
- **Generator:** Built from `train/refine.py` + `train/technical.py` (commit `19f6094a`).
- **Mix:** 32,000 replayed `train.jsonl` docs + 4,000 technical docs + 1,200 technical notes + 6,000 short lowercase prose sentences.
