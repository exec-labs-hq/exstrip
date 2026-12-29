# V3 Identity Graphs Dataset

- **Role:** Core synthetic entity-graph corpus for the 6 KB `EX3D` identity head (`output/train.jsonl` 100k docs, `output/dev.jsonl` 5k docs, `output/test.jsonl` 5k docs).
- **Generator:** Built from `train/v3/corpus.py` (commit `19f6094a`).
- **Coverage:** 30+ identity tasks (`SAME`, `DIFFERENT`, `AMBIGUOUS`) including collisions, initials, titles, nicknames, typos, diacritics, generations (`Sr`/`Jr`), badges, departments, and ORG acronyms.
