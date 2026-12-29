# Handcrafted Evaluation & Red-Team Dataset

- **Role:** Evaluation only. Holds author-written support tickets (`gold_dev`, `gold_test`), 99 short clean messages (`clean_dev`, false-edit budget <= 9/99), technical text (`tech_dev`), and adversarial obfuscation tests (`redteam_dev`).
- **Source:** Built from `eval/gold_dev.txt`, `eval/gold_test.txt`, `eval/clean_dev.txt`, `eval/tech_dev.txt`, and `eval/redteam.py` (commit `19f6094a`).
- **Output:** Place converted JSONL files in `output/`.
