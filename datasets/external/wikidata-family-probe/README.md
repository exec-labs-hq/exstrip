# Wikidata Family Probe

- **Source:** https://www.wikidata.org/wiki/Wikidata:Licensing (CC0 facts)
- **Role:** Evaluation probe only (never trained on). Checks that father/son pairs (`George H. W. Bush` vs. `George W. Bush`, `John Adams` vs. `John Quincy Adams`) are never falsely merged by the V3 identity engine.

Run `python3 generate.py` to write `processed/wiki_probe.jsonl`.
