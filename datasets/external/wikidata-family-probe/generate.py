#!/usr/bin/env python3
"""Build processed/wiki_probe.jsonl from CC0 Wikidata father/son facts."""

import json
from pathlib import Path

DIR = Path(__file__).resolve().parent


def build_docs():
    rows = {r["id"]: r for r in json.loads((DIR / "wikidata.json").read_text())}
    docs = []
    for key, child in rows.items():
        if child["father"] not in rows:
            continue
        parent = rows[child["father"]]
        for variant in ("full", "short"):
            doc_id = f"{key}-{variant}"
            text = ""
            mentions = []
            for idx, person in enumerate((parent, child)):
                name = person["name"]
                if variant == "short":
                    parts = name.split()
                    name = f"{parts[0]} {parts[-1]}"
                start = len(text)
                text += f"{name} — {person['role']}.\n"
                mentions.append(
                    {
                        "mention_id": str(idx),
                        "start": start,
                        "end": start + len(name),
                        "semantic_type": "PERSON",
                        "text": name,
                        "is_pii": None,
                        "entity_id": f"wikidata/{doc_id}/{person['id']}",
                    }
                )
            docs.append(
                {
                    "source": "wikidata",
                    "document_id": doc_id,
                    "language": "en",
                    "text": text,
                    "mentions": mentions,
                    "identity_links": [{"left": "0", "right": "1", "label": "DIFFERENT"}],
                }
            )
    return docs


def main():
    out = DIR / "processed" / "wiki_probe.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    docs = build_docs()
    out.write_text("".join(json.dumps(d, ensure_ascii=False) + "\n" for d in docs))
    print(f"Wrote {len(docs)} documents to {out}")


if __name__ == "__main__":
    main()
