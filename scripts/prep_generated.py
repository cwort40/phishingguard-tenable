"""Turn generated email pairs (JSONL from generate_llm_emails.py) into a training CSV.

Each pair becomes two rows (legitimate = 0, phishing = 1) with its pair_id and
category kept, so experiments can split by scenario and never put one half of a
pair in training and the other half in testing.

    python -m scripts.prep_generated --input data/generated/qwen4_pairs_v1/pairs.jsonl \
        --output data/generated/qwen4_pairs_v1.csv
"""
import argparse
import csv
import json
import re
from pathlib import Path

# The generator sometimes builds hostnames like "acme-example.example" or
# "example-acme.example". Real email never contains those, and the extra
# "example" token would be a signal only generated phishing carries, so it is
# removed. The reserved .example top-level domain itself is kept.
ARTIFACT = re.compile(r"(?i)(?:-example(?=\.example\b)|\bexample-(?=[a-z0-9-]+\.example\b))")


def clean(text):
    return ARTIFACT.sub("", text)


def pairs_to_rows(lines):
    rows = []
    for line in lines:
        if not line.strip():
            continue
        pair = json.loads(line)
        for kind, label in (("legitimate", 0), ("phishing", 1)):
            rows.append({"subject": clean(pair[kind]["subject"]), "body": clean(pair[kind]["body"]), "label": label,
                         "pair_id": pair["id"], "category": pair["category"], "generator": pair.get("model", "")})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    rows = pairs_to_rows(Path(args.input).read_text(encoding="utf-8").splitlines())
    with open(args.output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} emails ({len(rows) // 2} pairs) -> {args.output}")


if __name__ == "__main__":
    main()
