"""Generated email pairs: convert the published JSONL datasets into training CSVs.

Each pair becomes two rows (legitimate = 0, phishing = 1) with its pair_id and
category kept, so experiments can split by scenario and never put one half of a
pair in training and the other half in testing.
"""
import csv
import json
import re
from pathlib import Path

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"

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




def write_csv(input_path, output_path):
    rows = pairs_to_rows(Path(input_path).read_text(encoding="utf-8").splitlines())
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def prepare_all(data_dir="data", datasets_dir=DATASETS_DIR):
    """Write data/generated/<name>.csv for every datasets/<name>.jsonl."""
    written = {}
    for source in sorted(Path(datasets_dir).glob("*.jsonl")):
        target = Path(data_dir) / "generated" / f"{source.stem}.csv"
        written[str(target)] = write_csv(source, target)
    return written
