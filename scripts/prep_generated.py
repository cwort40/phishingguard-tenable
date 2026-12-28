"""Turn a generated-pairs JSONL file into a training CSV.

    python -m scripts.prep_generated --input datasets/qwen4_pairs_v1.jsonl \
        --output data/generated/qwen4_pairs_v1.csv

`uv run phishingguard-download` already does this for every file in datasets/.
"""
import argparse

from phishingguard.generated import write_csv


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    rows = write_csv(args.input, args.output)
    print(f"{rows} emails ({rows // 2} pairs) -> {args.output}")


if __name__ == "__main__":
    main()
