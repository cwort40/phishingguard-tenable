"""Does adding generated LLM email pairs help, and does it generalize?

Trains the baseline model (word TF-IDF + logistic regression) three ways:
  human_only          the six Champa source corpora
  human_generated     the same plus generated Qwen4 pairs
  human_generated_x10 the same, with each generated email weighted x10 (the shipped default)

and scores both on:
  human_test        held-out 20% of the human corpora (normalized-duplicate groups)
  generated_seen    held-out pairs from scenario categories used in training
  generated_unseen  pairs from 6 scenario categories never used in training
  other_generator   emails written by a different model (Claude), never trained on
  zenodo_v3         Phishing validation emails v3, an outside dataset (CC BY 4.0)
  greco_llm         optional research benchmark (CC BY-NC-SA 4.0), only if present

Both halves of a generated pair always land on the same side of a split.
reports/commercial_v1 is the earlier two-configuration run.

    python -m scripts.experiment_commercial --output reports/commercial_v2
"""
import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from phishingguard.data import load_emails, split_emails
from phishingguard.evaluation import evaluate_model
from phishingguard.model import make_model
from phishingguard.text import fingerprint
from phishingguard.train import GENERATED_WEIGHT, SIX_SOURCES, load_combined

KEYS = ("accuracy", "precision_phishing", "recall_phishing", "f1_phishing", "false_positive_rate", "roc_auc", "test_rows")


def load_generated(path):
    raw = pd.read_csv(path)
    emails = load_emails(path, require_both_classes=False)
    # load_emails keeps row order for usable rows; carry the pair metadata across by fingerprint.
    meta = raw.assign(fp=[fingerprint(f"Subject: {s}\n\n{b}".strip()) for s, b in zip(raw["subject"], raw["body"], strict=True)])
    meta = meta.drop_duplicates("fp").set_index("fp")[["pair_id", "category"]]
    emails = emails.assign(fp=emails["text"].map(fingerprint)).join(meta, on="fp")
    return emails.dropna(subset=["pair_id"])


def split_generated(emails, seed, unseen_count=6, test_share=0.2):
    categories = sorted(emails["category"].unique())
    unseen = set(random.Random(seed).sample(categories, unseen_count))  # nosec B311  (reproducible split, not security)
    seen = emails[~emails["category"].isin(unseen)]
    pairs = sorted(seen["pair_id"].unique())
    test_pairs = set(random.Random(seed + 1).sample(pairs, int(len(pairs) * test_share)))  # nosec B311
    return (seen[~seen["pair_id"].isin(test_pairs)], seen[seen["pair_id"].isin(test_pairs)],
            emails[emails["category"].isin(unseen)], sorted(unseen))


def score(model, frame, name):
    if frame is None or not len(frame):
        return None
    result = evaluate_model(model, frame["text"], frame["label"], frame, 0, name)[0]
    return {key: result.get(key) for key in KEYS}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--human-dir", default="data/champa")
    parser.add_argument("--generated", default="data/generated/qwen4_pairs_v1.csv")
    parser.add_argument("--other-generator", default="data/generated/claude_holdout_v1.csv")
    parser.add_argument("--zenodo", default="data/zenodo_v3/Phishing_validation_emails_v3.csv")
    parser.add_argument("--greco", default="data/llm/llm_external.csv")
    parser.add_argument("--output", default="reports/commercial_v2")
    parser.add_argument("--generated-weight", type=float, default=GENERATED_WEIGHT,
                        help="weight for the third configuration, as the shipped model uses")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    human = load_combined([f"{args.human_dir}/{name}" for name in SIX_SOURCES])
    human_train, human_test = split_emails(human, seed=args.seed)
    generated = load_generated(args.generated)
    gen_train, gen_seen, gen_unseen, unseen = split_generated(generated, args.seed)

    train_fps = set(human_train["text"].map(fingerprint)) | set(gen_train["text"].map(fingerprint))

    def outside(path):
        if not Path(path).is_file():
            return None
        frame = load_emails(path, require_both_classes=False)
        return frame[~frame["text"].map(fingerprint).isin(train_fps)]

    tests = {"human_test": human_test, "generated_seen": gen_seen, "generated_unseen": gen_unseen,
             "other_generator": outside(args.other_generator), "zenodo_v3": outside(args.zenodo),
             "greco_llm (research, CC BY-NC-SA)": outside(args.greco)}
    both = pd.concat([human_train.assign(_gen=False), gen_train.assign(_gen=True)])
    weighted = f"human_generated_x{args.generated_weight:g}"
    configs = {"human_only": human_train.assign(_gen=False), "human_generated": both, weighted: both}
    weights = {"human_only": 1.0, "human_generated": 1.0, weighted: args.generated_weight}

    report = {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "seed": args.seed,
              "model": "word TF-IDF (1-2 grams) + logistic regression (phishingguard.model.make_model)",
              "generated_pairs": int(generated["pair_id"].nunique()), "unseen_categories": unseen,
              "train_rows": {name: len(frame) for name, frame in configs.items()},
              "generated_weight": weights,
              "note": "Positive labels in the human corpora include spam and fraud as well as phishing.",
              "results": {}}
    for name, frame in configs.items():
        sample_weight = np.where(frame["_gen"].to_numpy(), weights[name], 1.0)
        model = make_model().fit(frame["text"], frame["label"], classifier__sample_weight=sample_weight)
        report["results"][name] = {test: score(model, data, test) for test, data in tests.items()}
        print(name, json.dumps({t: (r or {}).get("accuracy") for t, r in report["results"][name].items()}), flush=True)

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = ["| Test set | Rows | " + " | ".join(f"{c} acc / FPR / recall" for c in configs) + " |",
             "|---|---|" + "---|" * len(configs)]
    for test in tests:
        cells = []
        rows = None
        for config in configs:
            r = report["results"][config][test]
            if r is None:
                cells.append("n/a")
                continue
            rows = r["test_rows"]
            fmt = lambda v: "-" if v is None else f"{v:.3f}"
            cells.append(f"{fmt(r['accuracy'])} / {fmt(r['false_positive_rate'])} / {fmt(r['recall_phishing'])}")
        lines.append(f"| {test} | {rows if rows is not None else '-'} | " + " | ".join(cells) + " |")
    (out / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
