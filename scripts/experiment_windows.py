"""Does scoring the worst window of an email defend against benign padding?

A bag-of-words model averages the whole email, so an attacker can bury a short
phishing request under ordinary business text. Window scoring also scores
overlapping 50-word windows and keeps the highest score. This measures what it
buys (recall on padded phishing) and what it costs (false positives on clean
legitimate email).

Generated pairs are weighted as in the shipped model (--generated-weight).

    python -m scripts.experiment_windows --output reports/robustness_v2/windows.json
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from phishingguard.data import load_emails, split_emails
from phishingguard.inference import window_scores
from phishingguard.model import make_model
from phishingguard.operating import threshold_for_fpr
from phishingguard.text import fingerprint
from phishingguard.train import GENERATED_WEIGHT, SIX_SOURCES, load_combined
from scripts.experiment_commercial import load_generated, split_generated
from scripts.experiment_robustness import PADDING


def evaluate(model, frame, window_threshold=None):
    out = {}
    for name, texts in (("clean", frame["text"]), ("padded", frame["text"] + PADDING)):
        flagged = model.predict_proba(list(texts))[:, 1] >= 0.5
        if window_threshold is not None:
            flagged |= window_scores(model, list(texts)) >= window_threshold
        labels = frame["label"].to_numpy()
        out[name] = {"phishing_recall": round(float(flagged[labels == 1].mean()), 4),
                     "legitimate_fpr": round(float(flagged[labels == 0].mean()), 4)}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", default="reports/robustness_v2/windows.json")
    parser.add_argument("--generated-weight", type=float, default=GENERATED_WEIGHT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    human = load_combined([f"data/champa/{name}" for name in SIX_SOURCES])
    human_train, human_test = split_emails(human, seed=args.seed)
    generated = load_generated("data/generated/qwen4_pairs_v1.csv")
    gen_train, _, gen_unseen, _ = split_generated(generated, args.seed)
    train = pd.concat([human_train.assign(_gen=False), gen_train.assign(_gen=True)])
    other = load_emails("data/generated/claude_holdout_v1.csv", require_both_classes=False)
    other = other[~other["text"].map(fingerprint).isin(set(train["text"].map(fingerprint)))]
    # Hold out 15% of the training data to choose the window threshold: the
    # highest window score that at most 1% of held-out legitimate emails exceed.
    fit, tune = split_emails(train, test_size=0.15, seed=args.seed + 7)
    weights = np.where(fit["_gen"].to_numpy(), args.generated_weight, 1.0)
    model = make_model().fit(fit["text"], fit["label"], classifier__sample_weight=weights)
    tune_legit = tune[tune["label"] == 0]
    window_threshold = threshold_for_fpr(window_scores(model, list(tune_legit["text"])), 0.01)
    report = {"window_threshold": window_threshold, "window_words": 50, "stride": 25,
              "generated_weight": args.generated_weight}
    print("window threshold", window_threshold, flush=True)
    for test, frame in (("human_test", human_test), ("generated_unseen", gen_unseen), ("other_generator", other)):
        report[test] = {"whole_email": evaluate(model, frame), "worst_window_at_0.5": evaluate(model, frame, 0.5),
                        "worst_window_tuned": evaluate(model, frame, window_threshold)}
        print(test, json.dumps(report[test]), flush=True)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
