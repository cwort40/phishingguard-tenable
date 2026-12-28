"""Does the targeted second batch of generated pairs (v2) fix the weak spots?

The v1 evaluation found the model weakest on gift-card and urgent-transfer
requests, attachment lures, and meeting and order notices. The v2 batch is
weighted toward those, and about a third of its legitimate emails are
near-misses: a real gift-card reward, an expected attachment.

Trains the shipped recipe on the same human split, in configurations named
by their parts and the weight on generated rows (--configs), by default:
  v1:10           human + v1 training pairs (the current default)
  v1_v2:10        human + v1 + v2 training pairs
  v1_v2_sinabis:10  the same plus a sample of Sinabis LLM-written legitimate
                  business email (CC BY 4.0), weight --sinabis-weight
Sinabis rows are the samples phishingguard-download fetches: train_sample.csv
(dataset rows 0-99,999) for training and test_sample.csv (rows 600,000-699,999,
disjoint business cases) for testing.

Pairs are split by pair id, so both halves of a pair land on the same side.
Scores, at the 0.5 threshold of the uncalibrated model:
  human_test, v1_test, v2_test (and v2 slices by tactic, topic and near-miss),
  other_generator (Claude), claude_focus (40 Claude-written pairs on the same
  weak spots, with its own slices), cross_model (GPT-4.1, DeepSeek, LLaMA
  phishing), zenodo_v3. Repeated over several seeds for the generated split.

    python -m scripts.experiment_focus --output reports/focus_v2
"""
import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from phishingguard.data import load_emails, split_emails
from phishingguard.model import make_model
from phishingguard.text import combine_email, fingerprint
from phishingguard.train import GENERATED_WEIGHT, SIX_SOURCES, load_combined
from scripts.experiment_commercial import load_generated

GIFT = "a request to buy gift cards or make an urgent transfer for a manager"
ATTACH = "an attachment the reader is pushed to open"
CLAUDE_BEC = {"gift card request", "urgent transfer request"}
TOPICS = {"meeting invite or calendar change", "online order confirmation or return"}


def with_records(frame, jsonl):
    lines = Path(jsonl).read_text(encoding="utf-8").splitlines()
    records = {r["id"]: r for r in (json.loads(line) for line in lines if line.strip())}
    frame = frame.copy()
    frame["tactic"] = frame["pair_id"].map(lambda p: records[p]["tactic"])
    frame["near_miss"] = frame["pair_id"].map(lambda p: bool(records[p].get("near_miss", False)))
    return frame


def split_pairs(frame, seed, test_share):
    """Split by pair id, stratified by tactic."""
    test = set()
    for _, group in frame.groupby("tactic"):
        pairs = sorted(group["pair_id"].unique())
        test |= set(random.Random(seed).sample(pairs, round(len(pairs) * test_share)))  # nosec B311 (reproducible split)
    return frame[~frame["pair_id"].isin(test)], frame[frame["pair_id"].isin(test)]


def rates(labels, scores):
    labels, flagged = np.asarray(labels, dtype=int), np.asarray(scores) >= 0.5
    legit, phish = labels == 0, labels == 1
    return {"n": int(len(labels)), "accuracy": round(float((flagged == labels).mean()), 4) if len(labels) else None,
            "false_positive_rate": round(float(flagged[legit].mean()), 4) if legit.any() else None,
            "recall": round(float(flagged[phish].mean()), 4) if phish.any() else None}


def within_pair(frame, scores):
    """Share of pairs whose phishing half scores higher than its legitimate half."""
    s = pd.Series(scores, index=frame.index)
    wins = [s[g.index[g["label"] == 1]].iloc[0] > s[g.index[g["label"] == 0]].iloc[0]
            for _, g in frame.groupby("pair_id") if g["label"].nunique() == 2]
    return round(float(np.mean(wins)), 4) if wins else None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--v1", default="data/generated/qwen4_pairs_v1.csv")
    parser.add_argument("--v1-jsonl", default="datasets/qwen4_pairs_v1.jsonl")
    parser.add_argument("--v2", default="data/generated/qwen4_pairs_v2.csv")
    parser.add_argument("--v2-jsonl", default="datasets/qwen4_pairs_v2.jsonl")
    parser.add_argument("--other-generator", default="data/generated/claude_holdout_v1.csv")
    parser.add_argument("--claude-focus", default="data/generated/claude_focus_v1.csv")
    parser.add_argument("--claude-focus-jsonl", default="datasets/claude_focus_v1.jsonl")
    parser.add_argument("--cross-model", default="data/cross_model/llm_phishing.csv")
    parser.add_argument("--zenodo", default="data/zenodo_v3/Phishing_validation_emails_v3.csv")
    parser.add_argument("--sinabis-train", default="data/sinabis/train_sample.csv")
    parser.add_argument("--sinabis-test", default="data/sinabis/test_sample.csv")
    parser.add_argument("--sinabis-weight", type=float, default=1.0)
    w = f"{GENERATED_WEIGHT:g}"
    parser.add_argument("--configs", nargs="+", default=[f"v1:{w}", f"v1_v2:{w}", f"v1_v2_sinabis:{w}"],
                        help="parts joined by _ (v1, v2, sinabis), then : and the weight on generated rows")
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 7, 123])
    parser.add_argument("--test-share", type=float, default=0.3)
    parser.add_argument("--output", default="reports/focus_v2")
    args = parser.parse_args()

    human = load_combined([f"data/champa/{name}" for name in SIX_SOURCES])
    human_train, human_test = split_emails(human, seed=42)
    v1 = with_records(load_generated(args.v1), args.v1_jsonl)
    v2 = with_records(load_generated(args.v2), args.v2_jsonl)
    outside = {"other_generator": load_emails(args.other_generator, require_both_classes=False),
               "zenodo_v3": load_emails(args.zenodo, require_both_classes=False)}
    focus = with_records(load_generated(args.claude_focus), args.claude_focus_jsonl)
    outside.update({"claude_focus": focus,
                    "claude_focus_bec": focus[focus["tactic"].isin(CLAUDE_BEC)],
                    "claude_focus_attachment": focus[focus["tactic"] == "attachment lure"],
                    "claude_focus_near_miss_legit": focus[focus["near_miss"] & (focus["label"] == 0)]})
    sinabis_train = sinabis_test = None
    if Path(args.sinabis_train).is_file() and Path(args.sinabis_test).is_file():
        sinabis_train = load_emails(args.sinabis_train, require_both_classes=False)
        sinabis_test = load_emails(args.sinabis_test, require_both_classes=False)
        models = pd.read_csv(args.sinabis_test, keep_default_na=False).set_index("idx")["model"]
        sinabis_test = sinabis_test.assign(model=sinabis_test["source_record_id"].astype(int).map(
            lambda row: models.iloc[row]))
        outside["sinabis_legit"] = sinabis_test
    cross = None
    if Path(args.cross_model).is_file():
        cross = pd.read_csv(args.cross_model)
        cross["text"] = [combine_email(s, b) for s, b in zip(cross["subject"].fillna(""), cross["body"].fillna(""), strict=True)]
        cross["label"] = 1

    report = {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "configs": args.configs,
              "sinabis_weight": args.sinabis_weight, "test_share": args.test_share,
              "sinabis_rows": {"train": 0 if sinabis_train is None else len(sinabis_train),
                               "test": 0 if sinabis_test is None else len(sinabis_test)},
              "pairs": {"v1": int(v1["pair_id"].nunique()), "v2": int(v2["pair_id"].nunique())}, "seeds": {}}
    for seed in args.seeds:
        v1_train, v1_test = split_pairs(v1, seed, 0.2)
        v2_train, v2_test = split_pairs(v2, seed, args.test_share)
        train_fps = set(human_train["text"].map(fingerprint)) | set(v1_train["text"].map(fingerprint)) \
            | set(v2_train["text"].map(fingerprint))
        tests = {"human_test": human_test, "v1_test": v1_test, "v2_test": v2_test,
                 "v2_gift_or_transfer": v2_test[v2_test["tactic"] == GIFT],
                 "v2_attachment": v2_test[v2_test["tactic"] == ATTACH],
                 "v2_meeting_or_order": v2_test[v2_test["category"].isin(TOPICS)],
                 "v2_near_miss_legit": v2_test[v2_test["near_miss"] & (v2_test["label"] == 0)],
                 **{k: f[~f["text"].map(fingerprint).isin(train_fps)] for k, f in outside.items()}}
        parts = {"v1": v1_train.assign(_w="gen"), "v2": v2_train.assign(_w="gen")}
        if sinabis_train is not None:
            parts["sinabis"] = sinabis_train.assign(_w="sinabis")
        report["seeds"][seed] = {"train_pairs": {"v1": int(v1_train["pair_id"].nunique()),
                                                 "v2": int(v2_train["pair_id"].nunique())}}
        for name in args.configs:
            pieces, weight = name.split(":")
            train = pd.concat([human_train.assign(_w="human")] + [parts[piece] for piece in pieces.split("_")])
            weights = train["_w"].map({"human": 1.0, "gen": float(weight), "sinabis": args.sinabis_weight}).to_numpy()
            model = make_model().fit(train["text"], train["label"], classifier__sample_weight=weights)
            result = {}
            for test, frame in tests.items():
                scores = model.predict_proba(frame["text"])[:, 1] if len(frame) else np.array([])
                result[test] = rates(frame["label"], scores)
                if test in ("v1_test", "v2_test", "v2_gift_or_transfer", "v2_attachment", "claude_focus"):
                    result[test]["within_pair"] = within_pair(frame, scores)
                if test == "sinabis_legit":
                    result[test]["by_model"] = {str(m) or "rule-based": round(float((scores[frame.index.get_indexer(g.index)] >= 0.5).mean()), 4)
                                                for m, g in frame.groupby("model")}
            if cross is not None:
                scores = model.predict_proba(cross["text"])[:, 1]
                result["cross_model"] = {"all": round(float((scores >= 0.5).mean()), 4),
                                         **{m: round(float((scores[g.index] >= 0.5).mean()), 4)
                                            for m, g in cross.groupby("model")}}
            report["seeds"][seed][name] = result
            print(seed, name, json.dumps({k: v.get("accuracy", v.get("all")) for k, v in result.items()}), flush=True)
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
