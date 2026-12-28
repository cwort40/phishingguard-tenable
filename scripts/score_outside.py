"""Score a trained model on the data it never saw: the generated pairs in its
test split, the emails written by another model (Claude), the Zenodo v3
outside dataset and, if downloaded, the cross-model LLM phishing set (GPT-4.1,
DeepSeek 3.2, LLaMA 3.3; phishing only, so recall per generator). Uses the model's own operating points. Also measures the
padding attack on the outside sets: the whole-email score and the separate
suspicious_section (worst 50-word window) signal, clean and padded.

    python -m scripts.score_outside --models-dir models --output reports/current/outside.json
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from phishingguard.data import load_combined, load_emails, split_emails
from phishingguard.inference import window_scores
from phishingguard.text import combine_email
from phishingguard.train import GENERATED_FILES, resolve_default_data
from scripts.experiment_robustness import PADDING


def measure(labels, scores, threshold):
    labels = np.asarray(labels)
    flagged = (scores >= threshold).astype(int)
    legit, phish = labels == 0, labels == 1
    return {"n": int(len(labels)), "accuracy": round(float((flagged == labels).mean()), 4),
            "false_positive_rate": round(float(flagged[legit].mean()), 4) if legit.any() else None,
            "recall": round(float(flagged[phish].mean()), 4) if phish.any() else None,
            "roc_auc": round(float(roc_auc_score(labels, scores)), 4) if len(set(labels)) == 2 else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models-dir", default="models")
    parser.add_argument("--other-generator", default="data/generated/claude_holdout_v1.csv")
    parser.add_argument("--zenodo", default="data/zenodo_v3/Phishing_validation_emails_v3.csv")
    parser.add_argument("--claude-focus", default="data/generated/claude_focus_v1.csv")
    parser.add_argument("--sinabis", default="data/sinabis/test_sample.csv")
    parser.add_argument("--cross-model", default="data/cross_model/llm_phishing.csv")
    parser.add_argument("--output", default="reports/current/outside.json")
    args = parser.parse_args()

    model = joblib.load(Path(args.models_dir) / "baseline.joblib")
    info = json.loads((Path(args.models_dir) / "baseline.json").read_text(encoding="utf-8"))
    _, test = split_emails(load_combined(resolve_default_data()))
    sets = {"generated_in_test_split": test[test["source"].isin({Path(p).stem for p in GENERATED_FILES})],
            "other_generator": load_emails(args.other_generator),
            "zenodo_v3": load_emails(args.zenodo)}
    for name, path in (("claude_focus", args.claude_focus), ("sinabis_legit", args.sinabis)):
        if Path(path).is_file():
            sets[name] = load_emails(path, require_both_classes=False)
    report = {"model_trained_at": info["trained_at"], "generated_weight": info.get("generated_weight", 1.0),
              "results": {}}
    for name, frame in sets.items():
        scores = model.predict_proba(frame["text"])[:, 1]
        report["results"][name] = {profile: measure(frame["label"], scores, point["threshold"])
                                   for profile, point in info["operating_points"].items()}
    if Path(args.cross_model).is_file():
        frame = pd.read_csv(args.cross_model)
        texts = [combine_email(s, b) for s, b in zip(frame["subject"].fillna(""), frame["body"].fillna(""), strict=True)]
        scores = model.predict_proba(texts)[:, 1]
        report["cross_model_llm_phishing"] = {
            profile: {"all": round(float((scores >= point["threshold"]).mean()), 4),
                      **{str(name): round(float((scores[group.index] >= point["threshold"]).mean()), 4)
                         for name, group in frame.groupby("model")}}
            for profile, point in info["operating_points"].items()}
        report["cross_model_llm_phishing"]["n"] = {"all": len(frame), **frame["model"].value_counts().to_dict()}
    report["padding"] = {"window_threshold": info.get("window_threshold")}
    for name in ("other_generator", "zenodo_v3"):
        frame, labels = sets[name], sets[name]["label"].to_numpy()
        for variant, suffix in (("clean", ""), ("padded", PADDING)):
            texts = list(frame["text"] + suffix)
            whole = model.predict_proba(texts)[:, 1] >= 0.5
            window = window_scores(model, texts) >= info["window_threshold"]
            report["padding"][f"{name}/{variant}"] = {
                "whole_email_recall": round(float(whole[labels == 1].mean()), 4),
                "whole_email_false_positive_rate": round(float(whole[labels == 0].mean()), 4),
                "suspicious_section_recall": round(float(window[labels == 1].mean()), 4),
                "suspicious_section_legit_flag_rate": round(float(window[labels == 0].mean()), 4)}
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
