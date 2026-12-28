"""Is the model overfitting, underfitting, or leaning on shortcuts?

Runs a battery of checks on the default model recipe (word TF-IDF + logistic
regression) with the commercial training data. Each part writes its own JSON
to the output folder, so parts can run separately or in parallel:

  main          train-vs-test gap on every test set, label-shuffle sanity check,
                length-only baseline, calibration, bootstrap confidence
                intervals, within-pair ranking, error breakdown, shortcut tests
  learning      learning curve: training-set size vs train and test scores
  complexity    regularization strength (C), vocabulary size and n-gram range
  cv            repeated 5-fold cross-validation, grouped so duplicates and the
                two halves of a generated pair never straddle folds
  ablation      how much generated data is enough
  groups        leave whole scenario categories, and whole phishing tactics, out
  weighting     give the generated pairs more weight in training
  summary       draw the charts (needs the reports extra and the other parts)

    python -m scripts.evaluate_fit --part main --output reports/evaluation_v1

Splits match scripts.experiment_commercial: human email 80/20 by normalized
duplicate group; generated pairs split by pair, with 6 of 24 scenario
categories never used for training ("generated_unseen").
"""
import argparse
import json
import random
import re
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

from phishingguard.data import load_emails, split_emails
from phishingguard.model import make_model
from phishingguard.text import fingerprint
from phishingguard.tfidf import make_vectorizer
from phishingguard.train import SIX_SOURCES, load_combined
from scripts.experiment_commercial import load_generated, split_generated

SEED = 42
PAIRS_JSONL = "datasets/qwen4_pairs_v1.jsonl"
# The data the v1 evaluation ran on (reports/evaluation_v1): human corpora + v1 pairs.
V1_DATA = tuple(f"data/champa/{name}" for name in SIX_SOURCES) + ("data/generated/qwen4_pairs_v1.csv",)


# ---------------------------------------------------------------- data and metrics

def setup(seed=SEED):
    human = load_combined([f"data/champa/{name}" for name in SIX_SOURCES])
    human_train, human_test = split_emails(human, seed=seed)
    generated = load_generated("data/generated/qwen4_pairs_v1.csv")
    records = {r["id"]: r for r in map(json.loads, Path(PAIRS_JSONL).read_text(encoding="utf-8").splitlines())}
    generated["tactic"] = generated["pair_id"].map(lambda p: records[p]["tactic"])
    gen_train, gen_seen, gen_unseen, unseen = split_generated(generated, seed)
    train_fps = set(human_train["text"].map(fingerprint)) | set(gen_train["text"].map(fingerprint))

    def outside(path):
        frame = load_emails(path, require_both_classes=False)
        return frame[~frame["text"].map(fingerprint).isin(train_fps)]

    tests = {"human_test": human_test, "generated_seen": gen_seen, "generated_unseen": gen_unseen,
             "other_generator": outside("data/generated/claude_holdout_v1.csv"),
             "zenodo_v3": outside("data/zenodo_v3/Phishing_validation_emails_v3.csv")}
    return {"human": human, "human_train": human_train, "generated": generated, "gen_train": gen_train,
            "unseen_categories": unseen, "records": records, "tests": tests}


def metrics(labels, scores, threshold=0.5):
    labels, scores = np.asarray(labels, dtype=int), np.asarray(scores, dtype=float)
    flagged = scores >= threshold
    legit, phish = labels == 0, labels == 1
    tp, fp = int((flagged & phish).sum()), int((flagged & legit).sum())
    both = legit.any() and phish.any()
    return {"n": int(len(labels)),
            "accuracy": round(float((flagged == phish).mean()), 4),
            "recall": round(float(flagged[phish].mean()), 4) if phish.any() else None,
            "false_positive_rate": round(float(flagged[legit].mean()), 4) if legit.any() else None,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "roc_auc": round(float(roc_auc_score(labels, scores)), 4) if both else None,
            "brier": round(float(brier_score_loss(labels, scores)), 4)}


def proba(model, frame):
    return model.predict_proba(frame["text"].tolist())[:, 1]


def fit(frame, model=None):
    model = model or make_model()
    started = time.perf_counter()
    model.fit(frame["text"].tolist(), frame["label"].to_numpy())
    return model, round(time.perf_counter() - started, 1)


def evaluate_all(model, train, tests):
    out = {"train": metrics(train["label"], proba(model, train))}
    for name, frame in tests.items():
        out[name] = metrics(frame["label"], proba(model, frame))
    return out


def write(output, part, data):
    path = Path(output) / f"{part}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}", flush=True)


def log(message):
    print(time.strftime("%H:%M:%S"), message, flush=True)


# ---------------------------------------------------------------- part: main

def bootstrap(labels, scores, rounds=1000, seed=SEED):
    rng = np.random.default_rng(seed)
    labels, scores = np.asarray(labels), np.asarray(scores)
    draws = {"accuracy": [], "recall": [], "false_positive_rate": [], "roc_auc": []}
    for _ in range(rounds):
        idx = rng.integers(0, len(labels), len(labels))
        m = metrics(labels[idx], scores[idx])
        for key in draws:
            if m[key] is not None:
                draws[key].append(m[key])
    return {key: [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]
            for key, v in draws.items() if v}


def calibration(labels, scores, bins=10):
    labels, scores = np.asarray(labels), np.asarray(scores)
    edges = np.minimum((scores * bins).astype(int), bins - 1)
    table, ece = [], 0.0
    for b in range(bins):
        mask = edges == b
        if mask.any():
            mean, frac = float(scores[mask].mean()), float(labels[mask].mean())
            table.append({"bin": f"{b / bins:.1f}-{(b + 1) / bins:.1f}", "n": int(mask.sum()),
                          "mean_score": round(mean, 4), "phishing_fraction": round(frac, 4)})
            ece += mask.sum() * abs(mean - frac)
    return {"ece": round(ece / len(labels), 4), "bins": table}


def within_pair_ranking(frame, scores):
    """Share of pairs whose phishing half scores above its own legitimate twin."""
    df = frame.assign(score=scores)
    if "pair_id" not in df:
        return None
    wins, total = 0, 0
    for _, pair in df.groupby("pair_id"):
        if set(pair["label"]) == {0, 1}:
            total += 1
            wins += pair.loc[pair["label"] == 1, "score"].max() > pair.loc[pair["label"] == 0, "score"].max()
    return {"pairs": total, "phishing_scored_higher": round(wins / total, 4) if total else None}


def pair_ids_for_claude(frame):
    rows = [json.loads(l) for l in Path("datasets/claude_holdout_v1.jsonl").read_text(encoding="utf-8").splitlines()]
    lookup = {}
    for r in rows:
        for kind in ("legitimate", "phishing"):
            lookup[fingerprint(f"Subject: {r[kind]['subject']}\n\n{r[kind]['body']}".strip())] = r["id"]
    return frame.assign(pair_id=frame["text"].map(lambda t: lookup.get(fingerprint(t))))


YEAR = re.compile(r"\b20[0-9]{2}\b")
EXAMPLE_TLD = re.compile(r"\.example\b")


def shortcut_variants(frame, records=None):
    variants = {"tld_to_com": frame["text"].map(lambda t: EXAMPLE_TLD.sub(".com", t)),
                "years_removed": frame["text"].map(lambda t: YEAR.sub("", t))}
    if records is not None and "pair_id" in frame:
        def swap_org(row):
            rec = records.get(row["pair_id"])
            if not rec:
                return row["text"]
            text = row["text"].replace(rec["organization"], "Acme Group")
            text = text.replace(rec["domain"].replace(".example", ""), "acmegroup")
            if rec.get("recipient"):
                text = re.sub(rf"\b{re.escape(rec['recipient'])}\b", "there", text)
            return text
        variants["organization_and_name_swapped"] = frame.apply(swap_org, axis=1)
        combined = variants["organization_and_name_swapped"].map(lambda t: YEAR.sub("", EXAMPLE_TLD.sub(".com", t)))
        variants["all_three"] = combined
    return variants


def part_main(args, data):
    train = pd.concat([data["human_train"], data["gen_train"]])
    tests = data["tests"]
    log("fitting main model")
    model, seconds = fit(train)
    result = {"fit_seconds": seconds, "train_rows": len(train), "unseen_categories": data["unseen_categories"],
              "scores": evaluate_all(model, train, tests)}
    scores = {name: proba(model, frame) for name, frame in tests.items()}

    log("bootstrap, calibration, pairs, errors")
    result["bootstrap_95ci"] = {n: bootstrap(tests[n]["label"], s) for n, s in scores.items()}
    result["calibration_uncalibrated"] = {n: calibration(tests[n]["label"], s) for n, s in scores.items()}
    claude = pair_ids_for_claude(tests["other_generator"])
    result["within_pair_ranking"] = {
        "generated_unseen": within_pair_ranking(tests["generated_unseen"], scores["generated_unseen"]),
        "generated_seen": within_pair_ranking(tests["generated_seen"], scores["generated_seen"]),
        "other_generator": within_pair_ranking(claude, scores["other_generator"])}

    def breakdown(frame, s, column):
        df = frame.assign(flagged=s >= 0.5)
        rows = {}
        for key, g in df.groupby(column):
            m = metrics(g["label"], g["flagged"].astype(float))
            rows[str(key)] = {"n": m["n"], "accuracy": m["accuracy"], "recall": m["recall"],
                              "false_positive_rate": m["false_positive_rate"]}
        return rows
    result["errors_by_source"] = breakdown(tests["human_test"], scores["human_test"], "source")
    result["errors_by_category_unseen"] = breakdown(tests["generated_unseen"], scores["generated_unseen"], "category")
    seen_and_unseen = pd.concat([tests["generated_seen"], tests["generated_unseen"]])
    result["errors_by_tactic"] = breakdown(seen_and_unseen, np.r_[scores["generated_seen"], scores["generated_unseen"]], "tactic")

    log("shortcut tests")
    shortcuts = {}
    for name, frame, recs in (("generated_unseen", tests["generated_unseen"], data["records"]),
                              ("other_generator", tests["other_generator"], None)):
        base = scores[name]
        shortcuts[name] = {"original": metrics(frame["label"], base)}
        for variant, texts in shortcut_variants(frame, recs).items():
            s = model.predict_proba(texts.tolist())[:, 1]
            m = metrics(frame["label"], s)
            m["verdicts_flipped"] = round(float(((s >= 0.5) != (base >= 0.5)).mean()), 4)
            m["mean_abs_score_change"] = round(float(np.abs(s - base).mean()), 4)
            shortcuts[name][variant] = m
    result["shortcuts"] = shortcuts

    log("length-only baseline")
    def length_features(frame):
        return np.c_[np.log1p(frame["text"].str.len()), np.log1p(frame["text"].str.split().str.len())]
    length_model = LogisticRegression(max_iter=1000, class_weight="balanced").fit(length_features(train), train["label"])
    result["length_only_baseline"] = {n: metrics(f["label"], length_model.predict_proba(length_features(f))[:, 1])
                                      for n, f in tests.items()}

    log("label-shuffle sanity check")
    sample = train.sample(frac=0.3, random_state=SEED)
    shuffled = sample.assign(label=np.random.default_rng(SEED).permutation(sample["label"].to_numpy()))
    shuffle_model, _ = fit(shuffled)
    result["label_shuffle"] = {"train": metrics(shuffled["label"], proba(shuffle_model, shuffled)),
                               **{n: metrics(f["label"], proba(shuffle_model, f)) for n, f in tests.items()}}

    log("shipped model on its own untouched test split")
    try:
        import joblib
        shipped = joblib.load("models/baseline.joblib")
        emails = load_combined(list(V1_DATA))
        _, shipped_test = split_emails(emails)
        s = proba(shipped, shipped_test)
        result["shipped_model"] = {"test_split": metrics(shipped_test["label"], s),
                                   "calibration_test_split": calibration(shipped_test["label"], s)}
        for n in ("other_generator", "zenodo_v3"):
            s = proba(shipped, tests[n])
            result["shipped_model"][n] = metrics(tests[n]["label"], s)
            result["shipped_model"][f"calibration_{n}"] = calibration(tests[n]["label"], s)
    except FileNotFoundError:
        result["shipped_model"] = None
    write(args.output, "main", result)


# ---------------------------------------------------------------- part: learning curve

def subsample_groups(frame, fraction, seed):
    groups = frame["text"].map(fingerprint)
    unique = groups.drop_duplicates()
    keep = set(unique.sample(frac=fraction, random_state=seed)) if fraction < 1 else set(unique)
    return frame[groups.isin(keep)]


def part_learning(args, data):
    tests = {k: data["tests"][k] for k in ("human_test", "generated_unseen", "other_generator", "zenodo_v3")}
    rows = []
    for fraction in (0.02, 0.05, 0.1, 0.2, 0.4, 0.7, 1.0):
        train = pd.concat([subsample_groups(data["human_train"], fraction, SEED), data["gen_train"]])
        log(f"learning curve: {fraction:.0%} of human training email ({len(train)} rows)")
        model, seconds = fit(train)
        rows.append({"human_fraction": fraction, "train_rows": len(train), "fit_seconds": seconds,
                     **evaluate_all(model, train, tests)})
        write(args.output, "learning", {"rows": rows})


# ---------------------------------------------------------------- part: complexity

def model_with(C=1.0, max_features=50000, ngram=(1, 2)):
    vectorizer = make_vectorizer()
    vectorizer.set_params(max_features=max_features, ngram_range=ngram)
    return Pipeline([("tfidf", vectorizer),
                     ("classifier", LogisticRegression(C=C, max_iter=2000, class_weight="balanced", random_state=42))])


def part_complexity(args, data):
    train = pd.concat([data["human_train"], data["gen_train"]])
    tests = {k: data["tests"][k] for k in ("human_test", "generated_unseen", "other_generator", "zenodo_v3")}
    settings = [("C", c, dict(C=c)) for c in (0.01, 0.1, 1.0, 10.0, 100.0)]
    settings += [("max_features", m, dict(max_features=m)) for m in (2000, 10000, 200000)]
    settings += [("ngram", "1-1", dict(ngram=(1, 1))), ("ngram", "1-3", dict(ngram=(1, 3)))]
    rows = []
    for knob, value, kwargs in settings:
        log(f"complexity: {knob}={value}")
        model, seconds = fit(train, model_with(**kwargs))
        rows.append({"knob": knob, "value": value, "fit_seconds": seconds, **evaluate_all(model, train, tests)})
        write(args.output, "complexity", {"default": {"C": 1.0, "max_features": 50000, "ngram": "1-2"}, "rows": rows})


# ---------------------------------------------------------------- part: cross-validation

def part_cv(args, data):
    human, generated = data["human"], data["generated"]
    frame = pd.concat([human.assign(group="h:" + human["text"].map(fingerprint), kind="human"),
                       generated.assign(group="p:" + generated["pair_id"], kind="generated")], ignore_index=True)
    folds = []
    for seed in (42, 7):
        splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
        for fold, (tr, te) in enumerate(splitter.split(frame, frame["label"], frame["group"])):
            train, test = frame.iloc[tr], frame.iloc[te]
            log(f"cv seed {seed} fold {fold}: train {len(train)} test {len(test)}")
            model, seconds = fit(train)
            s = proba(model, test)
            row = {"seed": seed, "fold": fold, "fit_seconds": seconds,
                   "train": metrics(train["label"], proba(model, train)), "test": metrics(test["label"], s)}
            for kind in ("human", "generated"):
                mask = (test["kind"] == kind).to_numpy()
                row[f"test_{kind}"] = metrics(test["label"].to_numpy()[mask], s[mask])
            folds.append(row)
            write(args.output, "cv", {"folds": folds})


# ---------------------------------------------------------------- part: ablation

def part_ablation(args, data):
    tests = {k: data["tests"][k] for k in ("human_test", "generated_unseen", "other_generator", "zenodo_v3")}
    pairs = sorted(data["gen_train"]["pair_id"].unique())
    rows = []
    for count in (0, 60, 125, 250, 500, len(pairs)):
        chosen = set(random.Random(SEED).sample(pairs, count))  # nosec B311  (reproducible subsample)
        train = pd.concat([data["human_train"], data["gen_train"][data["gen_train"]["pair_id"].isin(chosen)]])
        log(f"ablation: {count} generated pairs")
        model, seconds = fit(train)
        rows.append({"generated_pairs": count, "fit_seconds": seconds, **evaluate_all(model, train, tests)})
        write(args.output, "ablation", {"rows": rows})


# ---------------------------------------------------------------- part: leave groups out

def part_groups(args, data):
    generated, human_train = data["generated"], data["human_train"]
    categories = sorted(generated["category"].unique())
    random.Random(SEED).shuffle(categories)  # nosec B311  (reproducible grouping)
    category_groups = [categories[i::6] for i in range(6)]
    tactics = sorted(generated["tactic"].unique())
    held = [("category_group", ", ".join(g), generated["category"].isin(g)) for g in category_groups]
    held += [("tactic", t, generated["tactic"] == t) for t in tactics]
    rows = []
    for kind, name, mask in held:
        log(f"leave out {kind}: {name[:60]}")
        train = pd.concat([human_train, generated[~mask]])
        model, seconds = fit(train)
        test = generated[mask]
        s = proba(model, test)
        rows.append({"held_out": kind, "name": name, "fit_seconds": seconds, "pairs": int(test["pair_id"].nunique()),
                     "test": metrics(test["label"], s), "within_pair": within_pair_ranking(test, s)})
        write(args.output, "groups", {"rows": rows})


# ---------------------------------------------------------------- part: weighting

def part_weighting(args, data):
    """Generated pairs are 3% of the training rows. Does giving them more weight
    help on LLM-era email without hurting human email?"""
    train = pd.concat([data["human_train"].assign(_gen=False), data["gen_train"].assign(_gen=True)])
    tests = {k: data["tests"][k] for k in ("human_test", "generated_seen", "generated_unseen", "other_generator", "zenodo_v3")}
    rows = []
    for weight in (1, 3, 10, 30):
        log(f"weighting: generated rows x{weight}")
        model = make_model()
        sample_weight = np.where(train["_gen"].to_numpy(), float(weight), 1.0)
        started = time.perf_counter()
        model.fit(train["text"].tolist(), train["label"].to_numpy(), classifier__sample_weight=sample_weight)
        rows.append({"generated_weight": weight, "fit_seconds": round(time.perf_counter() - started, 1),
                     **evaluate_all(model, train, tests)})
        write(args.output, "weighting", {"rows": rows})


# ---------------------------------------------------------------- part: summary (charts)

INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
SERIES = {"human_test": ("Human email, held out", "#257de0"),
          "generated_unseen": ("Generated, unseen scenarios", "#f47230"),
          "other_generator": ("Written by another model", "#00b894")}


def _panel(ax, xs, rows, title, xlabel, logx=False, default=None):
    ax.plot(xs, [r["train"]["accuracy"] for r in rows], color=MUTED, lw=2, ls="--", label="Training data itself")
    for key, (label, color) in SERIES.items():
        ax.plot(xs, [r[key]["accuracy"] for r in rows], color=color, lw=2, marker="o", ms=5, label=label)
    if default is not None:
        ax.axvline(default, color=GRID, lw=6, zorder=0)
        ax.annotate("default", (default, 0.795), color=MUTED, fontsize=8, ha="center")
    if logx:
        from matplotlib.ticker import FuncFormatter, NullFormatter
        ax.set_xscale("log")
        ax.xaxis.set_minor_formatter(NullFormatter())
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}" if v >= 1 else f"{v:g}"))
    ax.set_yticks([0.80, 0.85, 0.90, 0.95, 1.00])
    ax.set_title(title, color=INK, fontsize=11, loc="left")
    ax.set_xlabel(xlabel, color=MUTED, fontsize=9)
    ax.set_ylim(0.78, 1.005)
    ax.grid(axis="y", color=GRID, lw=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=8)
    ax.yaxis.set_major_formatter(lambda v, _: f"{v:.0%}")


def part_summary(args, data=None):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    out = Path(args.output)
    load = lambda name: json.loads((out / f"{name}.json").read_text(encoding="utf-8"))
    learning, complexity, ablation, weighting = load("learning")["rows"], load("complexity")["rows"], load("ablation")["rows"], load("weighting")["rows"]
    c_rows = [r for r in complexity if r["knob"] == "C"]

    fig, axes = plt.subplots(2, 2, figsize=(11, 7.5), dpi=150)
    _panel(axes[0, 0], [r["train_rows"] for r in learning], learning, "Learning curve (more human email)", "training emails (log scale)", logx=True)
    axes[0, 0].set_xticks([2500, 5000, 10000, 20000, 40000, 66000])
    _panel(axes[0, 1], [r["value"] for r in c_rows], c_rows, "Regularization (C, higher = less regularized)", "C (log scale)", logx=True, default=1.0)
    _panel(axes[1, 0], [max(r["generated_pairs"], 1) for r in ablation], ablation, "How many generated pairs", "generated pairs in training (log scale; 0 plotted at 1)", logx=True)
    _panel(axes[1, 1], [r["generated_weight"] for r in weighting], weighting, "Weight on generated pairs", "weight per generated email (log scale)", logx=True, default=1)
    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.suptitle("PhishingGuard: accuracy on training data vs held-out data", x=0.01, ha="left", color=INK, fontsize=13, y=0.99)
    fig.legend(handles, labels, loc="upper left", bbox_to_anchor=(0.01, 0.955), ncol=4, frameon=False, fontsize=9, labelcolor=INK)
    fig.tight_layout(rect=(0, 0, 1, 0.91))
    fig.savefig(out / "fit_curves.png", facecolor="white")
    plt.close(fig)

    main = load("main")
    shipped = main.get("shipped_model") or {}
    fig, ax = plt.subplots(figsize=(5.5, 5), dpi=150)
    ax.plot([0, 1], [0, 1], color=GRID, lw=2, label="Perfect calibration")
    for key, label, color in (("calibration_test_split", "Held-out test split", "#257de0"),
                              ("calibration_other_generator", "Written by another model", "#00b894"),
                              ("calibration_zenodo_v3", "Zenodo v3 (outside dataset)", "#f47230")):
        bins = (shipped.get(key) or {}).get("bins", [])
        if bins:
            ax.plot([b["mean_score"] for b in bins], [b["phishing_fraction"] for b in bins], color=color, lw=2,
                    marker="o", ms=5, label=f"{label} (ECE {shipped[key]['ece']:.3f})")
    ax.set_xlabel("predicted probability of phishing", color=MUTED, fontsize=9)
    ax.set_ylabel("share that really was phishing", color=MUTED, fontsize=9)
    ax.set_title("Shipped model: calibration", color=INK, fontsize=11, loc="left")
    ax.legend(frameon=False, fontsize=8, loc="upper left", labelcolor=INK)
    ax.grid(color=GRID, lw=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.tick_params(colors=MUTED, labelsize=8)
    fig.tight_layout()
    fig.savefig(out / "calibration.png", facecolor="white")
    plt.close(fig)
    print("wrote charts", flush=True)


PARTS = {"summary": part_summary, "weighting": part_weighting, "main": part_main, "learning": part_learning, "complexity": part_complexity, "cv": part_cv,
         "ablation": part_ablation, "groups": part_groups}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--part", required=True, choices=list(PARTS))
    parser.add_argument("--output", default="reports/evaluation_v1")
    args = parser.parse_args()
    log(f"loading data for {args.part}")
    PARTS[args.part](args, None if args.part == "summary" else setup())
    log("done")


if __name__ == "__main__":
    main()
