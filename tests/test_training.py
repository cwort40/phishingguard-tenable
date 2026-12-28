import importlib.util
import json

import pandas as pd
import pytest

from phishingguard.train import COMMERCIAL_DATA, RESEARCH_DATA, license_summary, load_combined, train

HAS_MATPLOTLIB = importlib.util.find_spec("matplotlib") is not None  # optional "reports" extra


def test_training_outputs(tmp_path):
    path = tmp_path / "emails.csv"
    inputs = [
        "class meeting tomorrow", "project meeting notes", "here is the course schedule",
        "weekly team planning", "discussion recap", "lecture materials enclosed",
        "verify your password now", "urgent transfer money", "suspended account verify now",
        "immediately provide password", "claim gift card", "wire funds immediately",
    ]
    pd.DataFrame({
        "Email Text": inputs,
        "Email Type": ["Safe Email"] * 6 + ["Phishing Email"] * 6,
    }).to_csv(path, index=False)

    results = train(path, tmp_path / "models", tmp_path / "reports")
    assert results["unique_emails_after_cleaning"] == 12
    assert (tmp_path / "models" / "baseline.joblib").is_file()
    assert HAS_MATPLOTLIB == (tmp_path / "reports" / "confusion_matrix.png").is_file()
    loaded = json.loads((tmp_path / "reports" / "metrics.json").read_text())
    assert "f1_phishing" in loaded


def test_load_combined_merges_and_dedups(tmp_path):
    def write(name, texts, types):
        path = tmp_path / name
        pd.DataFrame({"Email Text": texts, "Email Type": types}).to_csv(path, index=False)
        return path

    first = write("a.csv",
                  ["safe a", "safe b", "safe c", "phish a", "phish b", "phish c"],
                  ["Safe"] * 3 + ["Phishing Email"] * 3)
    # "safe a" is a duplicate across files; the rest are new.
    second = write("b.csv",
                   ["safe a", "safe d", "safe e", "phish d", "phish e", "phish f"],
                   ["Safe"] * 3 + ["Phishing Email"] * 3)

    combined = load_combined([first, second])
    assert len(combined) == 11  # 12 rows minus the one duplicate text
    assert combined["text"].is_unique


def write_source_file(path, subjects, label):
    """A file laid out like the six source files of the naser corpus."""
    pd.DataFrame({
        "sender": [f"Sender Name <sender{n}@example.test>" for n in range(len(subjects))],
        "receiver": "reader@example.test",
        "date": "Tue, 05 Aug 2008 16:31:02 -0700",
        "subject": subjects,
        "body": [f"body of {subject} with a link http://example.test/{n}" for n, subject in enumerate(subjects)],
        "label": label,
        "urls": 1,
    }).to_csv(path, index=False)
    return path


def test_load_combined_accepts_a_phishing_only_file_beside_a_mixed_one(tmp_path):
    # Nazario and Nigerian_Fraud hold phishing only; they are usable once merged with the rest.
    phishing_only = write_source_file(tmp_path / "phishing_only.csv", ["verify a", "verify b", "verify c"], 1)
    legitimate = write_source_file(tmp_path / "legitimate.csv", ["notes a", "notes b", "notes c"], 0)

    combined = load_combined([phishing_only, legitimate])

    assert sorted(combined["label"].value_counts().to_dict().items()) == [(0, 3), (1, 3)]


def test_load_combined_still_needs_both_kinds_of_email_overall(tmp_path):
    first = write_source_file(tmp_path / "first.csv", ["verify a", "verify b", "verify c"], 1)
    second = write_source_file(tmp_path / "second.csv", ["verify d", "verify e", "verify f"], 1)

    with pytest.raises(ValueError):
        load_combined([first, second])
    with pytest.raises(ValueError):
        load_combined(first)


def test_source_files_are_read_as_subject_and_body_only(tmp_path):
    path = write_source_file(tmp_path / "source.csv", ["verify a", "verify b", "verify c"], 1)

    text = load_combined([path, write_source_file(tmp_path / "other.csv", ["notes a", "notes b", "notes c"], 0)])["text"]

    assert text.str.contains("http://example.test/", regex=False).all()  # links are kept
    assert not text.str.contains("sender|reader@example.test|Aug 2008").any()


def test_default_training_data_is_commercially_licensed():
    names = [path.rsplit("/", 1)[-1] for path in COMMERCIAL_DATA]

    assert "phishing_email.csv" not in names  # the combined file is pre-cleaned and carries sender and date
    assert {"CEAS_08.csv", "Enron.csv", "Ling.csv", "Nazario.csv", "Nigerian_Fraud.csv", "SpamAssasin.csv"} <= set(names)
    assert "llm_external.csv" not in names  # CC BY-NC-SA, research mode only
    licenses, commercial = license_summary(COMMERCIAL_DATA)
    assert commercial and all("NC" not in name for name in licenses)


def test_research_data_is_flagged_non_commercial():
    licenses, commercial = license_summary(RESEARCH_DATA)
    assert "CC BY-NC-SA 4.0" in licenses and not commercial


def test_unknown_data_is_not_cleared_for_commercial_use():
    assert license_summary(["somewhere/else.csv"]) == (["unknown"], False)

def test_conflicting_email_stays_excluded_across_files(tmp_path):
    first = tmp_path / "first.csv"
    second = tmp_path / "second.csv"
    pd.DataFrame({
        "text": ["Budget update", "BUDGET UPDATE!", "!!!", "unlabeled"],
        "label": ["safe", "phishing", "safe", "unknown"],
    }).to_csv(first, index=False)
    controls = ["safe a", "safe b", "safe c", "phish a", "phish b", "phish c"]
    pd.DataFrame({
        "text": ["budget update", *controls, "SAFE A!"],
        "label": [0, 0, 0, 0, 1, 1, 1, 0],
    }).to_csv(second, index=False)

    for paths in ([first, second], [second, first]):
        merged = load_combined(paths)
        assert set(merged["text"]) == set(controls)
        assert merged.attrs["audit"]["conflicting_groups"] == 1
        assert merged.attrs["audit"]["conflicting_rows"] == 3
        assert merged.attrs["audit"]["normalized_duplicate_rows"] == 1

        audits = {entry["source"]: entry for entry in merged.attrs["source_audits"]}
        assert audits[str(first)]["conflicting_rows"] == 2
        assert audits[str(first)]["empty_normalized_rows"] == 1
        assert audits[str(first)]["unrecognized_labels"] == {"unknown": 1}
        assert audits[str(second)]["normalized_duplicate_rows"] == 1

def test_generated_rows_are_weighted(tmp_path):
    human = tmp_path / "human.csv"
    pd.DataFrame({
        "Email Text": ["class meeting tomorrow", "project meeting notes", "course schedule attached",
                       "weekly team planning", "verify your password now", "urgent transfer money",
                       "suspended account verify now", "immediately provide password"],
        "Email Type": ["Safe Email"] * 4 + ["Phishing Email"] * 4,
    }).to_csv(human, index=False)
    generated = tmp_path / "generated" / "pairs.csv"
    generated.parent.mkdir()
    pd.DataFrame({
        "subject": ["Gift card reward", "Your order shipped", "Buy gift cards for me today", "Open the invoice file now"],
        "body": ["Your recognition gift card is already loaded, nothing to do.", "Tracking is on our site.",
                 "Keep this quiet and send me the codes within the hour.", "Enable editing to view the overdue invoice."],
        "label": [0, 0, 1, 1],
    }).to_csv(generated, index=False)

    def coefficients(weight, folder):
        train([human, generated], tmp_path / folder, tmp_path / f"r_{folder}", generated_weight=weight)
        info = json.loads((tmp_path / folder / "baseline.json").read_text())
        model = __import__("joblib").load(tmp_path / folder / "baseline.joblib")
        return info, model.named_steps["classifier"].coef_.copy()

    plain_info, plain = coefficients(1, "plain")
    weighted_info, weighted = coefficients(10, "weighted")
    assert plain_info["generated_weight"] == 1.0 and weighted_info["generated_weight"] == 10.0
    assert weighted_info["generated_rows_weighted"] > 0
    assert plain.shape == weighted.shape and abs(weighted - plain).max() > 1e-3


def test_generated_weight_must_be_positive(monkeypatch, tmp_path):
    from phishingguard import train as train_module
    monkeypatch.setattr("sys.argv", ["train", "--data", str(tmp_path / "x.csv"), "--generated-weight", "0"])
    with pytest.raises(SystemExit):
        train_module.main()
