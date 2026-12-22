import csv
import hashlib
import io
import json
import zipfile

import pytest

from phishguard import download as dl


def zenodo_record(files, license_id="cc-by-4.0"):
    return {"metadata": {"license": {"id": license_id}},
            "files": [{"key": key, "checksum": "md5:" + hashlib.md5(data).hexdigest(),
                       "links": {"self": f"https://zenodo.example/{key}"}} for key, data in files.items()]}


def fake_fetch(monkeypatch, responses):
    calls = []

    def fetch(url, tries=3):
        calls.append(url)
        value = responses[url]
        return json.dumps(value).encode() if isinstance(value, dict) else value

    monkeypatch.setattr(dl, "fetch", fetch)
    return calls


def test_zenodo_download_checks_md5_and_records_sha256(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "PINNED_SHA256", {})
    files = {"Enron.csv": b"subject,body,label\n", "TREC_05.csv": b"skip me"}
    calls = fake_fetch(monkeypatch, {
        "https://zenodo.org/api/records/1": zenodo_record(files),
        "https://zenodo.example/Enron.csv": files["Enron.csv"],
    })
    manifest = {}
    dl.get_zenodo("champa", {"record": "1", "files": {"Enron.csv"}}, tmp_path, manifest)
    assert (tmp_path / "champa" / "Enron.csv").read_bytes() == files["Enron.csv"]
    assert manifest["champa/Enron.csv"]["sha256"] == hashlib.sha256(files["Enron.csv"]).hexdigest()
    assert "https://zenodo.example/TREC_05.csv" not in calls


def test_zenodo_rejects_changed_license(tmp_path, monkeypatch):
    fake_fetch(monkeypatch, {"https://zenodo.org/api/records/1": zenodo_record({}, license_id="cc-by-nc-4.0")})
    with pytest.raises(ValueError, match="license"):
        dl.get_zenodo("champa", {"record": "1", "files": set()}, tmp_path, {})


def test_zenodo_rejects_checksum_mismatch(tmp_path, monkeypatch):
    record = zenodo_record({"Ling.csv": b"original"})
    fake_fetch(monkeypatch, {"https://zenodo.org/api/records/1": record,
                             "https://zenodo.example/Ling.csv": b"tampered"})
    with pytest.raises(ValueError, match="checksum"):
        dl.get_zenodo("champa", {"record": "1", "files": {"Ling.csv"}}, tmp_path, {})


def test_kaggle_unzips_single_file(tmp_path, monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("legit.csv", "text,label\nhello,0\n")
    url = "https://www.kaggle.com/api/v1/datasets/download/owner/set/llm-generated%2Flegit.csv"
    fake_fetch(monkeypatch, {url: buffer.getvalue()})
    manifest = {}
    dl.get_kaggle("llm", "owner/set", "CC BY-NC-SA 4.0", ["llm-generated/legit.csv"], tmp_path, manifest)
    assert (tmp_path / "llm" / "llm-generated" / "legit.csv").read_text() == "text,label\nhello,0\n"
    assert manifest["llm/llm-generated/legit.csv"]["license"] == "CC BY-NC-SA 4.0"


def test_required_datasets_are_commercially_licensed():
    assert set(dl.ZENODO_RECORDS) == {"champa", "zenodo_v3"}
    assert all("NC" not in license for _, license, _ in [dl.KAGGLE["naser"]])


def outside_archive(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_outside_test_set_reads_only_named_member(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "PINNED_SHA256", {})
    archive = outside_archive({"data/llm_corpus_sampled.csv": b"subject,body,label\n", "../evil.txt": b"x",
                               "data/corpus_features.csv": b"not needed"})
    fake_fetch(monkeypatch, {"https://zenodo.org/api/records/9": zenodo_record({"cross-model-phishing.zip": archive}),
                             "https://zenodo.example/cross-model-phishing.zip": archive})
    manifest = {}
    spec = {"record": "9", "archive": "cross-model-phishing.zip",
            "members": {"data/llm_corpus_sampled.csv": "llm_phishing.csv"}}
    dl.get_outside("cross_model", spec, tmp_path, manifest)
    assert sorted(p.name for p in (tmp_path / "cross_model").iterdir()) == ["llm_phishing.csv"]
    assert not (tmp_path / "evil.txt").exists()
    assert manifest["cross_model/llm_phishing.csv"]["use"] == "outside test set only"


def test_outside_test_set_rejects_changed_pin(tmp_path, monkeypatch):
    archive = outside_archive({"data/llm_corpus_sampled.csv": b"changed"})
    monkeypatch.setattr(dl, "PINNED_SHA256", {"cross_model/llm_phishing.csv": "0" * 64})
    fake_fetch(monkeypatch, {"https://zenodo.org/api/records/9": zenodo_record({"cross-model-phishing.zip": archive}),
                             "https://zenodo.example/cross-model-phishing.zip": archive})
    spec = {"record": "9", "archive": "cross-model-phishing.zip",
            "members": {"data/llm_corpus_sampled.csv": "llm_phishing.csv"}}
    with pytest.raises(ValueError, match="pinned"):
        dl.get_outside("cross_model", spec, tmp_path, {})


def sinabis_page(rows):
    return {"rows": [{"row_idx": r["idx"], "row": r, "truncated_cells": []} for r in rows]}


def sinabis_row(idx, lang="en", duplicate_of="", model="qwen"):
    return {"idx": idx, "case_id": f"c{idx}", "case_kind": "thread", "model": model, "subject": f"s{idx}",
            "text": f"body, with a comma\nand a line {idx}", "lang": lang, "duplicate_of": duplicate_of}


def test_sinabis_keeps_english_originals_in_a_fixed_order(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "PINNED_SHA256", {})
    monkeypatch.setattr(dl, "SINABIS", {**dl.SINABIS, "page": 3, "samples": {"train_sample.csv": range(0, 6, 3)}})
    pages = {0: [sinabis_row(2), sinabis_row(0, lang="de"), sinabis_row(1, duplicate_of="x.eml")],
             3: [sinabis_row(3, model=""), sinabis_row(4), sinabis_row(5, lang="fr")]}
    calls = fake_fetch(monkeypatch, {
        f"https://datasets-server.huggingface.co/rows?dataset=sinabis-group%2Fsinabis-1m-synthetic-emails"
        f"&config=default&split=train&offset={o}&length=3": sinabis_page(rows) for o, rows in pages.items()})
    manifest = {}
    dl.get_sinabis(tmp_path, manifest, pause=0)
    with open(tmp_path / "sinabis" / "train_sample.csv", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["idx"] for r in rows] == ["2", "3", "4"]
    assert rows[1]["model"] == "rule-based"  # empty model = rule-based calendar email
    assert rows[0]["body"] == "body, with a comma\nand a line 2" and rows[0]["label"] == "0"
    assert len(calls) == 2 and manifest["sinabis/train_sample.csv"]["license"] == "CC BY 4.0"


def test_sinabis_refuses_truncated_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "SINABIS", {**dl.SINABIS, "page": 1, "samples": {"train_sample.csv": range(0, 1)}})
    page = {"rows": [{"row_idx": 0, "row": sinabis_row(0), "truncated_cells": ["text"]}]}
    fake_fetch(monkeypatch, {"https://datasets-server.huggingface.co/rows?dataset=sinabis-group%2Fsinabis-1m-"
                             "synthetic-emails&config=default&split=train&offset=0&length=1": page})
    with pytest.raises(ValueError, match="truncated"):
        dl.get_sinabis(tmp_path, {}, pause=0)
    assert not (tmp_path / "sinabis" / "train_sample.csv").exists()
