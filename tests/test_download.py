import csv
import hashlib
import io
import json
import zipfile

import pytest

from phishingguard import download as dl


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


class FakeOpener:
    """Raises the queued errors in turn, then returns the body."""

    def __init__(self, errors, body=b"ok"):
        self.errors, self.body, self.calls = list(errors), body, 0

    def open(self, request, timeout=None):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return io.BytesIO(self.body)


def http_error(code, retry_after=None):
    from email.message import Message
    from urllib.error import HTTPError
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError("https://zenodo.org/x", code, "error", headers, io.BytesIO())


def test_fetch_waits_out_rate_limits(monkeypatch):
    sleeps = []
    monkeypatch.setattr(dl.time, "sleep", sleeps.append)
    opener = FakeOpener([http_error(429, "7"), http_error(429), http_error(503, "not-a-number")])
    monkeypatch.setattr(dl, "OPENER", opener)
    assert dl.fetch("https://zenodo.org/x") == b"ok"
    assert opener.calls == 4 and sleeps == [7.0, 60.0, 120.0]


def test_fetch_gives_up_on_client_errors_and_endless_rate_limits(monkeypatch):
    monkeypatch.setattr(dl.time, "sleep", lambda seconds: None)
    opener = FakeOpener([http_error(404)])
    monkeypatch.setattr(dl, "OPENER", opener)
    with pytest.raises(Exception, match="404"):
        dl.fetch("https://zenodo.org/x")
    assert opener.calls == 1
    opener = FakeOpener([http_error(429)] * 20)
    monkeypatch.setattr(dl, "OPENER", opener)
    with pytest.raises(Exception, match="429"):
        dl.fetch("https://zenodo.org/x", rate_limit_waits=3)
    assert opener.calls == 4


def test_sinabis_resumes_from_pages_already_read(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "PINNED_SHA256", {})
    monkeypatch.setattr(dl, "SINABIS", {**dl.SINABIS, "page": 1, "samples": {"train_sample.csv": range(0, 3)}})
    base = ("https://datasets-server.huggingface.co/rows?dataset=sinabis-group%2Fsinabis-1m-synthetic-emails"
            "&config=default&split=train&offset={}&length=1")
    pages = {base.format(o): sinabis_page([sinabis_row(o)]) for o in range(3)}
    seen = []

    def flaky(url, tries=3):
        seen.append(url)
        if len(seen) == 2:
            raise OSError("rate limited for too long")
        return json.dumps(pages[url]).encode()

    monkeypatch.setattr(dl, "fetch", flaky)
    with pytest.raises(OSError):
        dl.get_sinabis(tmp_path, {}, pause=0)
    cache = tmp_path / "sinabis" / ".train_sample.csv.pages.jsonl"
    assert cache.is_file() and not (tmp_path / "sinabis" / "train_sample.csv").exists()
    dl.get_sinabis(tmp_path, {}, pause=0)
    assert seen == [base.format(0), base.format(1), base.format(1), base.format(2)]
    assert not cache.exists()
    with open(tmp_path / "sinabis" / "train_sample.csv", encoding="utf-8", newline="") as handle:
        assert [r["idx"] for r in csv.DictReader(handle)] == ["0", "1", "2"]


@pytest.mark.parametrize("name", ["../escape.csv", "/etc/passwd", "a/../../b.csv", ".", ""])
def test_writes_stay_inside_the_data_folder(tmp_path, name):
    with pytest.raises(ValueError, match="outside"):
        dl.contained(tmp_path, name)
    assert dl.contained(tmp_path, "sub/ok.csv") == (tmp_path / "sub" / "ok.csv").resolve()
