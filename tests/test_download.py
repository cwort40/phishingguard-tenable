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
