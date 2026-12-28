"""Download the public datasets PhishingGuard uses, with only the standard library.

Required (commercial-use licenses, CC BY 4.0):
  data/champa/     six source corpora from Champa et al., Zenodo record 8339691
  data/zenodo_v3/  phishing validation emails v3, Zenodo record 23954793 (outside test set)

Optional LLM-written legitimate email (CC BY 4.0; failures are reported, not fatal):
  data/sinabis/  English emails from Sinabis Oil, a fictional company whose mail was written by
                 Qwen 3.6 and DeepSeek V4 Flash: train_sample.csv from rows 0-99,999 and
                 test_sample.csv from rows 600,000-699,999 (disjoint business cases), read as
                 JSON through the Hugging Face dataset viewer API

Optional outside test set (CC BY 4.0; measured on, never trained on; failures are reported, not fatal):
  data/cross_model/  4,986 phishing emails written by GPT-4.1, DeepSeek 3.2 and LLaMA 3.3 70B,
                     from Gutierrez et al., Zenodo record 20250116

Optional research data (non-commercial or copyleft; failures are reported, not fatal):
  data/naser/  the Kaggle re-upload of the six corpora (CC BY-SA 4.0), kept to compare hashes
  data/llm/    Greco et al. LLM-written emails (CC BY-NC-SA 4.0), research mode only

Every file's SHA-256 goes into data/MANIFEST.json. Nothing downloaded is executed.
"""
import argparse
import csv
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import quote, urlparse
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

ZENODO_RECORDS = {
    "champa": {
        "record": "8339691",
        "files": {"CEAS_08.csv", "Enron.csv", "Ling.csv", "Nazario.csv", "Nigerian_Fraud.csv", "SpamAssasin.csv"},
    },
    "zenodo_v3": {
        "record": "23954793",
        "files": {"Phishing_validation_emails_v3.csv", "phishing_v3_metadata.csv", "README.md", "data_dictionary.md"},
    },
}
# Outside test sets come as a zip on Zenodo; only the named members are read,
# in memory, and written under fixed names. Nothing is extracted to disk as is.
OUTSIDE_TESTS = {
    "cross_model": {
        "record": "20250116",
        "archive": "cross-model-phishing.zip",
        "members": {"data/llm_corpus_sampled.csv": "llm_phishing.csv"},
    },
}
# Sinabis rows are read 100 at a time from fixed offsets, so the sample is the
# same every time; its SHA-256 is pinned below like any other file.
SINABIS = {
    "dataset": "sinabis-group/sinabis-1m-synthetic-emails",
    "page": 100,
    "samples": {"train_sample.csv": range(0, 100_000, 1_000), "test_sample.csv": range(600_000, 700_000, 2_000)},
}
SINABIS_COLUMNS = ("idx", "case_id", "case_kind", "model", "subject", "body", "label")
KAGGLE = {
    "naser": ("naserabdullahalam/phishing-email-dataset", "CC BY-SA 4.0",
              ["CEAS_08.csv", "Enron.csv", "Ling.csv", "Nazario.csv", "Nigerian_Fraud.csv", "SpamAssasin.csv"]),
    "llm": ("francescogreco97/human-llm-generated-phishing-legitimate-emails", "CC BY-NC-SA 4.0",
            ["llm-generated/phishing.csv", "llm-generated/legit.csv",
             "human-generated/phishing.csv", "human-generated/legit.csv"]),
}


# Downloads may only go to these hosts, over HTTPS, including after redirects
# (Kaggle redirects file downloads to Google Cloud Storage).
ALLOWED_HOSTS = {"zenodo.org", "www.kaggle.com", "storage.googleapis.com", "datasets-server.huggingface.co"}
MAX_DOWNLOAD_BYTES = 1_000_000_000

# SHA-256 of every required file as published on 2026-12-17. A change means the
# publisher's file changed; review it before training on it.
PINNED_SHA256 = {
    'champa/CEAS_08.csv': '22375e7d5f5a8229dbe987914ee9b3705656c590038662a7df6054629b376074',
    'champa/Enron.csv': '11f28a5bdd3603f1829681ab6b55071b5f9af781b4e6694e39216b2996a96883',
    'champa/Ling.csv': '9407c9e022accc6c831e54c5226b99b30ac4ae07682e63f5d483ed0ec17ff23c',
    'champa/Nazario.csv': 'b8fbc4158fbdfaff1ed98584c43d72e283c6352d7ade4d457d34c1d79488d184',
    'champa/Nigerian_Fraud.csv': 'f5d6930763cae6feeae6484131c79655a7440abbb97d6f51eab757aea4e6ab4b',
    'champa/SpamAssasin.csv': '3bfe8f8abff89f69a98456be50413c2fcb20a476141116dd84ee1507b980c00e',
    'zenodo_v3/Phishing_validation_emails_v3.csv': 'd09536161bc6d0e94c98f6c9bb24c0c2898ba94bf28eed8f89367297276eb320',
    'zenodo_v3/phishing_v3_metadata.csv': 'f1c10cd1dce580c7877ca450a2069007c561781b8d408da07ccd756f07a16732',
    'sinabis/train_sample.csv': '11f1557d16ee65edacb681c0ceadca27500c9af9320c1ce4ffec30c1c1410366',
    'sinabis/test_sample.csv': 'cd9b2abfa3b35cdd298980ddb41080d848ad094176d1b2b2645b5d1d3ad752b1',
    'cross_model/cross-model-phishing.zip': '8366769dd18e8c10a78dc5f30389caa70491116deeda8dd5ec27a361717c2d2d',
    'cross_model/llm_phishing.csv': '6232d0c864839029500236ce807d060ecf642733452ce8b0f4f26754e2ed41f7',
}


def check_url(url):
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"refusing to download from {url!r}: only HTTPS from {sorted(ALLOWED_HOSTS)}")
    return url


class SafeRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = build_opener(SafeRedirects)


RATE_LIMITED = {429, 503}


def retry_delay(error, waits):
    """Seconds to wait after a rate-limit answer: the server's Retry-After if it gives one, else doubling."""
    try:
        return min(max(float(error.headers.get("Retry-After")), 1.0), 300.0)
    except (AttributeError, TypeError, ValueError):
        return min(30.0 * 2 ** waits, 300.0)


def fetch(url, tries=3, rate_limit_waits=8):
    """GET an allowed HTTPS URL. Network errors and 5xx answers are retried, rate limits (429, 503) are
    waited out, other 4xx answers and oversized bodies fail at once."""
    check_url(url)
    failures = waits = 0
    while True:
        try:
            with OPENER.open(Request(url, headers={"User-Agent": "phishingguard-fetch/1.0"}), timeout=300) as response:  # nosec B310  (check_url above)
                data = response.read(MAX_DOWNLOAD_BYTES + 1)
            if len(data) > MAX_DOWNLOAD_BYTES:
                raise ValueError(f"{url}: larger than {MAX_DOWNLOAD_BYTES:,} bytes")
            return data
        except HTTPError as error:
            if error.code in RATE_LIMITED and waits < rate_limit_waits:
                delay = retry_delay(error, waits)
                waits += 1
                print(f"  rate limited ({error.code}); waiting {delay:.0f} s", flush=True)
                time.sleep(delay)
                continue
            failures += 1
            if error.code < 500 or failures >= tries:
                raise
            time.sleep(5 * failures)
        except OSError:
            failures += 1
            if failures >= tries:
                raise
            time.sleep(5 * failures)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def get_zenodo(name, spec, root, manifest):
    folder = root / name
    folder.mkdir(parents=True, exist_ok=True)
    record = json.loads(fetch(f"https://zenodo.org/api/records/{spec['record']}"))
    license_id = record["metadata"].get("license", {}).get("id", "")
    if license_id != "cc-by-4.0":
        raise ValueError(f"{name}: license is {license_id!r}, expected cc-by-4.0. Review before use.")
    (folder / "record.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    for item in record["files"]:
        key = item["key"]
        if key not in spec["files"]:
            continue
        target = contained(folder, key)
        if target.is_file() and "md5:" + hashlib.md5(target.read_bytes(), usedforsecurity=False).hexdigest() == item["checksum"]:
            data = target.read_bytes()
        else:
            print(f"  downloading {name}/{key} ...", flush=True)
            data = fetch(item["links"]["self"])
            if "md5:" + hashlib.md5(data, usedforsecurity=False).hexdigest() != item["checksum"]:
                raise ValueError(f"{name}/{key}: checksum mismatch")
            target.write_bytes(data)
        check_pin(f"{name}/{key}", data)
        manifest[f"{name}/{key}"] = {"sha256": sha256(data), "bytes": len(data), "license": "CC BY 4.0",
                                     "source": f"https://zenodo.org/records/{spec['record']}"}
        print(f"  ok  {name}/{key}  {len(data) / 1e6:.1f} MB", flush=True)


def contained(folder, name):
    """folder/name, refused unless it resolves inside folder. Names come from this module's own
    constants today; the check stays at the write so a future name from a remote listing can't escape."""
    base = Path(folder).resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base) or target == base:
        raise ValueError(f"refusing to write {name!r} outside {folder}")
    return target


def check_pin(key, data):
    pinned = PINNED_SHA256.get(key)
    if pinned and sha256(data) != pinned:
        raise ValueError(f"{key}: SHA-256 differs from the pinned value; the publisher's file changed. "
                         "Review it before use.")


def get_outside(name, spec, root, manifest):
    folder = root / name
    folder.mkdir(parents=True, exist_ok=True)
    targets = {member: contained(folder, target) for member, target in spec["members"].items()}
    source = f"https://zenodo.org/records/{spec['record']}"
    if all(t.is_file() for t in targets.values()):
        for target in targets.values():
            data = target.read_bytes()
            check_pin(f"{name}/{target.name}", data)
            manifest[f"{name}/{target.name}"] = {"sha256": sha256(data), "bytes": len(data), "license": "CC BY 4.0",
                                                 "source": source, "use": "outside test set only"}
        return
    record = json.loads(fetch(f"https://zenodo.org/api/records/{spec['record']}"))
    license_id = record["metadata"].get("license", {}).get("id", "")
    if license_id != "cc-by-4.0":
        raise ValueError(f"{name}: license is {license_id!r}, expected cc-by-4.0. Review before use.")
    item = next((f for f in record["files"] if f["key"] == spec["archive"]), None)
    if item is None:
        raise ValueError(f"{name}: {spec['archive']} is not in the record")
    print(f"  downloading {name}/{spec['archive']} ...", flush=True)
    archive_bytes = fetch(item["links"]["self"])
    if "md5:" + hashlib.md5(archive_bytes, usedforsecurity=False).hexdigest() != item["checksum"]:
        raise ValueError(f"{name}/{spec['archive']}: checksum mismatch")
    check_pin(f"{name}/{spec['archive']}", archive_bytes)
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        for member, target in targets.items():
            info = archive.getinfo(member)
            if info.file_size > MAX_DOWNLOAD_BYTES:
                raise ValueError(f"{name}/{member}: too large")
            data = archive.read(info)
            check_pin(f"{name}/{target.name}", data)
            target.write_bytes(data)
            manifest[f"{name}/{target.name}"] = {"sha256": sha256(data), "bytes": len(data), "license": "CC BY 4.0",
                                                 "source": source, "use": "outside test set only"}
            print(f"  ok  {name}/{target.name}  {len(data) / 1e6:.1f} MB", flush=True)


def sinabis_csv(rows):
    """English, non-duplicate rows as a CSV of the email's own text (no quoted history), labeled legitimate."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(SINABIS_COLUMNS)
    for row in sorted(rows, key=lambda r: int(r["idx"])):
        if row["lang"] == "en" and not row["duplicate_of"]:
            writer.writerow([int(row["idx"]), row["case_id"], row["case_kind"], row["model"] or "rule-based",
                             row["subject"], row["text"], 0])
    return buffer.getvalue().encode("utf-8")


def sinabis_pages(name, offsets, cache, pause):
    """Rows for each offset. Pages already read are kept in a cache file, so a run that stops
    (for example on a rate limit) picks up where it left off."""
    pages = {}
    if cache.is_file():
        for line in cache.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entry = json.loads(line)
                pages[int(entry["offset"])] = entry["rows"]
    todo = [offset for offset in offsets if offset not in pages]
    if todo:
        print(f"  reading sinabis/{name}: {len(todo)} of {len(offsets)} pages to go ...", flush=True)
    with cache.open("a", encoding="utf-8") as handle:
        for count, offset in enumerate(todo, 1):
            url = (f"https://datasets-server.huggingface.co/rows?dataset={quote(SINABIS['dataset'], safe='')}"
                   f"&config=default&split=train&offset={offset}&length={SINABIS['page']}")
            rows = []
            for item in json.loads(fetch(url))["rows"]:
                if item.get("truncated_cells"):
                    raise ValueError(f"sinabis row {item.get('row_idx')}: the API truncated {item['truncated_cells']}")
                rows.append(item["row"])
            handle.write(json.dumps({"offset": offset, "rows": rows}) + "\n")
            handle.flush()
            pages[offset] = rows
            if count % 25 == 0:
                print(f"    {count} of {len(todo)}", flush=True)
            time.sleep(pause)
    return [row for offset in offsets for row in pages[offset]]


def get_sinabis(root, manifest, pause=1.0):
    folder = root / "sinabis"
    folder.mkdir(parents=True, exist_ok=True)
    source = f"https://huggingface.co/datasets/{SINABIS['dataset']}"
    for name, offsets in SINABIS["samples"].items():
        target, cache = contained(folder, name), contained(folder, f".{name}.pages.jsonl")
        if target.is_file():
            data = target.read_bytes()
        else:
            data = sinabis_csv(sinabis_pages(name, offsets, cache, pause))
        check_pin(f"sinabis/{name}", data)
        target.write_bytes(data)
        cache.unlink(missing_ok=True)
        manifest[f"sinabis/{name}"] = {"sha256": sha256(data), "bytes": len(data), "license": "CC BY 4.0",
                                       "source": source}
        print(f"  ok  sinabis/{name}  {len(data) / 1e6:.1f} MB", flush=True)


def get_kaggle(name, handle, license_name, files, root, manifest):
    folder = root / name
    for file in files:
        target = contained(folder, file)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.is_file():
            print(f"  downloading {name}/{file} ...", flush=True)
            data = fetch(f"https://www.kaggle.com/api/v1/datasets/download/{handle}/{quote(file, safe='')}")
            if data[:2] == b"PK":  # Kaggle zips larger files; read the one member in memory, never extract
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    members = [m for m in archive.infolist() if not m.is_dir()]
                    if len(members) != 1 or members[0].file_size > MAX_DOWNLOAD_BYTES:
                        raise ValueError(f"{name}/{file}: unexpected archive contents")
                    data = archive.read(members[0])
            target.write_bytes(data)
        data = target.read_bytes()
        manifest[f"{name}/{file}"] = {"sha256": sha256(data), "bytes": len(data), "license": license_name,
                                      "source": f"https://www.kaggle.com/datasets/{handle}"}
        print(f"  ok  {name}/{file}  {len(data) / 1e6:.1f} MB", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--skip-research", action="store_true", help="skip the optional Kaggle datasets")
    args = parser.parse_args()
    root = Path(args.data_dir)
    try:
        root.mkdir(exist_ok=True)
    except OSError as error:
        parser.exit(1, f"phishingguard-download: can't use --data-dir {args.data_dir}: {error.strerror}\n")
    manifest_path = root / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    problems = []
    for name, spec in ZENODO_RECORDS.items():
        print(f"{name} (Zenodo {spec['record']}, CC BY 4.0)", flush=True)
        try:
            get_zenodo(name, spec, root, manifest)
        except Exception as error:
            problems.append(f"{name}: {error}")
            print(f"  FAILED: {error}", flush=True)
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    print("sinabis (Hugging Face, CC BY 4.0, optional LLM-written legitimate email)", flush=True)
    try:
        get_sinabis(root, manifest)
    except Exception as error:
        print(f"  skipped: {error}. Training will go ahead without it; run phishingguard-download again "
              "later to finish it (pages already read are kept).", flush=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    for name, spec in OUTSIDE_TESTS.items():
        print(f"{name} (Zenodo {spec['record']}, CC BY 4.0, optional outside test set)", flush=True)
        try:
            get_outside(name, spec, root, manifest)
        except Exception as error:
            print(f"  skipped: {error}", flush=True)
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    if not args.skip_research:
        for name, (handle, license_name, files) in KAGGLE.items():
            print(f"{name} (Kaggle, {license_name}, optional research data)", flush=True)
            try:
                get_kaggle(name, handle, license_name, files, root, manifest)
            except Exception as error:
                print(f"  skipped: {error}", flush=True)
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    try:
        from phishingguard.generated import prepare_all
        for path, rows in prepare_all(args.data_dir).items():
            print(f"generated pairs: {path} ({rows} emails)", flush=True)
    except Exception as error:
        problems.append(f"generated pairs: {error}")
    status = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "problems": problems}
    (root / "fetch_status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
    if problems:
        print("Required downloads failed:\n  " + "\n  ".join(problems))
        sys.exit(1)
    print("All required data downloaded.")


if __name__ == "__main__":
    main()
