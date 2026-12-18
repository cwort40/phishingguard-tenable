"""Download the public datasets PhishGuard uses, with only the standard library.

Required (commercial-use licenses, CC BY 4.0):
  data/champa/     six source corpora from Champa et al., Zenodo record 8339691
  data/zenodo_v3/  phishing validation emails v3, Zenodo record 23954793 (outside test set)

Optional research data (non-commercial or copyleft; failures are reported, not fatal):
  data/naser/  the Kaggle re-upload of the six corpora (CC BY-SA 4.0), kept to compare hashes
  data/llm/    Greco et al. LLM-written emails (CC BY-NC-SA 4.0), research mode only

Every file's SHA-256 goes into data/MANIFEST.json. Nothing downloaded is executed.
"""
import argparse
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import quote, urlparse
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
KAGGLE = {
    "naser": ("naserabdullahalam/phishing-email-dataset", "CC BY-SA 4.0",
              ["CEAS_08.csv", "Enron.csv", "Ling.csv", "Nazario.csv", "Nigerian_Fraud.csv", "SpamAssasin.csv"]),
    "llm": ("francescogreco97/human-llm-generated-phishing-legitimate-emails", "CC BY-NC-SA 4.0",
            ["llm-generated/phishing.csv", "llm-generated/legit.csv",
             "human-generated/phishing.csv", "human-generated/legit.csv"]),
}


# Downloads may only go to these hosts, over HTTPS, including after redirects
# (Kaggle redirects file downloads to Google Cloud Storage).
ALLOWED_HOSTS = {"zenodo.org", "www.kaggle.com", "storage.googleapis.com"}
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


def fetch(url, tries=3):
    check_url(url)
    for attempt in range(tries):
        try:
            with OPENER.open(Request(url, headers={"User-Agent": "phishguard-fetch/1.0"}), timeout=300) as response:  # nosec B310  (check_url above)
                data = response.read(MAX_DOWNLOAD_BYTES + 1)
                if len(data) > MAX_DOWNLOAD_BYTES:
                    raise ValueError(f"{url}: larger than {MAX_DOWNLOAD_BYTES:,} bytes")
                return data
        except Exception:
            if attempt == tries - 1:
                raise
            time.sleep(5 * (attempt + 1))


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
        target = folder / key
        if target.is_file() and "md5:" + hashlib.md5(target.read_bytes(), usedforsecurity=False).hexdigest() == item["checksum"]:
            data = target.read_bytes()
        else:
            print(f"  downloading {name}/{key} ...", flush=True)
            data = fetch(item["links"]["self"])
            if "md5:" + hashlib.md5(data, usedforsecurity=False).hexdigest() != item["checksum"]:
                raise ValueError(f"{name}/{key}: checksum mismatch")
            target.write_bytes(data)
        pinned = PINNED_SHA256.get(f"{name}/{key}")
        if pinned and sha256(data) != pinned:
            raise ValueError(f"{name}/{key}: SHA-256 differs from the pinned value; the publisher's file changed. "
                             "Review it before use.")
        manifest[f"{name}/{key}"] = {"sha256": sha256(data), "bytes": len(data), "license": "CC BY 4.0",
                                     "source": f"https://zenodo.org/records/{spec['record']}"}
        print(f"  ok  {name}/{key}  {len(data) / 1e6:.1f} MB", flush=True)


def get_kaggle(name, handle, license_name, files, root, manifest):
    folder = root / name
    for file in files:
        target = folder / file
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
    root.mkdir(exist_ok=True)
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
    if not args.skip_research:
        for name, (handle, license_name, files) in KAGGLE.items():
            print(f"{name} (Kaggle, {license_name}, optional research data)", flush=True)
            try:
                get_kaggle(name, handle, license_name, files, root, manifest)
            except Exception as error:
                print(f"  skipped: {error}", flush=True)
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    try:
        from phishguard.generated import prepare_all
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
