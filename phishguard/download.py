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
from urllib.parse import quote
from urllib.request import Request, urlopen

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


def fetch(url, tries=3):
    for attempt in range(tries):
        try:
            with urlopen(Request(url, headers={"User-Agent": "phishguard-fetch/1.0"}), timeout=300) as response:
                return response.read()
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
        if target.is_file() and "md5:" + hashlib.md5(target.read_bytes()).hexdigest() == item["checksum"]:
            data = target.read_bytes()
        else:
            print(f"  downloading {name}/{key} ...", flush=True)
            data = fetch(item["links"]["self"])
            if "md5:" + hashlib.md5(data).hexdigest() != item["checksum"]:
                raise ValueError(f"{name}/{key}: checksum mismatch")
            target.write_bytes(data)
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
            if data[:2] == b"PK":  # Kaggle zips larger files
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    members = [m for m in archive.namelist() if not m.endswith("/")]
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
