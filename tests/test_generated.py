import json

from phishingguard.generated import clean, pairs_to_rows, prepare_all
from phishingguard.data import load_emails


def pair(pid="q4-00001", category="invoice or accounts payable"):
    return json.dumps({"id": pid, "category": category, "model": "test",
                       "legitimate": {"subject": "Invoice 12", "body": "See https://acme.example/inv for invoice 12."},
                       "phishing": {"subject": "Invoice 12 overdue",
                                    "body": "Pay now at https://acme-example.example/pay or https://example-acme.example/x"}})


def test_each_pair_becomes_two_labelled_rows():
    rows = pairs_to_rows([pair(), "", pair("q4-00002")])
    assert [r["label"] for r in rows] == [0, 1, 0, 1]
    assert {r["pair_id"] for r in rows[:2]} == {"q4-00001"}


def test_generator_hostname_artifacts_are_removed_but_tld_kept():
    rows = pairs_to_rows([pair()])
    assert "acme-example.example" not in rows[1]["body"] and "example-acme" not in rows[1]["body"]
    assert "https://acme.example/pay" in rows[1]["body"]
    assert clean("an example-based form, for example.") == "an example-based form, for example."


def test_prepare_all_writes_csvs_the_loader_reads(tmp_path):
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "demo_v1.jsonl").write_text("\n".join(pair(f"q4-{i:05d}") for i in range(3)), encoding="utf-8")
    written = prepare_all(tmp_path / "data", datasets)
    csv_path = tmp_path / "data" / "generated" / "demo_v1.csv"
    assert written == {str(csv_path): 6}
    emails = load_emails(csv_path, require_both_classes=False)
    assert emails["label"].tolist().count(1) == 1  # three identical pairs collapse to one per class


def test_published_datasets_use_only_reserved_domains():
    import re
    from pathlib import Path
    for path in Path("datasets").glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            for kind in ("legitimate", "phishing"):
                for host in re.findall(r"https?://([^/\s\"'<>)]+)", record[kind]["body"]):
                    assert host.rstrip(".").endswith(".example"), (path.name, record["id"], host)
