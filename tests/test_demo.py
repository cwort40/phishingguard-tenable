import asyncio
import importlib.util
import sys
from pathlib import Path

import joblib
import pytest

from phishingguard.model import make_model

ROOT = Path(__file__).resolve().parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def tiny_model(tmp_path, monkeypatch):
    phish = ["Verify your account password now or it will be suspended, click the link",
             "Buy gift cards today and send me the codes, keep this between us"] * 6
    legit = ["Team lunch is on Friday, notes from the planning meeting are attached",
             "Congratulations on the award, nothing you need to do"] * 6
    model = make_model().fit(phish + legit, [1] * len(phish) + [0] * len(legit))
    joblib.dump(model, tmp_path / "m.joblib")
    monkeypatch.setenv("PHISHINGGUARD_MODEL", str(tmp_path / "m.joblib"))


def test_mock_tenant_tools_and_read_only_role(monkeypatch):
    mock = load("mock_tenable_server", "demo/mock_tenable/server.py")
    found = mock.tenable_one_search_assets("raj.patel@harborview.example", "identity")
    assert found["mock"] is True and found["assets"][0]["acr"] == 9
    devices = mock.tenable_one_search_assets("raj.patel@harborview.example", "device")["assets"]
    assert {d["name"] for d in devices} == {"HV-LT-0077", "HV-ADM-01"}
    findings = mock.tenable_one_search_findings("dev-0142", 9)["findings"]
    assert [f["vpr"] for f in findings] == [9.6]
    monkeypatch.delenv("MOCK_TENABLE_ROLE", raising=False)
    with pytest.raises(Exception, match="read-only"):
        mock.tagging_add_tags_assets(["id-0001"], "phish-target")
    monkeypatch.setenv("MOCK_TENABLE_ROLE", "write")
    assert mock.tagging_add_tags_assets(["id-0001"], "phish-target")["tagged"] == ["id-0001"]


def test_demo_runs_end_to_end(tmp_path, tiny_model):
    demo = load("run_demo", "demo/run_demo.py")
    result = asyncio.run(demo.main(work=tmp_path / "work", output=tmp_path / "report.md"))
    by_person = {}
    for row in result["rows"]:
        by_person.setdefault(row["person"], []).append(row["priority"])
    # Header checks alone make these two high; their exposure in the mock tenant makes them P1.
    assert by_person["maria.lopez@harborview.example"] == ["P1: act now"]
    assert by_person["raj.patel@harborview.example"] == ["P1: act now"]
    assert len(result["rows"]) == 6
    assert "refused" in result["tag_note"]
    assert "fictional" in (tmp_path / "report.md").read_text()
