import json

import joblib
import numpy as np
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from phishingguard import mcp_server
from phishingguard.model import make_model
from phishingguard.operating import choose_operating_points, measure, threshold_for_fpr


def test_threshold_meets_the_false_positive_budget():
    rng = np.random.default_rng(0)
    legit = rng.beta(2, 8, 10_000)
    for target in (0.01, 0.001):
        t = threshold_for_fpr(legit, target)
        assert (legit >= t).mean() <= target
        assert (legit >= t - 1e-3).mean() > (legit >= t).mean() or target * len(legit) < 1


def test_operating_points_are_ordered_and_measured():
    rng = np.random.default_rng(1)
    labels = np.r_[np.zeros(5000), np.ones(5000)]
    scores = np.r_[rng.beta(2, 6, 5000), rng.beta(6, 2, 5000)]
    points = choose_operating_points(scores, labels)
    assert points["balanced"]["threshold"] == 0.5
    assert points["very_low_false_positives"]["threshold"] >= points["low_false_positives"]["threshold"]
    m = measure(scores, labels, points["low_false_positives"]["threshold"])
    assert m["false_positive_rate"] <= 0.011 and 0 < m["recall"] <= 1


def test_server_uses_the_profile_threshold(tmp_path, monkeypatch):
    model = make_model().fit(["verify your password now", "lunch on friday"] * 10, [1, 0] * 10)
    path = tmp_path / "baseline.joblib"
    joblib.dump(model, path)
    (tmp_path / "baseline.json").write_text(json.dumps({"operating_points": {
        "balanced": {"threshold": 0.5, "target_false_positive_rate": None},
        "low_false_positives": {"threshold": 0.999, "target_false_positive_rate": 0.01}}}))
    monkeypatch.setenv("PHISHINGGUARD_MODEL", str(path))
    monkeypatch.setenv("PHISHINGGUARD_PROFILE", "low_false_positives")
    result = mcp_server.analyze_email(subject="", body="verify your password now")
    assert result["operating_point"]["threshold"] == 0.999 and result["classification"] == "Legitimate"
    monkeypatch.setenv("PHISHINGGUARD_PROFILE", "very_low_false_positives")
    with pytest.raises(ToolError, match="retrain"):
        mcp_server.analyze_email(subject="", body="hello")
    monkeypatch.setenv("PHISHINGGUARD_PROFILE", "aggressive")
    with pytest.raises(ToolError, match="must be one of"):
        mcp_server.analyze_email(subject="", body="hello")
