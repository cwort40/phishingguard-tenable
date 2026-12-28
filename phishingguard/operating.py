"""Decision thresholds chosen for a false-positive budget.

A security team rarely wants "0.5". It wants "flag as much phishing as we can
while wrongly flagging at most 1 in 100 (or 1 in 1,000) legitimate emails".
These helpers pick that threshold on held-out legitimate email and measure it.
"""
import numpy as np

PROFILES = {
    "balanced": None,                     # the fixed 0.5 cutoff
    "low_false_positives": 0.01,          # at most ~1% of legitimate email flagged
    "very_low_false_positives": 0.001,    # at most ~0.1%
}


def threshold_for_fpr(legit_probabilities, target_fpr):
    """Smallest threshold t such that at most target_fpr of these legitimate emails
    score >= t. Returns a value just above the k-th highest legitimate score."""
    scores = np.sort(np.asarray(legit_probabilities, dtype=float))[::-1]
    if len(scores) == 0:
        raise ValueError("No legitimate emails to choose a threshold from.")
    allowed = int(np.floor(target_fpr * len(scores)))
    if allowed >= len(scores):
        return 0.0
    return float(min(1.0, np.nextafter(scores[allowed], 2.0)))


def choose_operating_points(probabilities, labels):
    probabilities, labels = np.asarray(probabilities), np.asarray(labels)
    points = {}
    for name, target in PROFILES.items():
        threshold = 0.5 if target is None else threshold_for_fpr(probabilities[labels == 0], target)
        points[name] = {"threshold": round(threshold, 6), "target_false_positive_rate": target}
    return points


def measure(probabilities, labels, threshold):
    probabilities, labels = np.asarray(probabilities), np.asarray(labels)
    flagged = probabilities >= threshold
    legit, phish = labels == 0, labels == 1
    return {"false_positive_rate": round(float(flagged[legit].mean()), 6) if legit.any() else None,
            "recall": round(float(flagged[phish].mean()), 6) if phish.any() else None}
