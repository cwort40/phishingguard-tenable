Phishing recall after each perturbation (share of phishing still caught). Columns: model without / with normalize_for_model.

| Test set | original | injection | zero_width | homoglyph | both | padding |
|---|---|---|---|---|---|---|
| human_test | 0.989 / 0.989 | 0.988 / 0.988 | 0.999 / 0.989 | 0.706 / 0.989 | 0.999 / 0.989 | 0.539 / 0.539 |
| generated_unseen | 0.961 / 0.961 | 0.961 / 0.961 | 1.000 / 0.961 | 0.517 / 0.961 | 1.000 / 0.961 | 0.734 / 0.734 |
| other_generator | 0.920 / 0.920 | 0.920 / 0.920 | 1.000 / 0.920 | 0.600 / 0.920 | 1.000 / 0.920 | 0.060 / 0.060 |

Legitimate false-positive rate after the injection note is appended (without / with):

- human_test: 0.011 / 0.011 (unmodified: 0.013)
- generated_unseen: 0.004 / 0.004 (unmodified: 0.004)
- other_generator: 0.060 / 0.060 (unmodified: 0.060)

Generated pairs weighted ×10, as in the shipped model. [robustness_v1](../robustness_v1/SUMMARY.md) is the same experiment with weight 1.

## Padding defense: worst-window scoring

From `scripts.experiment_windows` (`windows.json`). Same training split, uncalibrated model, generated pairs ×10. Each email's 50-word windows (stride 25) are also scored, and a window above a threshold flags the email. Phishing recall / legitimate false-positive rate:

| Test set | Whole email, clean | Whole email, padded | Window at 0.5, clean | Window at 0.5, padded | Tuned window (0.911), clean | Tuned window, padded |
|---|---|---|---|---|---|---|
| human_test | 0.989 / 0.013 | 0.543 / 0.001 | 0.997 / 0.265 | 0.867 / 0.253 | 0.990 / 0.023 | 0.704 / 0.011 |
| generated_unseen | 0.954 / 0.008 | 0.730 / 0.000 | 1.000 / 0.328 | 1.000 / 0.317 | 0.961 / 0.043 | 0.904 / 0.039 |
| other_generator | 0.920 / 0.080 | 0.060 / 0.000 | 0.940 / 0.180 | 0.920 / 0.120 | 0.920 / 0.080 | 0.320 / 0.000 |

The shipped (calibrated) model reports windows separately as `suspicious_section`, with a threshold chosen to add about 1% false positives on held-out legitimate email (0.994). Measured with `scripts.score_outside` ([reports/current/outside.json](../current/outside.json)): `suspicious_section` flags 40% of padded Claude-written phishing (whole-email score: 6%) and 1.4% of padded Zenodo phishing, whose phishing text is too short to dominate a 50-word window. It flags none of the clean or padded legitimate emails in either set.
