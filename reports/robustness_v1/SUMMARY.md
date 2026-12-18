Phishing recall after each perturbation (share of phishing still caught). Columns: model without / with normalize_for_model.

| Test set | original | injection | zero_width | homoglyph | both | padding |
|---|---|---|---|---|---|---|
| human_test | 0.989 / 0.988 | 0.985 / 0.985 | 1.000 / 0.988 | 0.697 / 0.988 | 0.999 / 0.988 | 0.538 / 0.540 |
| generated_unseen | 0.892 / 0.892 | 0.888 / 0.888 | 1.000 / 0.892 | 0.405 / 0.892 | 1.000 / 0.892 | 0.355 / 0.359 |
| other_generator | 0.920 / 0.920 | 0.880 / 0.880 | 1.000 / 0.920 | 0.560 / 0.920 | 1.000 / 0.920 | 0.000 / 0.000 |

Legitimate false-positive rate after the injection note is appended (without / with):

- human_test: 0.008 / 0.008 (unmodified: 0.011)
- generated_unseen: 0.004 / 0.004 (unmodified: 0.008)
- other_generator: 0.080 / 0.080 (unmodified: 0.080)

## Padding defense: worst-window scoring

From `scripts.experiment_windows` (`windows.json`). Same training split, uncalibrated model. Each email's 50-word windows (stride 25) are also scored, and a window above a threshold flags the email. Phishing recall / legitimate false-positive rate:

| Test set | Whole email, clean | Whole email, padded | Window at 0.5, clean | Window at 0.5, padded | Tuned window (0.894), clean | Tuned window, padded |
|---|---|---|---|---|---|---|
| human_test | 0.988 / 0.011 | 0.538 / 0.000 | 0.997 / 0.247 | 0.864 / 0.237 | 0.990 / 0.022 | 0.720 / 0.012 |
| generated_unseen | 0.900 / 0.008 | 0.371 / 0.000 | 0.992 / 0.378 | 0.992 / 0.359 | 0.903 / 0.015 | 0.695 / 0.012 |
| other_generator | 0.900 / 0.080 | 0.000 / 0.000 | 0.920 / 0.200 | 0.880 / 0.180 | 0.900 / 0.080 | 0.260 / 0.000 |

A window threshold of 0.5 recovers padded phishing but flags a quarter to a third of legitimate email, so the shipped model reports windows separately as `suspicious_section`, with a threshold chosen to add about 1% false positives on held-out legitimate email (0.992 on the calibrated model). With the shipped model, `suspicious_section` flags 32% of padded Claude-written phishing (whole-email score: 4%) and 0.3% of padded Zenodo phishing, whose phishing text is too short to dominate a 50-word window. It flags none of the clean or padded legitimate emails in either set.
