# Model evaluation: fit, generalization and shortcuts

Run on 2026-12-21 with `scripts/evaluate_fit.py`. Raw numbers are in [reports/evaluation_v1](../reports/evaluation_v1/). Everything uses the default recipe at the time (word TF-IDF 1–2 grams, 50,000 features, logistic regression with C = 1, balanced class weights, every email weighted equally) and the commercial training data: six human corpora plus 999 generated pairs.

**Update, 2026-12-22:** recommendation 1 is now the default. Each generated email counts ×10 in training; see [After the change](#after-the-change) for the shipped model's numbers.

## Verdict

- **No overfitting on human email.** Training accuracy is 99.2% against 98.8% on held-out email. Across 10 cross-validation folds the gap stays at about half a point, and fold-to-fold spread is about 0.1 point.
- **No underfitting on human email either.** Weaker models (strong regularization, small vocabularies) lose accuracy on both training and test data; the default sits where test accuracy levels off. More human email barely helps now: the last 30% of it adds 0.08 points.
- **On LLM-era email the model is short of data, not overfit.** Accuracy on generated scenarios it never trained on rises steadily with every generated pair added, with no plateau yet, and human email drowns the pairs out (they're 3% of training rows). Weighting the pairs ×10 lifts unseen-scenario accuracy by 2.8 to 5.4 points on three different splits, while human-email accuracy drops by at most 0.08 points.
- **It learned intent, not shortcuts.** Shuffled labels give chance-level results, length alone predicts nothing on the generated data, and swapping domains, years and organization names barely moves the scores. In 99.6% of unseen pairs, and all 50 pairs written by a different model, the phishing email scores higher than its legitimate twin.
- **Real weaknesses:** gift-card and urgent-transfer requests (82% recall when that tactic is left out of training), attachment lures (87%), and the outside Zenodo dataset's short legitimate emails (18% false positives).

## How each question was tested

| Question | Test | Result |
|---|---|---|
| Does it memorize its training data? | Train vs held-out scores on every test set | Gap of 0.4 points on human email |
| Is that stable or a lucky split? | 5-fold cross-validation, two seeds; duplicate emails and the two halves of a pair never straddle folds | Held-out 98.69% ± 0.12; train 99.17% ± 0.04 |
| Would more data help? | Learning curve, 2% to 100% of human email | Human: 95.8% → 98.8%, leveling off |
| Is the model too simple or too flexible? | Regularization sweep (C = 0.01 to 100), vocabulary 2k to 200k, n-grams 1 to 3 | Default is near the best held-out point |
| Is the pipeline leaking labels? | Train on shuffled labels | Held-out AUC 0.51 to 0.58 (chance) |
| Is it using cheap shortcuts? | Length-only model; swap `.example` → `.com`, remove years, rename organizations and recipients | Length AUC 0.49 on generated data; at most 4% of verdicts flip |
| Did it learn intent or topic? | Within-pair ranking on matched pairs | Phishing twin scores higher in 99.6% to 100% of pairs |
| Does it generalize to new kinds of email? | Leave out whole scenario-category groups (6 folds) and whole phishing tactics (8 folds) | 90% to 98% accuracy; AUC 0.96 to 0.999 |
| How much generated data is enough? | 0, 60, 125, 250, 500, 592 training pairs | Still rising at 592 |
| Are the generated pairs underweighted? | Weight ×1, ×3, ×10, ×30, then ×1 vs ×10 replicated on two new splits | ×10 helps on all three splits |
| Are the probabilities trustworthy? | Reliability curves and expected calibration error (ECE) | Shipped model: ECE 0.003 on its test split, 0.10 on Zenodo |
| How sure are these numbers? | 1,000-sample bootstrap 95% intervals | See below |

![Accuracy on training data vs held-out data](../reports/evaluation_v1/fit_curves.png)

The dashed line is accuracy on the training data itself; the colored lines are held-out sets. A model that overfits shows a dashed line far above the rest; one that underfits shows all lines low together.

## Results

### Train vs held-out (default recipe, seed 42)

| Set | Emails | Accuracy | Recall | False positives | AUC | 95% interval for accuracy |
|---|---|---|---|---|---|---|
| Training data itself | 66,257 | 99.2% | 99.2% | 0.8% | 0.9995 | |
| Human email, held out | 16,269 | 98.8% | 98.8% | 1.1% | 0.9994 | 98.7% to 99.0% |
| Generated, seen scenario categories | 296 | 96.3% | 95.3% | 2.7% | 0.996 | 93.9% to 98.3% |
| Generated, unseen scenario categories | 518 | 94.2% | 89.2% | 0.8% | 0.993 | 92.1% to 96.1% |
| Written by another model (Claude) | 100 | 92.0% | 92.0% | 8.0% | 0.956 | 86% to 97% |
| Zenodo v3 (outside dataset) | 2,000 | 90.8% | 99.2% | 17.6% | 0.979 | 89.5% to 92.0% |

Performance falls as the test data moves further from the training data. That is distribution shift, not overfitting: the model fits the training data and its own distribution equally well, and the drop shows up only on email that looks different.

### Cross-validation (10 folds)

| Metric | Training folds | Held-out folds | Held-out, generated rows only |
|---|---|---|---|
| Accuracy | 99.17% ± 0.04 | 98.69% ± 0.12 | 96.2% ± 1.3 |
| False positives | 0.83% ± 0.02 | 1.34% ± 0.17 | 2.4% ± 1.5 |
| AUC | 0.9996 | 0.9990 ± 0.0002 | 0.992 ± 0.005 |

### Model complexity

| Setting | Training accuracy | Human held-out | Generated unseen | Another model |
|---|---|---|---|---|
| C = 0.01 (strong regularization) | 95.7% | 96.1% | 86.7% | 80% |
| C = 0.1 | 97.8% | 97.9% | 90.9% | 86% |
| **C = 1 (default)** | 99.2% | 98.8% | 94.2% | 92% |
| C = 10 | 99.9% | 99.2% | 95.6% | 91% |
| C = 100 | 98.9% | 98.8% | 89.8% | 90% |
| 2,000 features | 98.0% | 97.9% | 90.9% | 86% |
| 200,000 features | 99.3% | 98.9% | 94.4% | 90% |
| Unigrams only | 99.1% | 98.9% | 91.3% | 89% |
| 1–3 grams | 99.2% | 98.9% | 94.0% | 90% |

Low C underfits: training and test scores are low together. C = 10 starts to memorize (99.9% on training data) for a small held-out gain that doesn't reach the other model's emails; C = 100 didn't converge cleanly. Word pairs matter for generated email (unigrams lose 3 points), while three-word phrases and bigger vocabularies add nothing but fitting time.

### Shortcut tests

| Change to the email | Generated unseen: verdicts flipped | Another model: verdicts flipped |
|---|---|---|
| `.example` domains rewritten as `.com` | 2.5% | 4% |
| Years removed | 0.4% | 0% |
| Organization and recipient names swapped | 1.2% | n/a |
| All three | 1.2% | n/a |

A length-only model scores AUC 0.49 to 0.60 on the generated and Claude sets (chance) and 0.68 on human email, so length isn't something the main model can lean on for LLM-written email. The `.example` sensitivity is small but real: every generated training email uses those domains.

### Leaving whole groups out of training

| Held out | Pairs | Accuracy | Recall | False positives |
|---|---|---|---|---|
| Payroll, shared documents, tuition notices, HR announcements | 170 | 92.3% | 91.2% | 6.5% |
| Expense reports, MFA alerts, insurance claims, invoices | 164 | 97.3% | 99.4% | 4.9% |
| Subscriptions, password expiry, medical appointments, recruiting | 164 | 94.5% | 97.6% | 8.5% |
| Vendor onboarding, rent, charity receipts, IT helpdesk | 176 | 94.0% | 92.0% | 4.0% |
| Deliveries, bank payments, utility bills, conferences | 158 | 95.9% | 98.7% | 7.0% |
| Meeting invites, online orders, benefits enrollment, travel | 167 | 91.6% | 84.4% | 1.2% |
| Tactic: QR code | 143 | 97.9% | 97.9% | 2.1% |
| Tactic: callback number | 119 | 95.4% | 95.8% | 5.0% |
| Tactic: changed payment details | 102 | 97.6% | 95.1% | 0.0% |
| Tactic: fake sign-in link | 138 | 94.6% | 91.3% | 2.2% |
| Tactic: gift cards or urgent transfer | 122 | 90.2% | 82.0% | 1.6% |
| Tactic: reply with personal details | 117 | 97.4% | 96.6% | 1.7% |
| Tactic: fake app consent or MFA prompt | 124 | 95.6% | 93.5% | 2.4% |
| Tactic: attachment lure | 134 | 91.8% | 87.3% | 3.7% |

Each category group holds the four categories named. Gift-card requests are the hardest: they're short, carry no link and read like a normal note from a manager.

### Weighting the generated pairs

| Weight | Human held-out (acc / FP) | Generated unseen (acc / recall) | Another model | Zenodo FP |
|---|---|---|---|---|
| ×1 (old default) | 98.84% / 1.15% | 94.2% / 89.2% | 92% | 17.6% |
| ×3 | 98.82% / 1.25% | 96.5% / 93.4% | 92% | 19.5% |
| ×10 (new default) | 98.81% / 1.28% | 97.9% / 96.1% | 93% | 19.3% |
| ×30 | 98.75% / 1.34% | 98.1% / 96.9% | 94% | 18.2% |

Replicated on two more splits with different unseen categories (seed 7 and seed 123): ×10 raised unseen-scenario accuracy from 91.4% to 96.9% and from 95.4% to 98.3%. Human-email accuracy went from 98.82% to 98.75% and from 98.80% to 98.72%, and human false positives rose from 1.45% to 1.58% and from 1.22% to 1.44%. The other model's emails stayed at 92% on both, so that improvement isn't confirmed.

### Calibration

![Calibration of the shipped model](../reports/evaluation_v1/calibration.png)

The shipped model is well calibrated on email like its training data (ECE 0.003). On Zenodo it's overconfident: emails it scores 0.6 to 0.9 are phishing only 28% to 49% of the time, which is where its false positives come from. The Claude-written line is jagged because each middle bin holds only a handful of its 100 emails.

## Recommendations

1. **Weight the generated pairs ×10 in the default training.** It replicated on three splits, costs 0.13 to 0.22 points of extra human false positives, and fixes the main weakness this evaluation found. *Done; see below.*
2. **Generate more pairs, aimed at the weak spots:** gift-card and urgent-transfer requests, attachment lures, and meeting and order notices. Accuracy was still rising at 592 training pairs.
3. **Add a second generator family to the training pairs,** so the model doesn't settle on Qwen's style; the other model's emails are where gains are least certain.
4. **Keep C = 1.** C = 10 scored slightly higher on these test sets, but it memorizes more and the gain didn't reach the other model's emails. Choosing it would mean picking a setting by looking at the test data.
5. **Recalibrate per deployment.** The false-positive profiles hold on email like the training data; on unfamiliar email (Zenodo) they flag more legitimate mail than their targets.

## After the change

The shipped model retrained with the generated pairs ×10, on the same split as before ([reports/current](../reports/current/)):

| Test set | Old shipped model (×1) | New shipped model (×10) |
|---|---|---|
| Held-out test split, 16,668 emails (acc / FP / recall) | 98.6% / 1.47% / 98.7% | 98.6% / 1.44% / 98.6% |
| Generated pairs in that split, 402 emails | 96.8% / 2.6% / 96.1% | 99.0% / 0.0% / 98.1% |
| Claude-written, 100 emails | 91% / 10% / 92% | 93% / 4% / 90% |
| Zenodo v3, 2,000 emails | 90.1% / 18.7% / 98.8% | 89.6% / 19.8% / 99.0% |

These use the calibrated model at the `balanced` threshold. Human email is unchanged within noise, the generated and Claude-written emails improve, and Zenodo gets 1.1 points more false positives. Retrained on the experiment's split (uncalibrated, [reports/commercial_v2](../reports/commercial_v2/SUMMARY.md)), weighting raised accuracy on unseen generated scenarios from 94.2% to 97.9% and padded-phishing recall there from 35.9% to 73.4% ([robustness_v2](../reports/robustness_v2/SUMMARY.md)). Claude-written phishing is still caught only 6% of the time once padded.

## Caveats

- Most parts use one split (seed 42); cross-validation and the weighting replication use others.
- The Claude-written set has 100 emails, so its rates move in steps of 1 to 2 points and carry wide intervals.
- All generated training data comes from one model, so "unseen scenarios" are new topics in a familiar style.
- Positive labels in the human corpora include spam and fraud, not only phishing.

## Reproduce

```bash
uv sync --extra reports
uv run python -m scripts.evaluate_fit --part main      # also: learning, complexity, cv, ablation, groups, weighting
uv run python -m scripts.evaluate_fit --part summary   # charts
```

Each part takes 3 to 10 minutes on two CPU cores.
