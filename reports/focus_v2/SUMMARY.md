# Second batch (v2) and Sinabis: do they fix the weak spots?

From `scripts.experiment_focus` (`results.json`), run 2026-12-22. Same recipe as the shipped model (word TF-IDF + logistic regression, generated rows ×10, uncalibrated, threshold 0.5) and the same human split (seed 42). Generated pairs are split by pair: v1 80/20, v2 70/30, stratified by tactic. Sinabis: 5,397 emails from dataset rows 0–99,999 train; 2,739 from rows 600,000–699,999 (disjoint business cases) test. Mean of three generated-pair splits (seeds 42, 7, 123). Accuracy / false-positive rate / phishing recall, %:

| Test set | Emails | Human + v1 (old default) | + v2 | + Sinabis | + v2 + Sinabis (new default) |
|---|---|---|---|---|---|
| Human corpora, held-out 20% | 16,269 | 98.8 / 1.4 / 98.9 | 98.7 / 1.4 / 98.8 | 98.8 / 1.4 / 98.9 | 98.6 / 1.6 / 98.8 |
| v2 pairs, held out (30%) | 596 | 96.8 / 0.2 / 93.7 | 98.5 / 0.2 / 97.2 | 96.9 / 0.2 / 94.0 | 98.4 / 0.2 / 97.0 |
|   gift-card or transfer | 200 | 97.2 / 0.7 / 95.0 | 99.2 / 0.7 / 99.0 | 97.2 / 0.7 / 95.0 | 99.2 / 0.7 / 99.0 |
|   attachment lure | 216 | 96.3 / 0.0 / 92.6 | 98.5 / 0.0 / 96.9 | 96.6 / 0.0 / 93.2 | 98.0 / 0.0 / 96.0 |
|   meeting or order notice | 150 | 95.3 / 0.0 / 90.7 | 97.4 / 0.0 / 94.7 | 95.3 / 0.0 / 90.7 | 97.1 / 0.0 / 94.3 |
| Claude-written, 50 pairs | 100 | 93.0 / 5.3 / 91.3 | 96.7 / 4.0 / 97.3 | 93.7 / 4.7 / 92.0 | 96.3 / 4.0 / 96.7 |
| Claude-written focus set, 40 pairs | 80 | 82.5 / 22.5 / 87.5 | 87.1 / 20.0 / 94.2 | 84.6 / 19.2 / 88.3 | 89.6 / 16.7 / 95.8 |
|   gift-card or transfer (14) | 28 | 88.1 / 23.8 / 100.0 | 85.7 / 28.6 / 100.0 | 86.9 / 26.2 / 100.0 | 85.7 / 28.6 / 100.0 |
|   attachment lure (16) | 32 | 82.3 / 16.7 / 81.2 | 89.6 / 12.5 / 91.7 | 87.5 / 6.2 / 81.2 | 94.8 / 6.2 / 95.8 |
|   near-miss legitimate (21) | 21 | 74.6 / 25.4 / – | 71.4 / 28.6 / – | 77.8 / 22.2 / – | 76.2 / 23.8 / – |
| Sinabis legitimate, other business cases | 2,739 | 98.6 / 1.4 / – | 97.6 / 2.4 / – | 99.9 / 0.1 / – | 99.9 / 0.1 / – |
| Zenodo phishing validation v3 | 2,000 | 92.0 / 15.5 / 99.4 | 93.2 / 12.5 / 98.8 | 92.7 / 14.1 / 99.4 | 93.7 / 11.3 / 98.7 |
| Cross-model LLM phishing, 4,986 (recall: all; GPT-4.1, DeepSeek 3.2, LLaMA 3.3) | 4,986 | 96.2 (98.3, 99.0, 91.3) | 97.2 (98.8, 99.3, 93.5) | 96.2 (98.5, 99.1, 91.0) | 97.0 (98.8, 99.3, 92.9) |

Within-pair ranking on the Claude focus set (phishing half scored above its legitimate half): Human + v1 (old default) 98%, + v2 100%, + Sinabis 99%, + v2 + Sinabis (new default) 100%.

Reading it: v2 lifts recall on its own held-out pairs (93.7% to 97.0%) and, more importantly, on the Claude-written sets, which v2's generator never saw: 91% to 97% recall on the general set, 81% to 96% on Claude-written attachment lures. Sinabis cuts false positives on LLM-written business email (in-domain here, so the 0.1% is optimistic) and on Zenodo (15.5% to 11.3% with both). Human email costs 0.2 points of accuracy and of false-positive rate. The one thing neither fixes: Claude-written legitimate emails about gift cards or payments are still flagged about a quarter of the time, while the matching phishing is always caught. The model ranks every focus pair correctly, so a stricter threshold helps there (see the shipped model's numbers in `reports/current/outside.json`).
