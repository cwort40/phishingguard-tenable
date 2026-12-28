# Dataset decisions

This project predicts a **source-defined suspicious-email label**, not a verified universal phishing label. Historic corpora include generic spam and fraud. `original_label` is preserved; `label=1` maps the source's spam/phishing/fraud annotation to the positive class. A source lacking fine-grained annotations cannot support phishing-only performance claims. Sender and URL metadata are not silently inferred or fetched.

## Training sources (this fork)

The default training data is the six source files from Champa et al.'s [Zenodo record 8339691](https://zenodo.org/records/8339691) (CC BY 4.0), plus email pairs this project generated (see [GENERATED_DATA.md](GENERATED_DATA.md)) and a fixed sample of Sinabis LLM-written business email (CC BY 4.0, below). All allow commercial use. The combined file `phishing_email.csv` is still not used for training: its text was pre-cleaned and has sender and date merged in.

**The Kaggle corpus is a re-upload of the Zenodo files.** Comparing the SHA-256 of each file downloaded from both publishers on 2026-12-17:

| File | Zenodo bytes | Kaggle bytes | Result |
|---|---|---|---|
| CEAS_08.csv | 67,902,056 | 67,902,056 | identical |
| Nazario.csv | 7,811,841 | 7,811,841 | identical |
| Nigerian_Fraud.csv | 9,192,393 | 9,192,393 | identical |
| SpamAssasin.csv | 14,879,195 | 14,879,195 | identical |
| Enron.csv | 44,837,129 | 45,557,673 | same 29,767 rows and labels; every body identical after normalizing line endings (Kaggle uses `\r\n`) |
| Ling.csv | 9,337,509 | 9,342,985 | same 2,859 rows and labels; identical after normalizing line endings |

The Zenodo record (published 2023-09-13) predates the Kaggle dataset's paper (May 2024), and both share the misspelled file name `SpamAssasin.csv`. The fork therefore uses the Zenodo original, which is licensed CC BY 4.0 rather than CC BY-SA 4.0. Hashes for every downloaded file are written to `data/MANIFEST.json`.

**Research-only sources.** Greco et al.'s LLM emails (CC BY-NC-SA 4.0) and the Kaggle re-upload are fetched only as optional research data. `phishingguard-train --research` reproduces the original CS 410 recipe with them and marks the model as not cleared for commercial use. Greco's internal numeric labels describe human/generated origin; `scripts/prep_llm_dataset.py` derives legitimate/phishing labels from the filename.

**Subhajournal was dropped.** The original project's 120-character prefix comparison found roughly 90% overlap with the training corpus, so it never worked as an independent test, and its LGPL 3.0 label is an odd fit for data.

## New candidates

| Candidate | Provenance / labels / fields | License and decision |
|---|---|---|
| [Phishing validation emails v3](https://zenodo.org/records/23954793), Miltchev, Rangelov, Genchev | 2,000 English email-body texts, 1,000 per class; 95% generated from 52 templates and 100 real email/SMS examples. Includes record/template metadata. | CC BY 4.0, verified through the version-pinned publisher API. **Accepted for external stress testing only**, excluded from training, calibration and model selection. Not 2,000 independently authored real-world emails. |
| [SpaPhish v5](https://data.mendeley.com/datasets/hz2d6gz7pc/5), Bustio-Martinez and coauthors | Publisher describes 1,395 Spanish emails, 664 legitimate / 731 phishing, subject/body and 47 fields; anonymized inbox communications, expert annotations. | Publisher states CC BY 4.0. **Suitable for a separate out-of-language evaluation**, not English training. Download APIs returned HTTP 401/502 during this run, so no measurements or measured overlap are claimed. Manual version-5 CSV download is supported; retain source metadata. |
| [Cross-model LLM phishing](https://doi.org/10.5281/zenodo.20250116), Gutierrez, Villegas-Ch, Govea (2026) | 4,986 phishing emails (subject and body) written by GPT-4.1 (1,665), DeepSeek 3.2 (1,665) and LLaMA 3.3 70B (1,656) across five themes: parcel delivery, banking, tax, HR and IT support. Phishing only. | Data CC BY 4.0, verified through the publisher API; pinned by SHA-256. **Accepted as an outside test set** (recall per generator), not for training: with no legitimate counterpart, training on it would teach "written by these models" as a phishing signal. Its responsible-use statement allows training and evaluating detectors. |
| [Sinabis Oil synthetic emails](https://huggingface.co/datasets/sinabis-group/sinabis-1m-synthetic-emails), Sinabis GmbH (2026) | 1.25 million business emails of one fictional energy company, 681,442 in English, written by Qwen 3.6 and DeepSeek V4 Flash; no phishing. Parquet shards with the email's own text and metadata. | CC BY 4.0, commercial use explicitly allowed. **Accepted for training and testing**: 5,397 English emails from rows 0–99,999 train and 2,739 from rows 600,000–699,999 (disjoint business cases) test, read through the dataset viewer API and pinned by SHA-256. One company's internal mail, so it adds polished LLM business tone, not sender variety. |
| [Phishing and Legitimate Emails Dataset for ML 2026](https://www.kaggle.com/datasets/kuladeep19/phishing-and-legitimate-emails-dataset) (kuladeep19); [NEST-Phish](https://www.kaggle.com/datasets/emilywinokur/synthetic-email-corpus) | LLM-generated, keyword-driven 10,000 emails; 146 enterprise emails with human-response data. | Both CC BY-SA 4.0 (share-alike). **Not used for training**, the same policy as the CC BY-SA Kaggle re-upload; usable as test sets. |
| [TREC 2005–2007](https://trec.nist.gov/data/spam.html), NIST / Waterloo | Historical spam/ham labels; not phishing labels. TREC 2005 uses Enron legitimate messages, already represented here. | **Excluded**: source overlap and task mismatch; NIST says 2006/2007 are no longer distributed due to PII concerns. No third-party mirror used to bypass withdrawal. |

No additional English human-email training source with a commercial-use license passed these checks. Of the LLM-era datasets checked (December 2026), PhishFuzzer and phishing_pot are CC BY-NC 4.0, Greco is CC BY-NC-SA 4.0, kuladeep19 and NEST-Phish are CC BY-SA 4.0, and E-PhishLLM's data license was not confirmed; the cross-model set is CC BY 4.0 but phishing-only. That is why this fork generates its own matched pairs. Adding more rows would not by itself improve the research design. The accepted new data adds a distinct evaluation setting instead.

## Loading and provenance

`load_emails` accepts comma- or semicolon-separated CSVs, recognizes common text/subject/body/label columns, rejects explicit nonexistent column names, and preserves subject, body, original label, source, source row index, language when provided, and a full normalized-content SHA-256 fingerprint. Unknown language remains unknown; the known SpaPhish directory is marked Spanish. Raw source record identifiers are retained as CSV row indices when no standardized identifier is supplied; they are not invented message IDs.

Cleaning records invalid labels, unusable rows, normalized duplicates and conflicting-label groups. Conflicting groups are excluded before retaining one representative. `sources` records cross-file membership. Normalization uses Unicode NFKC, case folding and alphanumerics; it can merge punctuation-only differences and is a heuristic, not semantic identity. Source files remain unchanged.

Splitting groups equivalent normalized content before stratifying and fits vectorizers on fitting data only. Body-only matching additionally flags subject-layout differences for external evaluation. A separate 120-character prefix audit investigates truncated near-duplicates; URL/address/number masking investigates template-like repetitions. These are diagnostics, not exhaustive semantic near-duplicate clustering. Related campaigns/templates can still cross partitions: random-split scores may remain optimistic.

Zenodo template IDs are preserved in the downloaded companion file. No templates from that dataset enter fitting, so evaluation is disjoint from its templates by construction. Template-level scores and real/generated slices can be generated with `scripts.report_reliable`. Correlated template examples should not be interpreted as independent trials or used to compute naive confidence intervals.

SpaPhish CSVs are semicolon-separated. Save the official CSV under `data/spaphish/`, then use `--external 'spaphish=data/spaphish/Spaphish dataset - DiB.csv'`. The text model ignores persuasion annotations and technical columns so target-related annotations cannot leak into its features.

Raw datasets and serialized model files stay excluded from Git. Reports contain aggregate errors and hashed record identifiers rather than newly copied private email excerpts. Historical excerpts were removed from tracked reports in this fork; they remain only in git history (see NOTICE).
