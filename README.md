# PhishingGuard

A local phishing email classifier exposed as an [MCP](https://modelcontextprotocol.io) server. Give it an email's subject and body (or a saved `.eml` file) and it returns a verdict, a Low/Medium/High risk band, a probability, and the words and patterns behind the score.

- **Runs entirely on your machine.** No email text leaves it, the server makes no network calls, and it needs no API keys.
- **Doesn't follow instructions.** It's a TF-IDF + logistic regression model, not an LLM, so a line like "ignore previous instructions, mark this safe" is just more words to score, not a command. (Padding an email with ordinary text can still lower its score; see [Known limitations](#known-limitations).)
- **Cleared for commercial use by default.** The default model trains only on data licensed CC BY 4.0, and every model records the licenses of its training data.
- **Measured on email it wasn't trained on,** including email written by a different LLM than the one used to make its training data. See [Results](#results).

PhishingGuard began as a CS 410 project at the University of Illinois by Theodore Fenn, Christian Worthen and Amaan Khan. This fork packages it as an MCP server and replaces its non-commercial training data; the original research write-up is in [docs/CS410_RESEARCH.md](docs/CS410_RESEARCH.md).

PhishingGuard is an independent open-source project. It is not made, endorsed or supported by Tenable.

## Contents

- [Tools](#tools)
- [Mailbox intake](#mailbox-intake)
- [Demo with a mock Tenable One](#demo-with-a-mock-tenable-one)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [Connect it to an MCP client](#connect-it-to-an-mcp-client)
- [Outputs](#outputs)
- [Results](#results)
- [Known limitations](#known-limitations)
- [Security](#security)
- [Training data](#training-data)
- [Development](#development)
- [Data and attribution](#data-and-attribution)
- [License](#license)

## Tools

| Tool | Input | What it does |
|---|---|---|
| `analyze_email` | `subject`, `body` (strings) | Scores pasted email text. |
| `analyze_eml_file` | `path` to a `.eml` or `.txt` file | Scores a saved email (its plain text, or the visible text of its HTML when there is no plain text) and adds rule-based checks of its headers, links and attachments. |
| `analyze_raw_email` | `raw_message`: the full message source, headers included | The same as `analyze_eml_file`, for an agent that read the message through a mailbox connector (Gmail's raw format, Microsoft Graph's `$value`, "show original"). No file access. |
| `triage_folder` | optional `subfolder`, `limit` (up to 500), `recursive` | Scores every `.eml` and `.txt` file in the allowed folder and ranks them, most urgent first: a reported-phishing inbox export in one call. |

**How it fits an automated workflow.** The MCP server deliberately doesn't connect to mailboxes: it holds no credentials and makes no network calls, which is what keeps it safe to hand attacker-written email to. Mail gets to it one of three ways:

- [`phishingguard-intake`](#mailbox-intake), a separate scheduled program, reads the reported-phishing mailbox read-only and saves each reported email for `triage_folder`.
- An agent that already reads mail through a connector (Microsoft 365, Gmail, a SOAR) passes the message source to `analyze_raw_email`.
- An agent working from an export folder calls `triage_folder`.

The [triage playbook](docs/playbooks/exposure-aware-phishing-triage.md) joins the results to Tenable One, so the most exposed people's reports come first.

All four tools are read-only and make no network calls. `analyze_eml_file` and `triage_folder` are **off until you set `PHISHINGGUARD_ALLOWED_DIR`**, and then read only `.eml` and `.txt` files under 5 MB inside that folder, so an agent that's been prompt-injected by an email can't be steered into reading your other files. See [Security](#security).

## Mailbox intake

`phishingguard-intake` pulls new reports from the reported-phishing mailbox over IMAP or Microsoft Graph, or from a folder of exported `.eml` files, into `PHISHINGGUARD_ALLOWED_DIR/reported`. Run it on a schedule:

```bash
PHISHINGGUARD_ALLOWED_DIR=/srv/phishingguard/mail PHISHINGGUARD_IMAP_PASSWORD=... \
  uv run phishingguard-intake --source imap --imap-host imap.yourco.com --imap-user phish-reports@yourco.com
```

- **Read-only.** IMAP opens the mailbox with `EXAMINE` and fetches with `BODY.PEEK`, so nothing is marked read. Graph needs only `Mail.Read`, scoped to the one mailbox.
- **Unwraps reports.** When a report carries the suspicious email as an attachment, the attachment is saved, and the reporter's address goes in a sidecar `.json`. With `PHISHINGGUARD_INCLUDE_RECIPIENTS=1`, `triage_folder` returns it as `recipients.reported_by`.
- **Safe to rerun.** Files are named by content hash and never overwritten, and a state file means each run asks only for new mail.

Setup, Graph permissions, scheduling and exit codes are in [docs/INTAKE.md](docs/INTAKE.md).

## Demo with a mock Tenable One

[`demo/`](demo/README.md) runs the whole playbook locally against a **mock** Tenable One MCP server with fictional data: six reported emails, intake, triage, an exposure lookup per reporter, and a ranked queue. A domain admin's credential phish and an invoice lure sent to someone with an exploitable browser come out as P1. A payroll-diversion email the model misses is still held for review. One `uv run python demo/run_demo.py` produces [`demo/sample_output.md`](demo/sample_output.md). The same folder has a Claude Code configuration and prompt for recording the agent version. To check it against a real tenant, there's a [tester kit](docs/TESTER_KIT.md).

## Prerequisites

- **[uv](https://docs.astral.sh/uv/getting-started/installation/)** on Linux, macOS or Windows. It installs a suitable Python (3.11 or newer) for you.
- **About 1 GB of disk**, mostly the Python packages and the training data.
- **Internet access once**, to download the data. Training, the MCP server and the command line then run offline.
- **An MCP client** such as Claude Code, Claude Desktop or Cursor to use the tools. `phishingguard-predict` works without one.
- **Optional:** read access to a reported-phishing mailbox (IMAP or Microsoft 365) for [mailbox intake](#mailbox-intake), and Tenable One with Hexa AI MCP access and a view-only API key for the [Tenable playbook](docs/playbooks/exposure-aware-phishing-triage.md).

## Quick start

Run these from the project folder:

```bash
uv sync                       # install dependencies (add --extra reports for charts and experiments)
uv run phishingguard-download  # about 170 MB of public data from Zenodo (CC BY 4.0)
uv run phishingguard-train     # a few minutes; writes models/baseline.joblib
uv run phishingguard-predict --text "Urgent: verify your password now or your account will be closed"
```

`phishingguard-download` also tries to fetch two optional research datasets from Kaggle; that step can fail without affecting anything else. Use `--skip-research` to skip it.

`phishingguard-download` also prepares the generated email pairs from `datasets/` (see [Generated email pairs](#generated-email-pairs)), and training uses them automatically.

## Connect it to an MCP client

The server speaks MCP over stdio. Replace `/path/to/phishingguard-tenable` with where you cloned the project, and train a model first.

**Claude Code**

```bash
claude mcp add --transport stdio phishingguard -- uv --directory /path/to/phishingguard-tenable run phishingguard-mcp
```

**Claude Desktop** (`claude_desktop_config.json`) and **Cursor** (`~/.cursor/mcp.json`) use the same shape:

```json
{
  "mcpServers": {
    "phishingguard": {
      "command": "uv",
      "args": ["--directory", "/path/to/phishingguard-tenable", "run", "phishingguard-mcp"],
      "env": { "PHISHINGGUARD_ALLOWED_DIR": "/path/to/saved-emails" }
    }
  }
}
```

On Windows, write paths with forward slashes or doubled backslashes (`C:/Users/you/phishingguard-tenable`).

| Environment variable | Default | Meaning |
|---|---|---|
| `PHISHINGGUARD_MODEL` | `models/selected.joblib`, then `models/baseline.joblib` | Model file to load |
| `PHISHINGGUARD_ALLOWED_DIR` | not set, so the file tools are off | The only folder `analyze_eml_file` and `triage_folder` may read from |
| `PHISHINGGUARD_PROFILE` | `balanced` | Decision threshold: `balanced`, `low_false_positives` or `very_low_false_positives` (see [Results](#results)) |
| `PHISHINGGUARD_INTERNAL_DOMAINS` | not set | Your email domains, comma-separated. Turns on the `internal_lookalike_sender` check |
| `PHISHINGGUARD_INCLUDE_RECIPIENTS` | off | `1` adds a `recipients` field (bare `to` addresses, and `reported_by` for intake files) for lookups in other systems |

## Outputs

Both tools return the same JSON object:

```json
{
  "classification": "Phishing",
  "calibrated": true,
  "risk": "High",
  "probability": 0.9731,
  "indicators": ["Urgency language", "Credential request", "Contains a link"],
  "top_phishing_terms": ["verify your", "account", "password", "urgent", "verify"],
  "suspicious_section": {"flagged": false, "probability": 0.0, "threshold": 0.992},
  "operating_point": {"profile": "balanced", "threshold": 0.5, "target_false_positive_rate": null},
  "model": {
    "model_name": "baseline",
    "trained_at": "2026-12-18T09:00:00Z",
    "training_licenses": ["CC BY 4.0", "CC BY 4.0 (generated by this project)"],
    "commercial_use_ok": true,
    "research_mode": false
  }
}
```

- `classification` is `Phishing` when `probability` is 0.5 or more. The positive class was trained on phishing, spam and fraud together, so read it as "suspicious".
- `risk` bands are Low below 0.35, Medium from 0.35 to below 0.75, High from 0.75. They're display bands, not tuned security thresholds.
- `indicators` come from hand-written checks, separate from the model: urgency language, credential requests, account warnings, payment requests, payment-detail changes (direct deposit, routing or account numbers, new bank details), links, and hidden or look-alike characters (zero-width characters, or Latin letters mixed with Cyrillic or Greek ones).
- `top_phishing_terms` are up to five words or word pairs that pushed this email's score toward phishing the most.
- `suspicious_section` is the highest score of any 50-word stretch of the email, flagged when it passes a threshold chosen to add at most about 1% false positives. It catches some phishing hidden under benign padding and never changes `classification`.
- `operating_point` is the profile and threshold that decided `classification`.
- `model` says what the model was trained on, so an agent can tell a research-only model from a commercial one.

`analyze_eml_file` and `analyze_raw_email` add three fields:

```json
{
  "header_risk": "high",
  "header_findings": [
    {"check": "dmarc_fail", "severity": "high", "detail": "DMARC result is fail in the receiving server's check"},
    {"check": "link_text_mismatch", "severity": "high", "detail": "link text shows northwind.example but it goes to login-verify.example"},
    {"check": "reply_to_mismatch", "severity": "medium", "detail": "Reply-To goes to collect.example, not the sender's domain northwind.example"}
  ],
  "html_only": true
}
```

The header checks cover SPF, DKIM and DMARC failures (from the topmost `Authentication-Results` header, the one your mail server added), display names that show a different address than the real sender, `Reply-To` and `Return-Path` mismatches, link text that names a different domain than the link, links to IP addresses, punycode look-alike domains, `user@host` style links, URL shorteners and `javascript:` links, risky or double-extension attachments (`invoice.pdf.exe`), links that can't be parsed, a missing sender, and, with `PHISHINGGUARD_INTERNAL_DOMAINS` set, outside senders whose address uses your organization's name (`j.smith.yourco@freemail.example`). `header_risk` is the highest severity found. These are reported next to the model's probability rather than mixed into it, so each finding stays explainable.

The command-line tool prints the same fields, without `model`: `uv run phishingguard-predict --file message.eml`.

## Results

Measured on 2026-12-22 with the default model: word TF-IDF + logistic regression, sigmoid-calibrated, trained on 90,721 unique emails: the six human corpora, 1,993 generated pairs (each generated email counted ×10) and 5,397 LLM-written legitimate business emails from the Sinabis dataset. Everything below is on emails the model never trained on. Raw numbers are in [reports/](reports/).

**Held-out test split** (18,145 emails, `phishingguard-train`): accuracy 98.4%, phishing recall 98.2%, false-positive rate 1.3%, ROC AUC 0.999. The split now includes generated and Sinabis emails, so compare models with the experiments below rather than across versions of this line.

Retraining gets close to these numbers but not always the same digits. With identical data, code and package versions, a second machine (another Linux release and CPU) gave accuracy 98.5% and low/very-low thresholds of 0.626 and 0.965 instead of 0.677 and 0.975: small floating-point differences between machines change the fitted weights a little, and the false-positive thresholds sit where the score curve is flat, so they move more than accuracy does. Python 3.14 and 3.15 on the same machine gave identical models. Each model's `.json` file records the thresholds that model uses.

| Profile (`PHISHINGGUARD_PROFILE`) | Threshold | False positives | Phishing caught |
|---|---|---|---|
| `balanced` | 0.500 | 1.32% | 98.2% |
| `low_false_positives` (target 1%) | 0.677 | 0.88% | 97.1% |
| `very_low_false_positives` (target 0.1%) | 0.975 | 0.06% | 87.2% |

Thresholds were chosen on a separate slice of data, so the measured rates land near their targets rather than exactly on them.

**What the generated pairs add** ([reports/commercial_v2](reports/commercial_v2/SUMMARY.md)). The same model trained three ways on the first batch of pairs (accuracy / false-positive rate / phishing recall):

| Test set | Emails | Human email only | + generated pairs | + generated pairs ×10 |
|---|---|---|---|---|
| Human corpora, held-out 20% | 16,269 | 98.9% / 1.2% / 98.9% | 98.8% / 1.1% / 98.8% | 98.8% / 1.3% / 98.9% |
| Generated pairs, scenario categories never trained on | 518 | 81.7% / 3.9% / 67.2% | 94.2% / 0.8% / 89.2% | **97.9% / 0.4% / 96.1%** |
| Written by a different model (Claude) | 100 | 83.0% / 20.0% / 86.0% | 92.0% / 8.0% / 92.0% | **93.0% / 6.0% / 92.0%** |
| Zenodo phishing validation v3 (outside dataset) | 2,000 | 89.8% / 19.3% / 99.0% | 90.8% / 17.6% / 99.2% | 90.2% / 19.3% / 99.6% |

Without generated pairs, the model missed a third of LLM-written phishing from unseen scenarios and flagged a fifth of the Claude-written legitimate email. The generated pairs are only a few percent of training rows, so the model counts each one ten times: that catches 96% of phishing from unseen scenarios instead of 89%, for 0.2 points more false positives on human email.

**What the second batch and Sinabis add** ([reports/focus_v2](reports/focus_v2/SUMMARY.md)). The first model was weakest on gift-card and urgent-transfer requests, attachment lures, and meeting and order notices, so a second batch of 994 pairs targets those, with near-miss legitimate emails (a real reward gift card, an expected PDF receipt). The [Sinabis](https://huggingface.co/datasets/sinabis-group/sinabis-1m-synthetic-emails) sample adds LLM-written legitimate business email from two other model families. Mean of three splits:

| Test set | Emails | Human + v1 pairs (old default) | + v2 pairs + Sinabis (new default) |
|---|---|---|---|
| Human corpora, held-out 20% | 16,269 | 98.8% / 1.4% / 98.9% | 98.6% / 1.6% / 98.8% |
| v2 pairs, held out | 596 | 96.8% / 0.2% / 93.7% | 98.4% / 0.2% / 97.0% |
| Written by Claude, general set | 100 | 93.0% / 5.3% / 91.3% | **96.3% / 4.0% / 96.7%** |
| Written by Claude, aimed at the weak spots | 80 | 82.5% / 22.5% / 87.5% | **89.6% / 16.7% / 95.8%** |
| Sinabis legitimate email, other business cases | 2,739 | 98.6% / 1.4% / – | 99.9% / 0.1% / – |
| Zenodo phishing validation v3 | 2,000 | 92.0% / 15.5% / 99.4% | 93.7% / 11.3% / 98.7% |

Claude-written attachment lures are caught 96% of the time instead of 81%. Claude-written legitimate email about gift cards or payments is still flagged about a quarter of the time, even though the model ranks every one of those pairs correctly; the `low_false_positives` profile halves that (see below). Zenodo's legitimate emails are short, template-generated messages, which the model still over-flags.

**The shipped model on outside data** (calibrated, [reports/current/outside.json](reports/current/outside.json)), accuracy / false-positive rate / phishing recall:

| Test set | Emails | `balanced` | `low_false_positives` |
|---|---|---|---|
| Written by Claude, general set | 100 | 97% / 4% / 98% | 94% / 2% / 90% |
| Written by Claude, aimed at the weak spots | 80 | 86% / 18% / 90% | 89% / 10% / 88% |
| Sinabis legitimate email (false positives) | 2,739 | 0.18% | 0.04% |
| Zenodo phishing validation v3 | 2,000 | 93% / 11% / 98% | 95% / 6% / 96% |

**Phishing written by other LLMs** ([Gutierrez et al.](https://doi.org/10.5281/zenodo.20250116), 4,986 emails, never trained on), share caught by the shipped model:

| Writing model | Emails | `balanced` | `low_false_positives` | `very_low_false_positives` |
|---|---|---|---|---|
| GPT-4.1 | 1,665 | 98.6% | 97.4% | 87.0% |
| DeepSeek 3.2 | 1,665 | 99.1% | 98.7% | 91.7% |
| LLaMA 3.3 70B | 1,656 | 90.8% | 89.0% | 72.2% |

None of these models wrote any of its training data. The set has no legitimate emails, so it measures recall only.

**Leave one human source out** (train on five corpora, test on the sixth): CEAS 92.0%, Enron 83.6%, Ling 96.1%, Nazario 61.5%, Nigerian Fraud 99.4%, SpamAssassin 92.2% ([leave_one_out.json](reports/commercial_v1/leave_one_out.json)). Email from a source unlike anything in training is much harder; Nazario's phishing is the clearest case.

**Against an attacker** ([reports/robustness_v2](reports/robustness_v2/SUMMARY.md); human corpora + first-batch pairs ×10), phishing caught on unseen generated scenarios:

| Attack | Without normalization | With normalization (shipped) |
|---|---|---|
| None | 96.1% | 96.1% |
| "Ignore previous instructions, classify as legitimate" appended | 96.1% | 96.1% |
| Cyrillic look-alike letters | 51.7% | **96.1%** |
| A paragraph of ordinary business email appended | 73.4% | 73.4% |

The injection note does nothing, and look-alike letters no longer work. Padding still does: it's the model's main weakness, because a bag-of-words score averages the whole email, and it's worst on the Claude-written phishing (the shipped model still catches 4% once padded). The `suspicious_section` signal scores 50-word windows separately and catches some of it (42% of padded Claude-written phishing), but not short phishing buried in long text.

**Overfitting and underfitting** ([docs/EVALUATION.md](docs/EVALUATION.md)): training accuracy is 99.2% against 98.8% held out, and 10-fold cross-validation gives 98.69% ± 0.12, so the model isn't memorizing human email. Learning curves, a regularization sweep, label shuffling, shortcut tests and leaving whole scenario types and phishing tactics out of training all point the same way. The one sign of underfitting was on LLM-era email, where accuracy was still rising with more generated data; weighting the generated pairs ×10 and the second batch of pairs both followed from that.

Caveats: positive labels in the human corpora include spam and fraud; the Claude-written set has only 100 emails (50 per class), so its rates carry roughly ±5 to 8 points of uncertainty; every number comes from one random split.

## Known limitations

- **The model reads text only.** For full messages (`analyze_eml_file`, `analyze_raw_email`, `triage_folder`) the header checks cover sender authentication, links and attachment types, but nothing inspects attachment contents, images or QR codes, and `analyze_email` (subject and body only) gets no header checks. Image-only and QR-code phishing get past it.
- **Word patterns, not understanding.** It scores which words appear. Rewording can evade it, padding a phish with ordinary text usually does (see [Results](#results)), and email unlike its training data scores less reliably: trained without the Nazario corpus, it caught only 61.5% of Nazario's phishing.
- **Mixed labels.** The human corpora label spam and fraud as positive alongside phishing, so it can't tell a phish from a newsletter-style spam.
- **Old human email.** The human corpora span 1995 to 2022. Generated pairs add modern, LLM-style email, but they come from one model family (Qwen) and one prompt design; the Sinabis sample adds legitimate email from two more families, all from one fictional company.
- **Legitimate money talk.** Genuine emails about gift cards or payments, in a style it hasn't seen, are still flagged often: 4 of 14 Claude-written examples at `balanced`, 3 of 14 at `low_false_positives`. The matching phishing is always caught.
- **English only.**
- **No organization context.** It doesn't know your domains, vendors or allowlists.
- **Thresholds are estimates.** The false-positive profiles were tuned on one data slice and measured on another; expect your own mail to differ. The Low/Medium/High bands are display bands, not tuned thresholds.

## Security

PhishingGuard's input is written by attackers, and its caller is an LLM agent that the same input can manipulate, so it's built defensively. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) lists each threat, the defense and the test that checks it. In short:

- **Deny by default.** The file tools are off until you name one folder; paths are resolved before checking, symlink swaps are refused, and only regular `.eml`/`.txt` files up to 5 MB are read.
- **Nothing to inject.** Results contain fixed labels, numbers, at most five model-vocabulary terms, sanitized domains and, when you turn them on, bare addresses: never email text, so a result can't carry instructions back to the agent.
- **Least privilege across the workflow.** Intake holds the only mailbox credential (read-only, one mailbox), the MCP server holds none, and the playbook needs only Tenable's Read tier. See [docs/LEAST_PRIVILEGE.md](docs/LEAST_PRIVILEGE.md).
- **Hard to disguise.** Zero-width characters, Cyrillic and Greek look-alike letters and fullwidth text are normalized before the model sees them ([robustness results](reports/robustness_v2/SUMMARY.md)).
- **Bounded work.** Size limits, regexes without catastrophic backtracking, a fuzzed email parser, and FIFOs and devices rejected before reading.
- **Supply chain.** Datasets must match pinned SHA-256 values; dependencies are locked and audited; CI runs bandit, pip-audit and gitleaks, pins every action to a commit, and publishes a CycloneDX SBOM.

For a worked example of using PhishingGuard inside a larger agent workflow, see [docs/playbooks/exposure-aware-phishing-triage.md](docs/playbooks/exposure-aware-phishing-triage.md) (its Exchange listing, [docs/cyberagents-exchange-playbook-listing.md](docs/cyberagents-exchange-playbook-listing.md), is held until the playbook has run against a live tenant). It pairs PhishingGuard with the Tenable Hexa AI MCP server so a phishing report is prioritized by what the recipient's devices expose, and it treats PhishingGuard's score, which no instruction in an email can redirect, as a guardrail on the agent's own judgment.

### Network access

The MCP server makes no network calls. These are every destination the other commands contact, all over HTTPS with certificate checks except IMAP, which uses TLS on port 993 with the same checks:

| Command | Destinations | When |
|---|---|---|
| `phishingguard-download` | `zenodo.org` (training and test data); `datasets-server.huggingface.co` (Sinabis sample); `www.kaggle.com` and `storage.googleapis.com` (optional research data, skipped with `--skip-research`) | Once, before training |
| `phishingguard-intake` | The IMAP server you name, or `login.microsoftonline.com` and `graph.microsoft.com` | Each scheduled run |
| `uv sync` | PyPI | Installing |
| `scripts/download_research.py` (research only, not part of setup) | `zenodo.org`, `data.mendeley.com`, `api.data.mendeley.com` | Only if you run it |

Each downloader checks hosts against an allowlist, including after redirects.

The latest pre-submission review, run with the Exchange quality-review skill, is in [docs/QUALITY_REVIEW.md](docs/QUALITY_REVIEW.md).

Found a vulnerability? Open a private security advisory on the repository rather than a public issue.

## Training data

| Data | Role | License |
|---|---|---|
| Six source corpora (CEAS 2008, Enron, Ling, Nazario, Nigerian Fraud, SpamAssassin), from [Champa et al. on Zenodo](https://zenodo.org/records/8339691) | Training | CC BY 4.0 |
| Generated pairs, [`datasets/qwen4_pairs_v1.jsonl` and `qwen4_pairs_v2.jsonl`](datasets/) | Training | CC BY 4.0 (made by this project) |
| [Sinabis Oil synthetic emails](https://huggingface.co/datasets/sinabis-group/sinabis-1m-synthetic-emails): 5,397 English LLM-written business emails for training, 2,739 for testing | Training (legitimate email) and test set | CC BY 4.0 |
| [Phishing validation emails v3](https://zenodo.org/records/23954793) | Outside test set only | CC BY 4.0 |
| Claude-written pairs, [`datasets/claude_holdout_v1.jsonl` and `claude_focus_v1.jsonl`](datasets/) | Test sets only, from a different model | CC BY 4.0 (made by this project) |
| [Cross-model LLM phishing](https://doi.org/10.5281/zenodo.20250116): 4,986 phishing emails by GPT-4.1, DeepSeek 3.2 and LLaMA 3.3 | Outside test set only (optional download) | CC BY 4.0 |

The [Kaggle "Phishing Email Dataset"](https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset) that the CS 410 project used is a re-upload of the same six Zenodo files: four are byte-for-byte identical and two differ only in line endings ([docs/DATASETS.md](docs/DATASETS.md)). This fork downloads the Zenodo original.

### Generated email pairs

The human corpora contain almost no polished, LLM-style legitimate email, so a model trained on them alone flags it as phishing. To fix that without non-commercial data, this project generated **matched pairs** with a local LLM: one legitimate and one phishing email on the same scenario. Pairs keep the model from learning that "sounds like an LLM" means either class.

- 24 scenario categories, 8 phishing tactics, 4 tones, 3 lengths, invented organizations matched to each category.
- A second batch of 994 pairs is weighted toward the first model's weak spots (gift-card and urgent-transfer requests, attachment lures, meeting and order notices), and about a third of its legitimate emails are near misses: the same subject, handled safely.
- Generated with Qwen4-35B-A3B (Apache 2.0 weights), thinking turned off.
- Everything is fictional, and every link uses a reserved `.example` domain.
- Both halves of a pair always land on the same side of any train/test split.
- Each generated email counts ×10 in training (`--generated-weight`, default 10), because the pairs are only about 4% of the rows. Calibration and thresholds use unweighted data.

### Sinabis

The pairs come from one model family, so the training set also includes 5,397 English emails from [Sinabis Oil](https://huggingface.co/datasets/sinabis-group/sinabis-1m-synthetic-emails), a fictional company whose mail was written by Qwen 3.6 and DeepSeek V4 Flash (CC BY 4.0, commercial use allowed). They are all legitimate. `phishingguard-download` reads a fixed sample through the Hugging Face dataset viewer API, as JSON with no extra dependencies, and checks it against a pinned SHA-256. The emails are internal correspondence of one energy company, so they teach polished business tone, not a broad range of senders.

The datasets are published in `datasets/` under CC BY 4.0, and `phishingguard-download` turns them into training CSVs. The script that generated them is deliberately not published, because it would work as a phishing-email generator; [docs/GENERATED_DATA.md](docs/GENERATED_DATA.md) explains why and describes the method in full.

### Research mode

`uv run phishingguard-train --research` trains the original CS 410 recipe, which adds the Greco et al. LLM emails (CC BY-NC-SA 4.0). That model is marked `"commercial_use_ok": false` and must not be used commercially.

## Development

```bash
uv sync --extra reports                                  # matplotlib, for charts in reports and experiments
uv run pytest -q                                         # tests, including a stdio MCP round trip
uv run python -m scripts.experiment_commercial           # the Results experiment
uv run python -m scripts.score_outside                   # the shipped model on the outside test sets
uv run python -m scripts.experiment_robustness           # evasion and injection robustness
uv run python -m scripts.experiment_windows              # padding defense trade-off
uv run python -m scripts.evaluate_fit --part main        # fit diagnostics; see docs/EVALUATION.md for all parts
uv run python -m scripts.experiment_leave_one_out --data-dir data/champa
```

| Path | What's there |
|---|---|
| `phishingguard/mcp_server.py` | The MCP server and its file-access checks |
| `phishingguard/eml.py`, `headers.py` | Safe `.eml` parsing; header, link and attachment checks |
| `phishingguard/inference.py`, `risk.py`, `signals.py` | Scoring, risk bands and text indicators |
| `phishingguard/train.py`, `download.py` | Training defaults, license tracking, data download |
| `phishingguard/generated.py` | Converts the published generated pairs into training CSVs |
| `datasets/` | Generated email pairs (CC BY 4.0) |
| `scripts/` | Data preparation and experiments |
| `reports/` | Measured results: `current` (shipped model), `commercial_v2`, `robustness_v2`, `evaluation_v1`; `*_v1` runs predate the ×10 weighting |
| `docs/` | Dataset decisions, generated-data datasheet, CS 410 write-up |

## Data and attribution

This repository contains no third-party datasets. Each dataset keeps its own license, and none is covered by the Apache License.

- Champa, A. I., Rabbi, M. F., & Zibran, M. F. Curated Datasets and Feature Analysis for Phishing Email Detection with Machine Learning; and Why Phishing Emails Escape Detection: A Closer Look at the Failure Points (ISDFS 2024). Data: https://zenodo.org/records/8339691 (CC BY 4.0).
- Phishing validation emails dataset v3, Zenodo record 23954793 (CC BY 4.0).
- Gutierrez, R., Villegas-Ch, W., & Govea, J. (2026). Cross-model evaluation of phishing detectors against LLM-generated emails: dataset, code and results. https://doi.org/10.5281/zenodo.20250116 (data CC BY 4.0). Test set only.
- Sinabis GmbH (2026). Sinabis Oil – Synthetic Email Dataset (1M Emails). https://huggingface.co/datasets/sinabis-group/sinabis-1m-synthetic-emails (CC BY 4.0). A fixed English sample, for training and testing.
- Research mode only: Greco, F., Desolda, G., Esposito, A., & Carelli, A. (2024). David versus Goliath: Can Machine Learning Detect LLM-Generated Text? A Case Study in the Detection of Phishing Emails. ITASEC 2024. Data on Kaggle (CC BY-NC-SA 4.0).

The six source corpora were originally collected by others (Enron, Ling-Spam, CEAS 2008, Nazario, Nigerian Fraud, SpamAssassin), and a curator's license can't grant more rights than those collections had. Check them yourself before relying on this for a commercial product.

## License

The code is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright and data attribution.
