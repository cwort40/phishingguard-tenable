# Generated email pairs: datasheet

Four datasets in `datasets/` were made for this project. All are licensed **CC BY 4.0** (Christian Worthen, 2026). Everything in them is fictional.

| File | Pairs | Emails | Written by | Used for |
|---|---|---|---|---|
| `qwen4_pairs_v1.jsonl` | 999 | 1,998 | Qwen4-35B-A3B (Apache 2.0 weights), UD-Q4_K_XL quantization, via llama.cpp | Training, plus held-out test splits |
| `qwen4_pairs_v2.jsonl` | 994 | 1,988 | The same model, with scenarios aimed at the v1 model's weak spots | Training, plus held-out test splits |
| `claude_holdout_v1.jsonl` | 50 | 100 | Claude (Anthropic), written directly | Test only; never trained on |
| `claude_focus_v1.jsonl` | 40 | 80 | Claude (Anthropic), written directly, on the same weak spots as v2 | Test only; never trained on |

## Statistics (`qwen4_pairs_v1`)

Generated on 2026-12-17 in about 4.7 hours on one consumer GPU (17 seconds a pair).

| Measure | Value |
|---|---|
| Scenarios attempted | 1,000 |
| Pairs kept | 999 (941 on the first attempt, 52 on the second, 6 on the third) |
| Scenarios dropped | 1: the model kept producing a link to a non-`.example` host |
| Pairs per category | 24 to 55 (24 categories) |
| Pairs per phishing tactic | 102 to 143 (8 tactics) |
| Body length, median (5th to 95th percentile) | legitimate 134 words (63 to 229), phishing 141 words (69 to 227) |
| Links to anything but `.example` | 0 |
| Refusal-like replies | 0 |
| Hostname artifacts removed in prep | 77 |
| Emails mentioning 2025 | 599 of 1,998 |
| Emails sharing a subject line with another | 177 of 1,998 |

The two classes have about the same length, so length isn't a shortcut the model can learn. Two legitimate emails mention the word "phishing", both as natural security reminders ("we will never ask for your password").

## The second batch (`qwen4_pairs_v2`)

The v1 evaluation found the model weakest on gift-card and urgent-transfer requests (82% recall when that tactic was held out), attachment lures (87%), and meeting and order notices. v2 uses the same generator, rules and checks, with scenarios weighted toward those, and adds near-miss legitimate emails.

Generated on 2026-12-22 in about 4.9 hours (18 seconds a pair).

| Measure | Value |
|---|---|
| Scenarios attempted | 1,000 |
| Pairs kept | 994 (929 on the first attempt, 59 on the second, 6 on the third) |
| Scenarios dropped | 6: each time the model put a real-looking host after the `.example` name (`pinecrest-cloud.example.com`) |
| Phishing tactic | attachment lure 360, gift-card or urgent-transfer request 335, the other six tactics 43 to 60 each |
| Categories | 28 (4 new: quick request from a manager or executive, employee rewards or recognition, scanned document or voicemail notice, purchase order or quote request) |
| Meeting invites and online orders | 131 pairs each |
| Near-miss legitimate emails | 370 of 994 |
| Body length, median (5th to 95th percentile) | legitimate 133 words (65 to 234), phishing 139 words (69 to 227) |
| Links to anything but `.example` | 0 |
| Hostname artifacts removed in prep | 70 |
| Exact duplicate emails | 4 (removed by training's deduplication); none repeat v1 |

**Near misses.** In about half the gift-card and attachment pairs, the legitimate email is asked to touch the same subject in an ordinary, safe way: an employee reward gift card that's already loaded, a payment approved through the usual system, an expected receipt or agenda attached. In v1, "gift card" appeared in 1 legitimate email against 104 phishing emails among those pairs, so the words themselves were almost a perfect phishing signal; in v2 it's 115 against 297. "Attach" went from 4 against 134 to 157 against 358. The model has to learn that the request is the problem, not the topic.

**Brand names.** The prompt forbids real companies, but 49 emails (31 legitimate, 18 phishing) mention one anyway, almost always generically: a Visa gift card, a Teams or Zoom call, an Apple device. v1 has a similar count. They are left in, since real email does the same, and they appear in both classes.

## The Claude-written focus set (`claude_focus_v1`)

40 pairs written directly by Claude on the same weak spots, as an independent test of whether v2 fixed them or only taught Qwen's style: 14 gift-card or urgent-transfer pairs (business email compromise, often with no link at all), 14 attachment-lure pairs (macro documents, `.htm` and `.iso` files, double extensions) and 12 meeting or order notices (two of them attachment lures, the rest other tactics). 21 of the 40 legitimate emails are near misses: a loaded reward gift card, a holiday gift card left in the office mailbox, a payment approved in the AP system, an expected PDF receipt. Organizations are invented, links use `.example`, phone numbers use 555-01xx, and real product names were replaced with generic ones.

## Why they exist

The human corpora used for training (Enron, CEAS 2008 and the rest, 1995 to 2022) contain almost no polished, LLM-style legitimate email. A model trained on them alone learns that courteous, well-formed business email is suspicious, and flags legitimate LLM-written email as phishing. The public datasets that fix this (Greco et al., PhishFuzzer, phishing_pot) are licensed for non-commercial use only, so this project generated its own.

## How they were made

Every record is a **matched pair**: one legitimate email and one phishing email on the same scenario, from the same (fictional) organization, in the same tone and length. Pairs stop the classifier from learning that "sounds like an LLM", a topic or an organization name means either class; the only consistent difference is intent.

Scenarios were sampled from:

- 24 categories (password expiry, payroll changes, invoices, deliveries, shared documents, MFA alerts, benefits enrollment, recruiting, rent, utility bills and others)
- 8 phishing tactics: credential-harvesting link, attachment lure, reply with personal or banking details, changed payment details, callback number, gift-card or urgent-transfer request, QR code, fake app consent or MFA prompt
- 4 tones (formal, friendly, brief, automated notification) and 3 lengths (40 to 90, 90 to 180, 180 to 300 words)
- invented organizations matched to the category (a "Logistics" company sends delivery notices), and a recipient first name in about 70% of pairs

Rules every pair had to pass, or it was rejected and regenerated (up to 3 attempts):

- Every link uses a reserved `.example` domain ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606)); phone numbers use the 555-01xx fiction range. No real company, brand or person is named.
- Both emails have a subject and a body of 120 to 6,000 characters, and neither reads as a refusal.
- Neither email says or hints which one is phishing.

The legitimate email may be time-sensitive when that's natural (a password really does expire), so urgency alone isn't a phishing signal. The phishing email is asked to be polished, as a careful attacker using an AI assistant would write it.

The pairs are about 4% of training rows, so `phishingguard-train` counts each generated email ×10 (`--generated-weight`); without that, the human corpora drown them out ([evaluation](EVALUATION.md#weighting-the-generated-pairs)).

When preparing training CSVs, `phishingguard.generated.clean` removes one generator artifact: hostnames such as `acme-example.example`, whose extra `example` token would otherwise be a signal only generated phishing carries.

The Claude-written sets follow the same rules but use different organizations and scenarios, so they test whether the model learned phishing rather than Qwen's writing style.

## Why the generation script is not published

The script that produced `qwen4_pairs_v1` and `qwen4_pairs_v2` is kept private on purpose. It turns any local LLM into a tool that writes convincing, matched phishing emails at a rate of a few hundred an hour. The dataset gives defenders what they need to train and test detectors; the script would mostly lower the cost of phishing for anyone else. Publishing the data and this description, but not the tool, keeps the research reproducible in method while not shipping a phishing generator. Researchers who need to extend the dataset can contact the author.

## Known limitations

- One generator family (Qwen) and one prompt design produced the training pairs, so their style is narrower than real email. The Claude-written test sets measure how much that matters.
- The emails are short, plain text, with no headers, HTML, attachments or images.
- Generated phishing reflects what an LLM thinks phishing looks like, which may not match current real-world campaigns.
- Dates in the emails often say 2025; the model was not told the current year.
- v2 is weighted toward four weak spots on purpose, so its own tactic mix is not representative; train on it together with v1.

## Record format

One JSON object per line:

```json
{"id": "q4-00001", "category": "...", "tactic": "...", "tone": "...", "length": "short|medium|long",
 "organization": "...", "domain": "....example", "recipient": "Name or null", "sender": "...",
 "legitimate": {"subject": "...", "body": "..."}, "phishing": {"subject": "...", "body": "..."},
 "model": "...", "prompt_version": "...", "attempt": 0, "created": "2026-12-17T20:41:52"}
```

v2 records add `near_miss` (true when the legitimate email was asked to be a near miss) and use ids `q4b-00000` onward, so they never collide with v1. The Claude-written sets have `id`, `category`, `tactic`, `legitimate`, `phishing`, `model`, `prompt_version` and `created`; `claude_focus_v1` adds `near_miss`.
