---
name: "PhishingGuard"
author: "cwort40"
github_url: "https://github.com/cwort40/phishguard-tenable"
description: "Local phishing email classifier exposed as an MCP server: returns a verdict, Low/Medium/High risk band, probability and the terms behind it. No email leaves the machine, and it can't be prompt-injected."
license: "Apache-2.0"
tier: "contributed"
tags: ["phishing", "email-security", "machine-learning", "local-inference", "triage"]
domains: ["email-collaboration-security"]
integrations: []
date_added: 2026-12-18
contribution_agreement_date: 2026-12-18T00:00:00Z
works_with_tenable_hexa_mcp: false
transport: "stdio"
runtime: "python"
auth_method: "none"
compatible_clients: ["Claude Code", "Claude Desktop", "Cursor"]
tools_exposed:
  - name: "analyze_email"
    description: "Score an email's subject and body; returns classification, risk band, probability, text indicators and top contributing terms."
  - name: "analyze_eml_file"
    description: "Score a saved .eml or .txt email file (plain-text parts only); same output as analyze_email."
resources_exposed: []
prompts_exposed: []
---

PhishingGuard is a fast, local first-pass phishing score that an analyst or an agent can call as one signal during email triage. It is a TF-IDF + logistic regression model rather than an LLM, so instructions hidden in an email can't change its verdict.

## What it does

Two read-only tools. `analyze_email` scores a subject and body; `analyze_eml_file` scores a saved `.eml` or `.txt` file (limited to those file types, 5 MB, and optionally one allowed folder). Both return a classification, a Low/Medium/High risk band, a probability, five hand-written text indicators (urgency, credential requests, account warnings, payment requests, links) and the terms that pushed the score toward phishing. Each result also states what the model was trained on and whether that data allows commercial use.

## How it works

Everything runs on the user's machine; the server makes no network calls. The default model trains in about a minute on six public corpora (Enron, Ling, CEAS 2008, Nazario, Nigerian Fraud, SpamAssassin; CC BY 4.0) plus matched legitimate/phishing email pairs that the project generated with a local open-weight model, so polished, LLM-written legitimate email isn't flagged just for sounding like an LLM. The repository reports accuracy on held-out data, on scenarios and an LLM never used in training, and on an outside dataset.

## Limitations

It reads text only: no headers, sender authentication, link destinations, attachments, images or QR codes. Its positive class includes spam and fraud as well as phishing, it is English-only, and its risk bands are display thresholds, not tuned operating points. See the repository README for measured results and the full list.

## Setup

`uv sync`, `uv run phishguard-download`, `uv run phishguard-train`, then add the server to a client, for example `claude mcp add --transport stdio phishguard -- uv --directory /path/to/phishguard-tenable run phishguard-mcp`. Configuration for Claude Desktop and Cursor is in the README.
