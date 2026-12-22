---
playbook_type: "standard"
name: "Exposure-Aware Phishing Triage"
author: "cwort40"
github_url: "https://github.com/cwort40/phishguard-tenable"
description: "Score reported phishing with an injection-proof local classifier, then rank each report by what the recipient's devices expose in Tenable One, with the classifier as a guardrail on the agent's verdict."
license: "Apache-2.0"
tier: "contributed"
tags: ["phishing", "email-triage", "exposure-management", "guardrails", "prompt-injection"]
domains: ["email-collaboration-security", "vulnerability-management"]
integrations: ["Tenable", "Tenable Hexa AI MCP"]
agents_used:
  - name: "PhishingGuard MCP Server"
    role: "Scores each reported email offline (text model plus header, link and attachment checks) and can't be talked out of its verdict by text inside the email."
    type: "github"
    ref: "https://github.com/cwort40/phishguard-tenable"
  - name: "Tenable Hexa AI MCP Server"
    role: "Read-only lookups of the recipient's devices (asset_search) and their critical and high vulnerabilities (workbenches_list_vulnerabilities)."
    type: "info"
    ref: "https://docs.tenable.com/vulnerability-management/Content/getting-started/hexa-AI-MCP.htm"
  - name: "Triage agent (any MCP client)"
    role: "Reads the report through the team's existing mail connector, applies the guardrail table, joins the verdict with the exposure data and drafts the triage note."
    type: "info"
  - name: "Analyst approval"
    role: "Human decision point: approves password resets, asset tags or targeted scans. The agent proposes these but holds no key that can perform them."
    type: "info"
date_added: 2026-12-21
contribution_agreement_date: 2026-12-21T00:00:00Z
works_with_tenable_hexa_mcp: true
---

Phishing triage usually stops at "is this malicious?". This playbook answers the question that sets the priority: **if the recipient clicked, what would the attacker get?** A phish that reaches someone whose laptop runs an exploitable browser is a different incident from one that reaches a patched machine.

## How it works

1. The triage agent passes each reported message's source to PhishingGuard's `analyze_raw_email` (or ranks a folder of saved reports with `triage_folder`).
2. A guardrail table decides what happens next. The agent may never close a report that PhishingGuard scores Medium or High; disagreements go to a human. An LLM reading attacker-written email can be prompt-injected into calling it safe, while PhishingGuard's model can't, so a successful injection shows up as a disagreement instead of a closed ticket.
3. For likely phishing, the agent looks up the recipient's devices with `asset_search` and their critical and high vulnerabilities with `workbenches_list_vulnerabilities`, weighting software a phishing payload would target: browsers, office suites, PDF readers and mail clients.
4. It matches the lure to the exposure (a credential lure means a password reset; a risky attachment on an unpatched client is the top priority) and writes a triage note with a verdict, signals, exposure summary and proposed actions.
5. An analyst approves any write action, such as tagging the asset or launching a targeted scan.

## Least privilege

The agent's Tenable API key belongs to a read-only role; steps 1 to 4 need nothing more. PhishingGuard runs locally, makes no network calls and needs no credentials. Write actions use a separate key behind human approval.

## Status

Designed against Tenable's public Hexa AI MCP documentation. The PhishingGuard side is tested end to end; the Tenable lookups have not yet been run against a live Tenable One tenant. The full playbook, agent instructions and triage-note template are in `docs/playbooks/exposure-aware-phishing-triage.md` in the repository.
