---
playbook_type: "standard"
name: "Exposure-Aware Phishing Triage"
author: "cwort40"
github_url: "https://github.com/cwort40/phishingguard-tenable"
description: "Pull user-reported phishing read-only, score it with an injection-proof local classifier, and rank each report by what the reporter's identity and devices expose in Tenable One, with the classifier as a guardrail on the agent's verdict."
license: "Apache-2.0"
tier: "contributed"
tags: ["phishing", "email-triage", "exposure-management", "guardrails", "prompt-injection"]
domains: ["email-collaboration-security", "vulnerability-management"]
integrations: ["Tenable", "Tenable Hexa AI MCP"]
agents_used:
  - name: "PhishingGuard MCP Server"
    role: "Pulls reports from the reported-phishing mailbox read-only (phishingguard-intake), then scores each email offline (text model plus header, link and attachment checks) without returning its text, and can't be talked out of its verdict by text inside the email."
    type: "github"
    ref: "https://github.com/cwort40/phishingguard-tenable"
  - name: "Tenable Hexa AI MCP Server"
    role: "Read-tier lookups with a view-only key: the reporter's identity and devices (tenable_one_search_assets) and their weaknesses and vulnerabilities with VPR (tenable_one_search_findings)."
    type: "info"
    ref: "https://docs.tenable.com/exposure-management/Content/getting-started/hexa-AI-MCP.htm"
  - name: "Triage agent (any MCP client)"
    role: "Calls triage_folder, applies the guardrail table, joins each verdict with the reporter's exposure, ranks the queue P1 to P3 and drafts next steps. Pre-approved for read tools only."
    type: "info"
  - name: "Analyst approval"
    role: "Human decision point: approves password resets, asset tags or targeted scans. The agent proposes these, but its key is view-only, so it can't perform them."
    type: "info"
# DRAFT: set both dates on the day you submit. contribution_agreement_date is when you accept the
# Contribution Agreement, and must be after the repository was created (2026-12-22T04:07:01Z).
date_added: 2026-12-21
contribution_agreement_date: 2026-12-21T00:00:00Z
works_with_tenable_hexa_mcp: true
---

Phishing triage usually stops at "is this malicious?". This playbook answers the question that sets the priority: **if the recipient clicked, what would the attacker get?** A phish that reaches someone whose laptop runs an exploitable browser is a different incident from one that reaches a patched machine.

## How it works

1. `phishingguard-intake` runs on a schedule and reads the reported-phishing mailbox read-only (IMAP `EXAMINE`, or Microsoft Graph `Mail.Read` scoped to that one mailbox). It saves each reported email, unwrapped from the report, along with who reported it.
2. The agent calls PhishingGuard's `triage_folder`. Every email gets a verdict, header, link and attachment checks, text signals and the reporter's address, but never its text, so the agent has nothing attacker-written to follow.
3. A guardrail table decides what happens next. The agent may never close a report that PhishingGuard rates medium or high; disagreements go to a human. An LLM reading attacker-written email can be prompt-injected into calling it safe, while PhishingGuard's model can't, so a successful injection shows up as a disagreement instead of a closed ticket.
4. For each high or medium report, the agent looks the reporter up in Tenable One: their identity's criticality (ACR), groups and weaknesses, and their devices' exposure (AES) and findings (VPR). It ranks the queue. P1 is a likely phish sent to a high-value target: ACR 8+, an identity weakness or device finding at VPR 7 or 9+, or a High AES.
5. It matches the lure to the exposure (a credential lure to a privileged account, a risky attachment to an unpatched client, a payment-detail change) and writes next steps. An analyst approves any write, such as tagging the targets or launching a scan.

## Least privilege

Each part holds only what its step needs. Intake holds the only mailbox credential (read-only, one mailbox). PhishingGuard holds no credentials and makes no network calls. The Hexa AI MCP server is connected with a dedicated view-only user's API key, since it acts with that user's role. The client pre-approves only the Read-tier tools and denies its own file, shell and web tools for the session. Write tools (`tagging_*`, `scan_*`) stay behind human approval and are refused by the view-only role anyway.

## Status

Tested end to end against a mock Tenable One MCP server with fictional data (`demo/` in the repository). The mock uses the Read-tier tool names in Tenable's documentation, with invented argument shapes. It has not yet been run against a live tenant; the repository includes a tester kit for that. The full playbook, agent prompt and least-privilege setup are in `docs/playbooks/exposure-aware-phishing-triage.md` and `docs/LEAST_PRIVILEGE.md`.
