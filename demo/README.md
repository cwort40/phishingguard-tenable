# Demo: exposure-aware phishing triage, with a mock Tenable One

This folder runs the whole [triage playbook](../docs/playbooks/exposure-aware-phishing-triage.md) on your own machine, no Tenable One tenant needed:

1. Six user reports land in a reported-phishing mailbox, each with the suspicious email attached, the way a Report Phishing button sends it.
2. `phishingguard-intake` pulls them into the folder PhishingGuard reads and records who reported each one.
3. PhishingGuard's MCP server scores every email (`triage_folder`).
4. A **mock** Tenable One MCP server describes each reporter: their identity's criticality and weaknesses, and their devices' exposure and findings.
5. The emails are ranked by both, and the targets are tagged in Tenable, which the mock refuses because the key is read-only.

**Everything here is fictional.** Harborview Logistics, its people, hosts, findings and scores are invented, all domains are reserved `.example` names, and the mock's CVE-like ids are `MOCK-…`. The scores follow Tenable One's published scales (ACR 1–10, AES 0–1000, VPR 0.1–10) so the output reads like a real tenant, but Tenable computed none of them.

## About the mock

[`mock_tenable/server.py`](mock_tenable/server.py) uses the tool names Tenable's documentation shows for the [Tenable Hexa AI MCP server](https://docs.tenable.com/exposure-management/Content/getting-started/hexa-AI-MCP.htm): `tenable_one_search_assets` and `tenable_one_search_findings` (Read tier) and `tagging_add_tags_assets` (Write tier). **The arguments and result shapes are invented**, since Tenable doesn't publish them. An agent reads each server's tool schemas when it connects, so the prompt below works against the real server without changes. Like the real server, the mock acts with its key's role. `MOCK_TENABLE_ROLE` defaults to `read`, so the write tool refuses.

To check the flow against a real tenant, send someone the [tester kit](../docs/TESTER_KIT.md).

## Run it without a model: the scripted version

Needs a trained model (`uv run phishingguard-download && uv run phishingguard-train`), then:

```bash
uv run python demo/run_demo.py
```

That runs steps 1 to 5 with a fixed priority rule instead of an LLM, prints the report, and writes it to [`sample_output.md`](sample_output.md). The committed copy shows what to expect. It takes a few seconds, makes no network calls, and rebuilds `demo/work/` each time.

What the scripted run shows:

- **Maria (accounts payable)** gets a fake overdue-invoice email with an `.htm` attachment. PhishingGuard flags it, and her laptop has a browser hole being exploited in the wild (VPR 9.6), so it's **P1**: patch that laptop first.
- **Raj (domain admin)** gets a credential phish from a look-alike domain. His identity has ACR 9 and no enforced MFA, so it's **P1**.
- **Dana (CEO's assistant)** gets a gift-card request "from the CEO". It's phishing, but nothing in her exposure stands out, so it's **P2**.
- **Priya (HR)** gets a payroll-diversion request. **The model misses it** (it scores 0.09, legitimate), but the outside-sender-using-our-name check flags it, so it's **P3**, with "verify by phone" as the next step. It shows why the header checks are reported separately from the model's score.
- **Tomas and Priya** also reported two legitimate emails (a reward notice and a meeting agenda), which are closed.

## Run it with Claude: the version to record

On Windows, double-click [`run_with_claude.cmd`](run_with_claude.cmd). It rebuilds the demo mailbox and opens [Claude Code](https://code.claude.com/docs/en/overview) in a terminal with the analyst prompt loaded, and Claude starts the triage straight away. The terminal *is* the session: type follow-up questions there, and `/exit` to leave.

On any OS, from the repository root:

```bash
uv run python demo/run_demo.py        # builds demo/work/allowed/reported, the folder the agent reads
claude --strict-mcp-config --mcp-config demo/claude/mcp.json --settings demo/claude/settings.json \
  --append-system-prompt-file demo/claude/analyst.txt "Triage the reported-phishing queue now."
```

The prompt is in [`claude/analyst.txt`](claude/analyst.txt) ([PROMPT.md](PROMPT.md) explains it).

On Windows, in PowerShell, the one-time setup is [uv](https://docs.astral.sh/uv/getting-started/installation/) (`winget install --id=astral-sh.uv -e`) and [Claude Code](https://code.claude.com/docs/en/setup) (`irm https://claude.ai/install.ps1 | iex`). Open a new PowerShell window afterwards so both are on your PATH. Claude Code needs a paid Claude plan or a Console account, and signs in through the browser the first time it starts. [`claude/mcp.json`](claude/mcp.json) starts PhishingGuard and the mock tenant, and [`claude/settings.json`](claude/settings.json) pre-approves only the four read tools. It also denies Claude's own file, shell (Bash and PowerShell), web and subagent tools, so the agent can't read the emails directly or reach anything else. The write tool still asks for approval, and the mock refuses it anyway. That's the least-privilege setup described in [LEAST_PRIVILEGE.md](../docs/LEAST_PRIVILEGE.md).

For Claude Desktop, add the same two servers to `claude_desktop_config.json` with absolute paths: `"args": ["run", "--frozen", "--directory", "/path/to/phishingguard-tenable", "phishingguard-mcp"]`, an absolute `PHISHINGGUARD_ALLOWED_DIR`, and `/path/to/phishingguard-tenable/demo/mock_tenable/server.py`.

Recording tips: start from an empty conversation, keep the terminal at a readable size, and leave the tool-approval prompt for the tag on screen for a moment. That's the moment the least-privilege design shows. The agent's wording varies between runs; the scripted version is the one to compare against.
