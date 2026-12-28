# Tester kit: try the triage playbook against a real Tenable One tenant

Thanks for testing. This takes about 30 minutes, most of it the first training run. You'll run PhishingGuard locally on six **fictional** reported emails, point them at accounts in your tenant, and let an agent look those accounts up through Tenable's Hexa AI MCP server, **read-only**. Nothing is changed in your tenant, and no real email is involved.

## What you need

- A Tenable One Foundation or Advanced tenant with the Hexa AI MCP toggle enabled. A lab or demo tenant is ideal, but production works, since every call is a read.
- A **dedicated Tenable user with a view-only role**, and an API key pair for it. See [LEAST_PRIVILEGE.md](LEAST_PRIVILEGE.md). Please don't use an administrator's keys.
- Claude Code (or another MCP client), Python 3.11+, and [uv](https://docs.astral.sh/uv/).
- One to three accounts in the tenant to stand in for the people who "reported" the emails, for example your own identity and a lab user that has a device.

## Before you start: where your data goes

- **PhishingGuard makes no network calls.** It downloads its public training data once (Zenodo, Hugging Face), then runs offline.
- **What the agent retrieves from Tenable goes to your LLM provider.** Hexa AI's MCP setup is bring-your-own-LLM. Use a provider your organization allows for tenant data.
- **Train the model yourself.** Please don't accept a model file from anyone, the author included. A `.joblib` file is a Python pickle, and loading one can run code.

## Steps

The repository may still be private while it's being prepared. If the clone below asks for access, ask the author to add you as a collaborator.

```bash
git clone https://github.com/cwort40/phishingguard-tenable && cd phishingguard-tenable
uv sync --frozen
uv run phishingguard-download      # public datasets, about 170 MB, hash-checked
uv run phishingguard-train         # a few minutes, writes models/baseline.joblib

# Point the six fictional reports at accounts in your tenant (repeat --map for each person you use):
uv run python demo/make_reports.py --out demo/work/mailbox \
  --map maria.lopez@harborview.example=you@yourco.com \
  --map raj.patel@harborview.example=lab-admin@yourco.com
PHISHINGGUARD_ALLOWED_DIR=demo/work/allowed uv run phishingguard-intake --source folder --path demo/work/mailbox
```

Copy `demo/claude/mcp.json` to `tester-mcp.json`. Replace the `tenable` entry, which is the mock, with the real Hexa AI MCP server, configured as Tenable's [Use Tenable Hexa AI via MCP Server](https://docs.tenable.com/exposure-management/Content/getting-started/hexa-AI-MCP.htm) page shows for your client, using the view-only user's keys. Keep the server name `tenable` so the permission rules match. Set `PHISHINGGUARD_INTERNAL_DOMAINS` to your company's domain. Then:

```bash
claude --strict-mcp-config --mcp-config tester-mcp.json --settings demo/claude/settings.json \
  --append-system-prompt-file demo/claude/analyst.txt "Triage the reported-phishing queue now."
```

Claude starts the triage straight away, using the prompt in [`demo/claude/analyst.txt`](../demo/claude/analyst.txt). The real server's tool arguments differ from the mock's; the agent reads them when it connects. When it asks to tag the P1 accounts, you can approve. The view-only role should refuse it, and that refusal is one of the things being tested.

## What to send back

Please redact hostnames, usernames and finding names. The structure is what matters:

1. **The tool calls the agent made:** names only, in order (for example `triage_folder`, `tenable_one_search_assets` ×3, `tenable_one_search_findings` ×4, `tagging_add_tags_assets`).
2. **Whether the tag attempt was refused,** and the error text with any identifiers removed.
3. **The final priority table** with identities and hosts replaced by labels (User A, Host 1).
4. **Anything that went wrong:** a tool error, a lookup that found nothing for an account that exists, a wrong argument shape, rate limiting.
5. **Roughly how long it took,** and which client and model you used.

## Cleaning up

Delete the `demo/work` folder and revoke the view-only user's API keys if you made them for this. PhishingGuard keeps nothing elsewhere.
