# Least privilege for the exposure-aware triage playbook

The [playbook](playbooks/exposure-aware-phishing-triage.md) joins three things: a mailbox full of attacker-written email, a model scoring it, and an agent that can query Tenable One. The risky combination is an agent that reads attacker text *and* can change things, so each part gets only the authority its step needs. No single compromised or misled part can do much on its own.

| Part | Holds | Can | Can't |
|---|---|---|---|
| `phishingguard-intake` (scheduled) | Read access to **one** mailbox | Read new reports; write `.eml` + sidecar files inside `PHISHINGGUARD_ALLOWED_DIR` | Mark, move, delete or send mail; write anywhere else; reach any host but the mail server |
| PhishingGuard MCP server | A model file; read access to `PHISHINGGUARD_ALLOWED_DIR` | Score emails; return verdicts, header findings and, when enabled, plain addresses | Reach the network; read outside the folder; return email text; change anything (every tool is read-only) |
| Tenable Hexa AI MCP server | The API key of a **read-only** Tenable user | Search assets and findings | Tag, scan, or edit dashboards, policies or users: the server acts with the user's role and has no privileges of its own |
| The agent (Claude, Hexa AI) | Tool permissions in its client | Call the read tools above without asking | Call any write tool without a person approving it; use file, shell or web tools in the triage session |

## Tenable One

Tenable's documentation for the [Hexa AI MCP server](https://docs.tenable.com/exposure-management/Content/getting-started/hexa-AI-MCP.htm) is the source for this section. Check it again before relying on it, since the product changes.

- **The server acts as the user.** An API-key connection uses that user's role and can't do anything the user can't. The server has no elevated privileges of its own. So the key's role is the control that matters.
- **Use a dedicated service user** for the playbook, with the lowest role your tenant allows for an API-key connection. Tenable lists Scan Operator, Standard, Scan Manager, Administrator, or a custom role. Prefer a custom role limited to viewing assets and findings, and check which privileges your chosen role really grants. A role that can launch scans or tag assets is more than this playbook needs.
- **Tools the playbook uses** are all in Tenable's Read tier (search and retrieve):
  - `tenable_one_search_assets`: find the reporter's identity and devices.
  - `tenable_one_search_findings`: their weaknesses and vulnerabilities, with VPR.
  - Optionally `vm_explorer_list_vulnerabilities` or `vm_explorer_list_assets_with_vulnerabilities` for more vulnerability detail.
- **Tools it never needs** are Write tier (`tagging_create_tag`, `tagging_add_tags_assets`, `scan_launch`) and Manage tier (`scan_create`, `dashboard_create_dashboard_from_template`). If an analyst wants the targets tagged, a person with the Write role does it after reading the triage, or approves the call.
- **Check the real tool list** for your tenant with [curb](https://exchange.tenable.com/agents/curb), an Exchange tool that lists the Hexa AI MCP server's tools and sorts them into the Read, Write and Manage tiers. It makes one `tools/list` call with your key. The list above comes from Tenable's documentation examples, not from a live tenant.
- **Rate limits:** the API gateway answers 429 when it's exceeded, and Tenable recommends exponential backoff. The playbook makes two to four calls per reported email.

## The agent's client

In Claude Code, the demo's [`settings.json`](../demo/claude/settings.json) is the pattern:

```json
{
  "permissions": {
    "allow": ["mcp__phishingguard__triage_folder", "mcp__phishingguard__analyze_eml_file",
              "mcp__tenable__tenable_one_search_assets", "mcp__tenable__tenable_one_search_findings"],
    "deny": ["Bash", "PowerShell", "Monitor", "REPL", "Read", "Glob", "Grep", "LSP", "Edit", "Write",
             "NotebookEdit", "WebFetch", "WebSearch", "Agent", "Artifact", "CodeHost", "RemoteTrigger", "CronCreate"]
  }
}
```

Use the server names from your own MCP configuration in place of `phishingguard` and `tenable`. The four read tools run without prompting. Every other MCP tool, including Tenable's write tools, still asks. Claude's own file, shell (including PowerShell on Windows), web and subagent tools are denied, so the agent can't read the raw emails (PhishingGuard's results deliberately carry no email text) and can't send anything anywhere. Run it with `--strict-mcp-config --mcp-config <file>` so that no other MCP servers from your setup join the session.

The approval prompt is a real control only if the approver can judge it. The playbook asks the agent to name the exact assets and tag before a write, and to stop after one refusal rather than try another way.

## Data flow

- **Email text stays on the machine.** PhishingGuard returns verdicts, header findings, text-signal labels and, with `PHISHINGGUARD_INCLUDE_RECIPIENTS=1`, bare addresses. The agent gets no subject or body. File names are content hashes.
- **Tenant data goes to your LLM provider.** Hexa AI's MCP setup is bring-your-own-LLM, so asset names, identities and findings that the agent retrieves go to whichever model provider the client uses. Check that your data-handling policy allows that provider.
- **Addresses are untrusted.** A phishing email can put any valid address in its `To` header. Prefer `reported_by`, which comes from the report your own mail system delivered.
