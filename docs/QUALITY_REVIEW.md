# Pre-submission quality review

Run on 2026-12-23 against commit `389bd19` with the [CyberAgents Exchange quality review](https://github.com/Echo6Bravo/cyberagents-exchange-quality-review) skill (a community skill by a Tenable employee; not an official Tenable review). The live [contributing checklist](https://github.com/tenable/cyberagents-exchange/blob/main/docs/contributing_checklist.md) and `validator.py` were fetched and used as the source of truth. Passing this is not a guarantee of acceptance.

## Coverage

| Tool | Status |
|---|---|
| ruff 0.16.1 / 0.17.8 | Ran; now a CI gate |
| bandit 1.9.4 | Ran; CI gate |
| semgrep 1.172.0 with the skill's 21 rules | Ran over `phishingguard/`, `scripts/`, `demo/`, `.github/` and every test file named explicitly, so semgrep's default test-folder exclusion didn't apply: 39 hits, all triaged below |
| actionlint 1.7.12 | Ran; now a CI gate |
| gitleaks | **Not available locally**, since the review workspace can't download GitHub release binaries. Degraded: the skill's fallback `git log -p` pattern grep over all 61 commits found nothing. The CI job runs gitleaks over the full history (`fetch-depth: 0`) and is green on the reviewed commit. |
| shellcheck | Not available, but the repository has no shell scripts (N/A) |
| CodeQL | Workflow added. It is **skipped while the repository is private** (code scanning needs Advanced Security there), so it has not run yet: a coverage gap until the repository is public |
| `pinned-vuln-scan.py` | N/A, since there's no `requirements.txt` or `package.json`. `pip-audit` covers the locked dependencies in CI |
| `mutation-check.sh` | Ran on 8 regression tests added in this pass; every one fails when the code it guards is reverted |
| `validator.py` (live) | Both draft listings valid |

## 1. Rejection gates (live checklist)

| Gate | Result |
|---|---|
| Offensive or weaponized | Pass: a defensive classifier with read-only tools |
| Hardcoded secrets | Pass (degraded locally, see gitleaks above; CI gitleaks green) |
| Undisclosed outbound calls | Pass: every destination is in the README's *Network access* table (the research downloader's hosts were added in this pass) |
| Competitor targeting | Pass |
| Weakening security controls | Pass |
| License detected | Pass: Apache-2.0 in `LICENSE`, matching `pyproject.toml` and the listings |
| **Repository public, active and reachable** | **Fail today: the repository is private.** It must be public before submission |

## 2. Defects

### Found and fixed in this pass

| Severity (basis) | Finding | Fix and guard |
|---|---|---|
| Critical (rubric: silent wrong answer) | `phishingguard-intake`: an IMAP FETCH that failed was skipped and its UID recorded as done, so that report was never ingested and nothing said so | The run now stops and the next run retries the UID. `test_a_failed_imap_fetch_stops_the_run_without_skipping_the_message` (mutation-verified) |
| High (rubric: exit code a scheduler will misread) | `phishingguard-intake --source folder --path <missing>` printed "Done: 0 messages" and exited 0 | Exits 1 with one line. `test_folder_source_fails_closed_on_a_missing_folder` (mutation-verified) |
| High (rubric: raw traceback on ordinary bad input) | `phishingguard-train --data <missing>`, `phishingguard-download --data-dir <unwritable>` and `demo/make_reports.py --map <bad>` crashed with tracebacks | Each ends with one line and exit code 1 or 2; probed by hand |
| Medium (semgrep `py-failopen-on-exception`, rubric: misleads) | A link `urlsplit` can't parse produced no finding, which reads the same as a clean link | `malformed_link` (medium) finding; a message with no sender gets `missing_sender` (low). `test_unparseable_links_and_missing_senders_are_findings` (mutation-verified) |
| Medium (dimension 3, reconstruction) | Oversized messages were skipped with no count in the run summary | The summary line counts them, and the docs say to alert on it |
| Medium (rubric: unpinned dependency) | CI ran `uvx bandit` and `uvx pip-audit` unpinned; ruff and actionlint weren't gates | All pinned; ruff and actionlint added as blocking steps; CodeQL workflow added |
| Medium (ruff B905, rubric: misleads) | `zip()` over subject and body columns could silently truncate | `strict=True` |
| Medium (dimension 14) | No retention or file-permission guidance for saved emails, which are real mail plus reporter names | [INTAKE.md](INTAKE.md#retention-and-access): files are 0600 on POSIX, plus a retention example |
| Low (dimension 2, path sink) | Download writes relied on names being constants | `contained()` asserts the resolved path before every write. `test_writes_stay_inside_the_data_folder` (mutation-verified) |
| Low (semgrep `py-negative-control-by-replace`) | A test built its input with `str.replace` without checking the needle was there | Precondition asserted |
| Low (dimension 16) | No call or turn budget for the agent | [Playbook § Call budget](playbooks/exposure-aware-phishing-triage.md#call-budget) |

### Open

| Severity (basis) | Finding | What to do |
|---|---|---|
| Medium (checklist Phase 2: dates) | Both draft listings carry `date_added` and `contribution_agreement_date` placeholders that predate the repository's creation (2026-12-22T04:07:01Z) | Set both on submission day, the agreement date being when you accept the Contribution Agreement. Both files carry a comment saying so |
| Medium (checklist Phase 2: `works_with_tenable_hexa_mcp`) | The playbook's `true` rests on a mock that uses the tool names in Tenable's documentation, not on a run against the real server | Run the [tester kit](TESTER_KIT.md) with someone who has a tenant before submitting the playbook, or be ready to explain it in review |
| Low (dimension 11, synthetic-vs-live parity) | The Hexa AI tools' argument and result shapes are invented in the mock | The tester kit's "what to send back" captures the real ones |
| Low (dimension 1) | The model scores the demo's payroll-diversion email as legitimate (0.09) | Mitigated by the `Payment detail change` signal and `internal_lookalike_sender`; documented in the threat model's residual risks |

## 3. Informational

- **Two listings means two pull requests.** The checklist allows exactly one new file per PR: the MCP server listing and the playbook listing go separately, the MCP server first, since the playbook references it.
- **semgrep path-write hits (35):** every write target is an operator-chosen output folder, `tmp_path` in tests, or a fixed name. None takes a path from email or downloaded data, and intake's writes use `O_EXCL | O_NOFOLLOW` inside the allowed folder. `py-ssrf-url-from-scanned-data` in `scripts/download_research.py`: the URL host is checked against an allowlist before the request.
- **`py-failopen-on-exception` on `intake.cli`** is a false positive. It returns exit code 1, which fails closed.
- **`field-coverage-scan.sh` reports no hostile-value tests** because it looks for fixtures named `UNSAFE`/`PAYLOAD` and the like. The hostile tests exist under other names (`tests/test_security.py`, `test_no_attacker_text_reaches_the_agent_with_recipients_on`), and both string fields of `ParsedEmail` receive payloads there.
- **Blind `except Exception` in `phishingguard/download.py`** is deliberate for optional datasets that report and carry on, and is scoped by a per-file ruff ignore.
- **`demo/run_demo.py`** calls `subprocess.run` inside `async main()` (ruff ASYNC221). It's harmless at demo scale.
- **The tester kit needs repository access** while it's private.

## Verdict

**Not ready to submit**, for two checklist items: make the repository public, and set the listings' dates on submission day. No Critical or High defect is open. Counts: rejection gates 6 pass, 1 fail (repository private); defects 11 fixed (1 Critical, 2 High, 5 Medium, 3 Low), 4 open (2 Medium, 2 Low); 7 informational notes. CI was green on the reviewed commit.

## Submission follow-up (2026-12-27)

What changed after the review, on submission day:

- **Repository public** (the one failed rejection gate): it was made public, and renamed `phishingguard-tenable`, before the listing was submitted. CodeQL runs from then on.
- **Dates set** in the MCP server listing: `date_added: 2026-12-27`, and `contribution_agreement_date` at the time the Contribution Agreement was accepted, after the repository's creation.
- **One name everywhere.** The project, package, commands, environment variables and MCP server are all `PhishingGuard` / `phishingguard`, after the original repository's name (version 0.5.0). A model trained under the old package name gets a "retrain" error instead of an import error, guarded by `test_a_model_trained_under_the_old_package_name_gets_a_clear_error`.
- **Claims narrowed.** "Injection-proof" and "can't be prompt-injected" became "doesn't follow instructions", next to the padding limitation, because a linear model can't be instructed but can be evaded. The README now says the project is independent and not endorsed by Tenable.
- **Playbook domains:** the secondary domain is now `security-operations` rather than `vulnerability-management`, since the playbook is SOC triage that uses exposure data, not a VM workflow.
- **Playbook listing held.** Its `works_with_tenable_hexa_mcp: true` rests on the mock (the open Medium item above), so it is not submitted until the playbook has run against a live tenant with the [tester kit](TESTER_KIT.md). The playbook, demo and tester kit stay in the repository, and the MCP server listing (`works_with_tenable_hexa_mcp: false`) mentions them as a mock-tested example. The two Low items above stand.

Re-checked on the submission commit: the live `validator.py` (upstream `c124936`) passes both listings, and tests, ruff, bandit and actionlint are clean. **The MCP server listing is ready to submit** as Tier 1. The playbook listing follows in its own pull request after a live-tenant run.

