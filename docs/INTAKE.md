# Mailbox intake: `phishingguard-intake`

`phishingguard-intake` pulls user-reported emails from a reported-phishing mailbox into the folder PhishingGuard reads, so triage needs no one to save emails by hand. Run it on a schedule. It's a separate program on purpose:

- **The MCP server stays offline.** The agent's tools never touch the network or hold a mailbox credential. Intake holds the credential, and only intake talks to the mail server.
- **It reads the mailbox read-only.** It never marks, moves, deletes or sends anything.
- **It writes only inside `PHISHINGGUARD_ALLOWED_DIR`,** into a subfolder (`reported` by default), and never overwrites a file.

## What it saves

Most report buttons and "forward as attachment" send the suspicious email *attached* to the report. Intake unwraps it:

- The attached email is saved as `<sha256 prefix>.eml`, as it was received when it came as an `.eml` file, or re-serialized by Python's email package when it came as `message/rfc822`. Headers and body are kept, though line folding can differ.
- A sidecar `<same>.json` records who reported it and when:

  ```json
  {"reported_by": "maria.lopez@yourco.com", "reported_at": "2026-12-21T15:02:30Z", "source": "graph", "wrapped": true}
  ```

- An email sent straight to the mailbox, with nothing attached, is saved as it is, with `reported_by` null and `wrapped` false.

With `PHISHINGGUARD_INCLUDE_RECIPIENTS=1`, PhishingGuard's `triage_folder` and `analyze_eml_file` return `reported_by` in a `recipients` field, so an agent can look the person up in Tenable One. The MCP server re-validates every sidecar field, and anything that isn't a plain address, an ISO time or a short label is dropped.

Files are named by content hash, so running intake again, or a second report of the same email, adds nothing. The first report's sidecar is kept. A `.intake_state.json` file in the output folder records how far it got (the IMAP UID and UIDVALIDITY, or Graph's last received time), so each run asks only for new mail. Limits: 5 MB per message, and `--limit` messages per run (default 200, at most 1,000).

Not handled: Outlook's binary `.msg` attachments. If your report add-in attaches `.msg`, set it to attach `.eml` (or the original message) instead. Otherwise the report email itself is what gets saved.

## Sources

### IMAP (any provider)

```bash
export PHISHINGGUARD_ALLOWED_DIR=/srv/phishingguard/mail
export PHISHINGGUARD_IMAP_PASSWORD=...        # an app password for the reports mailbox
phishingguard-intake --source imap --imap-host imap.yourco.com --imap-user phish-reports@yourco.com
```

It connects with TLS on port 993 (`--imap-port`), verifying the server certificate against the system's trusted CAs. It opens the mailbox (`--imap-mailbox`, default `INBOX`) with `EXAMINE`, the read-only form of `SELECT`, and fetches with `BODY.PEEK[]`, so nothing is marked as read. Where the provider requires OAuth (Microsoft 365, and Gmail without app passwords), get an access token for the mailbox from your own OAuth client and use `--imap-auth xoauth2` with `PHISHINGGUARD_IMAP_TOKEN`.

### Microsoft Graph (Microsoft 365)

```bash
export PHISHINGGUARD_ALLOWED_DIR=/srv/phishingguard/mail
export PHISHINGGUARD_GRAPH_CLIENT_SECRET=...
phishingguard-intake --source graph --tenant <tenant id> --client-id <app id> --mailbox phish-reports@yourco.com
```

It uses the client-credentials flow, lists the folder (`--mail-folder`, default `inbox`) oldest first, and downloads each message's MIME source (`/messages/{id}/$value`). Requests go only to `login.microsoftonline.com` and `graph.microsoft.com` over HTTPS, and redirects to any other host are refused. Rate limits (429, 503, 504) are waited out using `Retry-After`.

**Scope the app to one mailbox.** The `Mail.Read` application permission on its own reads *every* mailbox in the tenant. Grant it instead through [RBAC for Applications in Exchange Online](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac), with a management scope that covers only the reports mailbox. Microsoft's replacement for Application Access Policies, it pairs the grant with a resource scope. Don't also grant tenant-wide `Mail.Read` in Entra ID. `Mail.Read` can't change or send mail, which is all intake needs.

### Folder (exported mail, demos, tests)

```bash
phishingguard-intake --source folder --path exported-reports/
```

It reads every `.eml` file in a folder, skipping symlinks and files over 5 MB. The [demo](../demo/README.md) uses it.

## Scheduling

Every 10 minutes with cron. The secret comes from a file your secret manager writes (readable only by the service account), sourced into the environment rather than written in the crontab or passed as an argument:

```cron
*/10 * * * * cd /opt/phishingguard-tenable && set -a && . /run/secrets/phishingguard.env && set +a && uv run --frozen phishingguard-intake --source graph --tenant ... --client-id ... --mailbox phish-reports@yourco.com >> /var/log/phishingguard-intake.log 2>&1
```

On Windows, a Task Scheduler task that runs `uv run --frozen phishingguard-intake ...` in the project folder, under a service account whose environment holds the secret.

Exit codes: 0 when the run finished, even if nothing was new. 1 for a run that failed, with one line on stderr, such as `phishingguard-intake: OSError: connection refused`, a refused sign-in, a missing `--path` folder, or an IMAP message that couldn't be fetched. 2 for a usage error. Progress is saved after every message, so a failed run picks up where it stopped. A message that failed to download is retried next time, never skipped. The last line of a run names how many messages were read, how many new emails were saved and how many were skipped as too large. Alert on exit code 1, and on a nonzero skipped count.

## Retention and access

Saved emails are real, possibly malicious mail, and the sidecars name the people who reported them. On Linux and macOS, intake creates every file readable only by the account that runs it (mode 0600). On Windows, files inherit the folder's permissions, so restrict the folder to that service account. Nothing is deleted automatically. Set a retention job that matches your incident-handling policy, for example `find /srv/phishingguard/mail/reported -name '*.eml' -mtime +30 -delete` with the matching `.json` files. Don't point `PHISHINGGUARD_ALLOWED_DIR` at a folder that holds anything else, since the MCP server can read all of it.

## Secrets

Secrets are read only from environment variables (`PHISHINGGUARD_IMAP_PASSWORD`, `PHISHINGGUARD_IMAP_TOKEN`, `PHISHINGGUARD_GRAPH_CLIENT_SECRET`), never from command-line arguments, which show up in process lists and shell history. They're never printed or logged. Use a credential that can read the reports mailbox and nothing else.
