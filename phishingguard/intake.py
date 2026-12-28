"""Pull user-reported emails from a mailbox into the folder PhishingGuard reads.

    phishingguard-intake --source imap   --imap-host imap.example.com --imap-user phish-reports@example.com
    phishingguard-intake --source graph  --tenant <id> --client-id <id> --mailbox phish-reports@example.com
    phishingguard-intake --source folder --path exported-reports/

Run it on a schedule (cron, Task Scheduler); the MCP server itself never goes
online. Each run:

  * reads the mailbox read-only: IMAP opens the folder with EXAMINE and fetches
    with BODY.PEEK, so nothing is marked read, moved or deleted; Graph needs only
    Mail.Read, scoped to the one mailbox (see docs/INTAKE.md);
  * unwraps reports: when a report carries the suspicious email as an attached
    message (Outlook's Report button, "forward as attachment"), the attached
    message is saved, and the report's sender is recorded as reported_by;
  * writes <sha256 prefix>.eml and a <same>.json sidecar into
    PHISHINGGUARD_ALLOWED_DIR/<--into> (default "reported"), never overwriting, so
    running it again skips what it already saved;
  * keeps a small state file there so the next run only asks for new messages.

Secrets come only from environment variables (PHISHINGGUARD_IMAP_PASSWORD or
PHISHINGGUARD_IMAP_TOKEN, PHISHINGGUARD_GRAPH_CLIENT_SECRET) and are never printed.
Standard library only.
"""
import argparse
import hashlib
import imaplib
import json
import os
import re
import ssl
import sys
import time
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from phishingguard.addresses import clean_address

MAX_MESSAGE_BYTES = 5_000_000


class IntakeError(Exception):
    """A failure the run must not paper over; reported on one line, exit code 1."""
STATE_FILE = ".intake_state.json"
GRAPH_HOSTS = {"login.microsoftonline.com", "graph.microsoft.com"}
ATTACHED_EML = re.compile(r"\.eml$", re.I)


# ---------------------------------------------------------------- saving

def output_folder(into):
    allowed = os.environ.get("PHISHINGGUARD_ALLOWED_DIR")
    if not allowed:
        raise SystemExit("Set PHISHINGGUARD_ALLOWED_DIR to the folder the MCP server reads; intake writes inside it.")
    root = Path(allowed).expanduser().resolve()
    folder = (root / into).resolve()
    if not folder.is_relative_to(root):
        raise SystemExit("--into must be a folder inside PHISHINGGUARD_ALLOWED_DIR.")
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def attached_messages(report):
    """Raw bytes of each email attached to a report, as message/rfc822 or as an .eml file."""
    found = []
    for part in report.walk():
        if part is report:
            continue
        if part.get_content_type() == "message/rfc822":
            payload = part.get_payload()
            inner = payload[0] if isinstance(payload, list) and payload else None
            if inner is not None:
                found.append(inner.as_bytes(policy=policy.default))
        elif part.get_content_disposition() == "attachment" and ATTACHED_EML.search(part.get_filename() or ""):
            data = part.get_payload(decode=True)
            if data:
                found.append(data)
    return found


def report_time(report):
    try:
        moment = parsedate_to_datetime(str(report.get("Date", "")))
    except (TypeError, ValueError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sender(report):
    addresses = getaddresses([str(value) for value in (report.get_all("From") or [])])
    return clean_address(addresses[0][1]) if addresses else None


def write_new(path, data):
    """Create path with data, refusing to overwrite or to follow a planted symlink."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def ingest(raw, folder, source):
    """Save the reported email(s) in one mailbox message. Returns the names written, or None when
    the message was skipped as too large (counted and reported by run)."""
    if len(raw) > MAX_MESSAGE_BYTES:
        return None
    report = BytesParser(policy=policy.default).parsebytes(raw)
    inner = [data for data in attached_messages(report) if len(data) <= MAX_MESSAGE_BYTES]
    details = {"reported_by": sender(report), "reported_at": report_time(report), "source": source}
    emails = [(data, True) for data in inner] or [(raw, False)]
    written = []
    for data, wrapped in emails:
        name = hashlib.sha256(data).hexdigest()[:24]
        target, sidecar = folder / f"{name}.eml", folder / f"{name}.json"
        record = {**details, "wrapped": wrapped}
        if not wrapped:
            # Sent straight to the mailbox: there is no separate reporter.
            record["reported_by"] = None
        if not os.path.lexists(target):
            write_new(target, data)
            written.append(target.name)
        if not os.path.lexists(sidecar):
            # The first report of an email wins; a later report of the same email adds nothing.
            write_new(sidecar, json.dumps(record, indent=2).encode("utf-8"))
    return written


def load_state(folder):
    try:
        return json.loads((folder / STATE_FILE).read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}


def save_state(folder, state):
    temporary = folder / (STATE_FILE + ".tmp")
    if os.path.lexists(temporary):
        temporary.unlink()
    write_new(temporary, json.dumps(state, indent=2).encode("utf-8"))
    temporary.replace(folder / STATE_FILE)


# ---------------------------------------------------------------- sources

def from_folder(path, limit):
    """Every .eml file in a local folder (an exported mailbox), in name order. Symlinks are skipped;
    oversized files are passed on as None so run() counts them as skipped."""
    folder = Path(path)
    if not folder.is_dir():
        raise IntakeError(f"--path {path} is not a folder")
    for file in sorted(folder.glob("*.eml"))[:limit]:
        if file.is_symlink() or not file.is_file():
            continue
        if file.stat().st_size > MAX_MESSAGE_BYTES:
            yield file.name, None
            continue
        yield file.name, file.read_bytes()


def imap_connect(host, port, user, auth):
    context = ssl.create_default_context()
    connection = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=60)
    if auth == "xoauth2":
        token = os.environ.get("PHISHINGGUARD_IMAP_TOKEN")
        if not token:
            raise SystemExit("Set PHISHINGGUARD_IMAP_TOKEN to an OAuth access token for the mailbox.")
        connection.authenticate("XOAUTH2", lambda _: f"user={user}\x01auth=Bearer {token}\x01\x01".encode())
    else:
        password = os.environ.get("PHISHINGGUARD_IMAP_PASSWORD")
        if not password:
            raise SystemExit("Set PHISHINGGUARD_IMAP_PASSWORD (an app password for the reports mailbox).")
        connection.login(user, password)
    return connection


def from_imap(connection, mailbox, state, limit):
    """New messages by UID, read-only. Updates state["imap"] with the last UID seen."""
    status, _ = connection.select(mailbox, readonly=True)  # EXAMINE: flags can't change
    if status != "OK":
        raise SystemExit(f"Could not open mailbox {mailbox!r} read-only.")
    _, data = connection.response("UIDVALIDITY")
    validity = data[0].decode() if data and data[0] else ""
    saved = state.get("imap", {})
    last = int(saved.get("last_uid", 0)) if saved.get("uidvalidity") == validity else 0
    status, data = connection.uid("SEARCH", None, f"UID {last + 1}:*")
    if status != "OK":
        raise SystemExit("IMAP search failed.")
    uids = [int(uid) for uid in (data[0] or b"").split() if int(uid) > last][:limit]
    for uid in uids:
        status, parts = connection.uid("FETCH", str(uid), "(BODY.PEEK[])")  # PEEK: not marked read
        raw = next((item[1] for item in parts or [] if isinstance(item, tuple) and len(item) > 1), None)
        if status != "OK" or not raw:
            # Stop rather than move past it: the state keeps this UID, so the next run retries it.
            raise IntakeError(f"could not fetch message UID {uid} ({status}); the next run will retry it")
        yield f"uid {uid}", raw
        state["imap"] = {"uidvalidity": validity, "last_uid": uid}


class GraphOnlyRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        graph_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


GRAPH_OPENER = build_opener(GraphOnlyRedirects)


def graph_url(url):
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in GRAPH_HOSTS:
        raise ValueError(f"refusing {url!r}: only HTTPS to {sorted(GRAPH_HOSTS)}")
    return url


def graph_request(url, data=None, token=None, max_bytes=MAX_MESSAGE_BYTES):
    headers = {"User-Agent": "phishingguard-intake/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(6):
        try:
            request = Request(graph_url(url), data=data, headers=headers)
            with GRAPH_OPENER.open(request, timeout=60) as response:  # nosec B310 (graph_url above)
                body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ValueError("response too large")
            return body
        except HTTPError as error:
            if error.code not in {429, 503, 504} or attempt == 5:
                raise
            try:
                delay = min(float(error.headers.get("Retry-After")), 120.0)
            except (TypeError, ValueError):
                delay = 10.0 * 2 ** attempt
            time.sleep(delay)


def graph_token(tenant, client_id):
    secret = os.environ.get("PHISHINGGUARD_GRAPH_CLIENT_SECRET")
    if not secret:
        raise SystemExit("Set PHISHINGGUARD_GRAPH_CLIENT_SECRET to the app registration's client secret.")
    body = urlencode({"client_id": client_id, "client_secret": secret, "grant_type": "client_credentials",
                      "scope": "https://graph.microsoft.com/.default"}).encode()
    url = f"https://login.microsoftonline.com/{quote(tenant, safe='')}/oauth2/v2.0/token"
    return json.loads(graph_request(url, data=body, max_bytes=100_000))["access_token"]


def from_graph(token, mailbox, folder_name, state, limit):
    """New messages in one mail folder, oldest first, as MIME. Updates state["graph"]."""
    since = state.get("graph", {}).get("received_after")
    base = f"https://graph.microsoft.com/v1.0/users/{quote(mailbox, safe='@')}/mailFolders/{quote(folder_name, safe='')}"
    query = {"$select": "id,receivedDateTime", "$orderby": "receivedDateTime asc", "$top": str(min(limit, 100))}
    if since:
        # ge, not gt: messages sharing the last timestamp are read again and skipped as duplicates.
        query["$filter"] = f"receivedDateTime ge {since}"
    url = f"{base}/messages?{urlencode(query)}"
    count = 0
    while url and count < limit:
        page = json.loads(graph_request(url, token=token, max_bytes=2_000_000))
        for item in page.get("value", []):
            if count >= limit:
                break
            message_id = str(item["id"])
            raw = graph_request(f"{base}/messages/{quote(message_id, safe='')}/$value", token=token)
            yield f"message {hashlib.sha256(message_id.encode()).hexdigest()[:12]}", raw
            state["graph"] = {"received_after": item["receivedDateTime"]}
            count += 1
        url = page.get("@odata.nextLink")


# ---------------------------------------------------------------- command line

def run(messages, folder, source, state):
    """Save every message; the state is written even if a message fails, so progress is kept."""
    saved = seen = skipped = 0
    try:
        for label, raw in messages:
            seen += 1
            names = None if raw is None else ingest(raw, folder, source)
            save_state(folder, state)
            if names is None:
                skipped += 1
                print(f"  {label}: SKIPPED, larger than {MAX_MESSAGE_BYTES // 1_000_000} MB", flush=True)
                continue
            saved += len(names)
            if names:
                print(f"  {label}: saved {', '.join(names)}", flush=True)
    finally:
        save_state(folder, state)
    note = f", {skipped} skipped as too large" if skipped else ""
    print(f"Done: {seen} messages read, {saved} new emails saved to {folder}{note}.", flush=True)
    return saved


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", choices=["imap", "graph", "folder"], required=True)
    parser.add_argument("--into", default="reported", help="subfolder of PHISHINGGUARD_ALLOWED_DIR to write to")
    parser.add_argument("--limit", type=int, default=200, help="most messages to read in one run")
    parser.add_argument("--path", help="folder source: a folder of .eml files")
    parser.add_argument("--imap-host")
    parser.add_argument("--imap-port", type=int, default=993)
    parser.add_argument("--imap-user")
    parser.add_argument("--imap-mailbox", default="INBOX")
    parser.add_argument("--imap-auth", choices=["password", "xoauth2"], default="password")
    parser.add_argument("--tenant")
    parser.add_argument("--client-id")
    parser.add_argument("--mailbox", help="graph source: the reports mailbox address")
    parser.add_argument("--mail-folder", default="inbox", help="graph source: folder id or well-known name")
    args = parser.parse_args(argv)
    limit = max(1, min(args.limit, 1000))
    folder = output_folder(args.into)
    state = load_state(folder)

    if args.source == "folder":
        if not args.path:
            parser.error("--source folder needs --path")
        run(from_folder(args.path, limit), folder, "folder", state)
    elif args.source == "imap":
        if not (args.imap_host and args.imap_user):
            parser.error("--source imap needs --imap-host and --imap-user")
        connection = imap_connect(args.imap_host, args.imap_port, args.imap_user, args.imap_auth)
        try:
            run(from_imap(connection, args.imap_mailbox, state, limit), folder, "imap", state)
        finally:
            try:
                connection.logout()
            except (imaplib.IMAP4.error, OSError):
                pass
    else:
        if not (args.tenant and args.client_id and args.mailbox):
            parser.error("--source graph needs --tenant, --client-id and --mailbox")
        token = graph_token(args.tenant, args.client_id)
        run(from_graph(token, args.mailbox, args.mail_folder, state, limit), folder, "graph", state)
    return 0


def cli():
    """Console entry point: expected failures (bad credentials, an unreachable server, a refused
    request) end with one line on stderr and exit code 1, not a traceback. Secrets never appear in
    these messages: they come from the environment and are only ever sent to the server."""
    try:
        return main()
    except (IntakeError, imaplib.IMAP4.error, OSError, ValueError, KeyError) as error:
        print(f"phishingguard-intake: {type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli())
