import hashlib
import json
import os
import sys
from email import message_from_bytes, policy
from email.message import EmailMessage

import pytest

from phishguard import intake


def phish_bytes(subject="Your mailbox is full", to="maria@harborview.example"):
    message = EmailMessage()
    message["From"] = "IT Desk <it-desk@harborview-support.example>"
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = "Mon, 21 Dec 2026 09:15:00 +0000"
    message.set_content("Sign in at https://harborview-support.example/login to keep receiving email.")
    return message.as_bytes(policy=policy.default)


def report_with_attachment(inner, as_eml_file=False):
    report = EmailMessage()
    report["From"] = "Maria Lopez <Maria@Harborview.example>"
    report["To"] = "phish-reports@harborview.example"
    report["Subject"] = "Reported: suspicious email"
    report["Date"] = "Mon, 21 Dec 2026 10:02:30 -0500"
    report.set_content("This looks like phishing.")
    if as_eml_file:
        report.add_attachment(inner, maintype="application", subtype="octet-stream", filename="suspicious.eml")
    else:
        report.add_attachment(message_from_bytes(inner, policy=policy.default))
    return report.as_bytes(policy=policy.default)


@pytest.fixture()
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_ALLOWED_DIR", str(tmp_path / "allowed"))
    return intake.output_folder("reported")


def saved(folder):
    emls = sorted(folder.glob("*.eml"))
    return emls, [json.loads(p.with_suffix(".json").read_text()) for p in emls]


def test_report_with_attached_message_saves_the_attachment_and_the_reporter(folder):
    names = intake.ingest(report_with_attachment(phish_bytes()), folder, "imap")
    emls, sidecars = saved(folder)
    assert len(names) == 1 and len(emls) == 1
    assert b"Your mailbox is full" in emls[0].read_bytes()
    assert b"This looks like phishing" not in emls[0].read_bytes()
    assert sidecars[0] == {"reported_by": "maria@harborview.example", "reported_at": "2026-12-21T15:02:30Z",
                           "source": "imap", "wrapped": True}


def test_attached_eml_file_is_kept_byte_for_byte(folder):
    inner = phish_bytes()
    intake.ingest(report_with_attachment(inner, as_eml_file=True), folder, "graph")
    emls, sidecars = saved(folder)
    assert emls[0].read_bytes() == inner and sidecars[0]["wrapped"] is True


def test_email_sent_straight_to_the_mailbox_has_no_reporter(folder):
    raw = phish_bytes()
    intake.ingest(raw, folder, "folder")
    emls, sidecars = saved(folder)
    assert emls[0].read_bytes() == raw
    assert sidecars[0]["reported_by"] is None and sidecars[0]["wrapped"] is False


def test_running_again_saves_nothing_new(folder):
    raw = report_with_attachment(phish_bytes())
    assert intake.ingest(raw, folder, "imap")
    assert intake.ingest(raw, folder, "imap") == []
    assert len(list(folder.glob("*.eml"))) == 1


def test_a_planted_symlink_is_not_followed(folder, tmp_path):
    raw = phish_bytes()
    name = hashlib.sha256(raw).hexdigest()[:24]
    outside = tmp_path / "outside.txt"
    os.symlink(outside, folder / f"{name}.eml")
    intake.ingest(raw, folder, "folder")
    assert not outside.exists()


def test_oversized_messages_are_skipped(folder, monkeypatch):
    monkeypatch.setattr(intake, "MAX_MESSAGE_BYTES", 100)
    assert intake.ingest(phish_bytes(), folder, "folder") == []
    assert not list(folder.iterdir())


def test_output_must_stay_inside_the_allowed_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_ALLOWED_DIR", str(tmp_path / "allowed"))
    with pytest.raises(SystemExit):
        intake.output_folder("../elsewhere")
    monkeypatch.delenv("PHISHGUARD_ALLOWED_DIR")
    with pytest.raises(SystemExit):
        intake.output_folder("reported")


class FakeIMAP:
    """Records calls; serves messages by UID."""

    def __init__(self, messages, uidvalidity="7"):
        self.messages, self.uidvalidity, self.calls = messages, uidvalidity, []

    def select(self, mailbox, readonly=False):
        self.calls.append(("select", mailbox, readonly))
        return "OK", [b"3"]

    def response(self, code):
        return code, [self.uidvalidity.encode()]

    def uid(self, command, *args):
        self.calls.append((command, args))
        if command == "SEARCH":
            first = int(args[1].split()[1].split(":")[0])
            return "OK", [" ".join(str(u) for u in sorted(self.messages) if u >= first).encode()]
        uid = int(args[0])
        return "OK", [(f"{uid} (BODY[] {{1}}".encode(), self.messages[uid]), b")"]


def test_imap_reads_only_new_messages_without_changing_flags(folder):
    server = FakeIMAP({3: phish_bytes("one"), 4: phish_bytes("two")})
    state = {}
    intake.run(intake.from_imap(server, "INBOX", state, 50), folder, "imap", state)
    assert ("select", "INBOX", True) in server.calls
    fetches = [c for c in server.calls if c[0] == "FETCH"]
    assert fetches and all(c[1][1] == "(BODY.PEEK[])" for c in fetches)
    assert state["imap"] == {"uidvalidity": "7", "last_uid": 4}
    assert len(list(folder.glob("*.eml"))) == 2

    server.messages[5] = phish_bytes("three")
    later = FakeIMAP(server.messages)
    intake.run(intake.from_imap(later, "INBOX", intake.load_state(folder), 50), folder, "imap",
               intake.load_state(folder))
    assert [c[1][0] for c in later.calls if c[0] == "FETCH"] == ["5"]


def test_imap_starts_over_when_uidvalidity_changes(folder):
    state = {"imap": {"uidvalidity": "7", "last_uid": 9}}
    server = FakeIMAP({1: phish_bytes("renumbered")}, uidvalidity="8")
    list(intake.from_imap(server, "INBOX", state, 50))
    assert state["imap"] == {"uidvalidity": "8", "last_uid": 1}


def test_graph_reads_mime_and_remembers_where_it_stopped(folder, monkeypatch):
    calls = []
    listing = {"value": [{"id": "AAMk=1", "receivedDateTime": "2026-12-21T10:00:00Z"},
                         {"id": "AAMk=2", "receivedDateTime": "2026-12-21T11:00:00Z"}]}

    def fake(url, data=None, token=None, max_bytes=None):
        calls.append(url)
        assert token == "t"
        if "/messages?" in url:
            return json.dumps(listing).encode()
        return report_with_attachment(phish_bytes(url[-12:]))

    monkeypatch.setattr(intake, "graph_request", fake)
    state = {}
    intake.run(intake.from_graph("t", "phish-reports@harborview.example", "inbox", state, 50), folder, "graph",
               state)
    assert state["graph"] == {"received_after": "2026-12-21T11:00:00Z"}
    assert calls[0].startswith("https://graph.microsoft.com/v1.0/users/phish-reports@harborview.example/")
    assert all(url.endswith("/$value") for url in calls[1:]) and len(calls) == 3
    assert len(list(folder.glob("*.eml"))) == 2

    calls.clear()
    list(intake.from_graph("t", "phish-reports@harborview.example", "inbox", state, 50))
    assert "receivedDateTime+ge+2026-12-21T11%3A00%3A00Z" in calls[0]


def test_graph_refuses_other_hosts():
    with pytest.raises(ValueError):
        intake.graph_url("https://evil.example/v1.0/me")
    with pytest.raises(ValueError):
        intake.graph_url("http://graph.microsoft.com/v1.0/me")


def test_secrets_come_from_the_environment(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_GRAPH_CLIENT_SECRET", raising=False)
    with pytest.raises(SystemExit, match="PHISHGUARD_GRAPH_CLIENT_SECRET"):
        intake.graph_token("tenant", "client")


def test_folder_source_command_line(tmp_path, monkeypatch, capsys):
    exported = tmp_path / "exported"
    exported.mkdir()
    (exported / "a.eml").write_bytes(report_with_attachment(phish_bytes()))
    monkeypatch.setenv("PHISHGUARD_ALLOWED_DIR", str(tmp_path / "allowed"))
    assert intake.main(["--source", "folder", "--path", str(exported)]) == 0
    assert "1 new emails saved" in capsys.readouterr().out
    assert (tmp_path / "allowed" / "reported" / intake.STATE_FILE).is_file()


def test_command_line_failures_are_one_line_with_exit_code_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PHISHGUARD_ALLOWED_DIR", str(tmp_path / "allowed"))
    monkeypatch.setenv("PHISHGUARD_IMAP_PASSWORD", "s3cret-value")

    def refuse(*args, **kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(intake.imaplib, "IMAP4_SSL", refuse)
    monkeypatch.setattr(sys, "argv", ["phishguard-intake", "--source", "imap", "--imap-host", "imap.example",
                                      "--imap-user", "reports@example.com"])
    assert intake.cli() == 1
    err = capsys.readouterr().err
    assert err.startswith("phishguard-intake: OSError: connection refused") and "s3cret" not in err
    with pytest.raises(SystemExit) as usage:
        intake.main(["--source", "imap"])
    assert usage.value.code == 2
