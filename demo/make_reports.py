"""Write the demo's reported-phishing mailbox: six user reports, each carrying the suspicious email as
an attachment, the way a Report Phishing button sends it.

Everything is fictional. Senders, links and companies use reserved .example domains. Four of the
emails are phishing and two are legitimate mail that a careful employee reported anyway.

    python demo/make_reports.py                     # demo/reports/*.eml, Harborview Logistics people
    python demo/make_reports.py --map raj.patel@harborview.example=you@yourco.com ...

--map swaps a demo person's address for another one, in both the report and the email inside it.
Testers with a real Tenable One tenant use it to point the reports at accounts that exist there.
"""
import argparse
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPORTS_TO = "phish-reports@harborview.example"


def when(day, hour, minute):
    return format_datetime(datetime(2026, 12, day, hour, minute, tzinfo=timezone.utc))


EMAILS = [
    {"file": "report-01.eml", "reporter": "raj.patel@harborview.example", "reported": when(21, 8, 41),
     "from": "Harborview IT Helpdesk <it-helpdesk@harborview-mail.example>", "date": when(21, 8, 12),
     "auth": "spf=fail smtp.mailfrom=harborview-mail.example; dkim=none; dmarc=fail header.from=harborview-mail.example",
     "subject": "Mailbox storage full: sign in to keep receiving email",
     "text": ("Hello Raj,\n\nYour mailbox has reached 99% of its storage limit. Incoming messages will be rejected "
              "after 5:00 PM today. To keep receiving email, sign in and confirm your account so we can expand your "
              "storage:\n\nhttps://harborview-mail.example/owa/verify\n\nIf you do not confirm today, your mailbox "
              "will be suspended.\n\nHarborview IT Helpdesk"),
     "html_link": ("https://mail.harborview.example", "https://harborview-mail.example/owa/verify")},
    {"file": "report-02.eml", "reporter": "maria.lopez@harborview.example", "reported": when(21, 9, 5),
     "from": "Kestrel Supply Billing <billing@kestrel-supply-invoices.example>", "date": when(21, 7, 58),
     "reply_to": "accounts@kestrel-remit.example",
     "auth": "spf=pass smtp.mailfrom=kestrel-supply-invoices.example; dkim=none; dmarc=none",
     "subject": "Overdue invoice INV-20418: final notice before collections",
     "text": ("Hi Maria,\n\nOur records show invoice INV-20418 for $18,240.00 is now 45 days overdue. Please open "
              "the attached remittance document to review the balance and our updated bank details, and arrange "
              "payment today to avoid collections and a late fee.\n\nThe document is protected; enable editing "
              "when prompted.\n\nRegards,\nKestrel Supply Billing"),
     "attachment": ("Invoice_INV-20418.htm", b"<html><body><form action='https://kestrel-remit.example/pay'></form></body></html>")},
    {"file": "report-03.eml", "reporter": "dana.kim@harborview.example", "reported": when(21, 10, 30),
     "from": "Elena Brooks <elena.brooks.office@quickmail-box.example>", "date": when(21, 10, 2),
     "auth": "spf=pass smtp.mailfrom=quickmail-box.example; dkim=pass header.d=quickmail-box.example; dmarc=pass",
     "subject": "Quick favor",
     "text": ("Dana,\n\nAre you at your desk? I'm stuck in back-to-back board meetings and need a favor. I want to "
              "send thank-you gifts to a few clients today. Please buy six $200 gift cards, scratch off the backs "
              "and email me photos of the codes as soon as you have them. Keep this between us for now, it's a "
              "surprise. I'll make sure you're reimbursed.\n\nSent from my phone\nElena")},
    {"file": "report-04.eml", "reporter": "priya.shah@harborview.example", "reported": when(21, 11, 15),
     "from": "Jordan Alvarez <j.alvarez.harborview@mailbox-free.example>", "date": when(21, 11, 1),
     "auth": "spf=pass smtp.mailfrom=mailbox-free.example; dkim=pass header.d=mailbox-free.example; dmarc=pass",
     "subject": "Direct deposit change before Friday",
     "text": ("Hi Priya,\n\nI recently switched banks and need my direct deposit updated before this Friday's "
              "payroll. My new routing number is 026009555 and the account number is 7782019340. Please confirm "
              "once it's changed. I'm traveling and can't log in to the HR portal, so email is easiest.\n\n"
              "Thanks,\nJordan Alvarez\nWarehouse operations")},
    {"file": "report-05.eml", "reporter": "tomas.novak@harborview.example", "reported": when(21, 13, 2),
     "from": "Harborview People Team <people@harborview.example>", "date": when(21, 12, 40),
     "auth": "spf=pass smtp.mailfrom=harborview.example; dkim=pass header.d=harborview.example; dmarc=pass",
     "subject": "You've been nominated: Q4 Bright Spot award",
     "text": ("Hi Tomas,\n\nCongratulations! Your team nominated you for a Q4 Bright Spot award for keeping the "
              "warehouse scanners running through peak season. A $50 gift card has been added to your Kudos "
              "wallet; there's nothing you need to do. You can see it any time on the intranet under Benefits > "
              "Kudos.\n\nThanks for everything you do,\nThe People Team")},
    {"file": "report-06.eml", "reporter": "priya.shah@harborview.example", "reported": when(21, 14, 20),
     "from": "Harborview Facilities <facilities@harborview.example>", "date": when(21, 14, 0),
     "auth": "spf=pass smtp.mailfrom=harborview.example; dkim=pass header.d=harborview.example; dmarc=pass",
     "subject": "Agenda: office move planning, Thursday 10:00",
     "text": ("Hi Priya,\n\nThe agenda for Thursday's office move planning meeting is attached as a PDF. We'll go "
              "over the floor plan for the new site, the move weekend schedule and how desks will be assigned. "
              "The meeting is in Room 3B and on the usual video link in the calendar invite.\n\nSee you then,\n"
              "Facilities"),
     "attachment": ("Office_move_agenda.pdf", b"%PDF-1.7\n% fictional agenda\n")},
]


def build(spec, swap):
    reporter = swap.get(spec["reporter"], spec["reporter"])
    inner = EmailMessage(policy=policy.default)
    inner["Authentication-Results"] = f"mx.harborview.example; {spec['auth']}"
    inner["From"] = spec["from"]
    inner["To"] = reporter
    if spec.get("reply_to"):
        inner["Reply-To"] = spec["reply_to"]
    inner["Subject"] = spec["subject"]
    inner["Date"] = spec["date"]
    inner["Message-ID"] = f"<{spec['file'][:-4]}.inner@mail.example>"
    text = spec["text"]
    inner.set_content(text)
    if spec.get("html_link"):
        shown, target = spec["html_link"]
        html = "<p>" + "</p><p>".join(text.split("\n\n")).replace(target, f'<a href="{target}">{shown}</a>') + "</p>"
        inner.add_alternative(html, subtype="html")
    if spec.get("attachment"):
        name, data = spec["attachment"]
        maintype, subtype = ("text", "html") if name.endswith(".htm") else ("application", "pdf")
        inner.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)

    report = EmailMessage(policy=policy.default)
    report["From"] = reporter
    report["To"] = REPORTS_TO
    report["Subject"] = f"Reported: {spec['subject']}"
    report["Date"] = spec["reported"]
    report["Message-ID"] = f"<{spec['file'][:-4]}.report@harborview.example>"
    report.set_content("Reported with the Report Phishing button. The reported message is attached.")
    report.add_attachment(inner)
    return report.as_bytes(policy=policy.default)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default=str(HERE / "reports"))
    parser.add_argument("--map", action="append", default=[], metavar="DEMO=REAL",
                        help="replace a demo person's address, e.g. raj.patel@harborview.example=you@yourco.com")
    args = parser.parse_args()
    bad = [item for item in args.map if item.count("=") != 1 or "@" not in item]
    if bad:
        parser.error(f"--map takes demo-address=real-address, got {bad[0]!r}")
    swap = dict(item.split("=", 1) for item in args.map)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for spec in EMAILS:
        (out / spec["file"]).write_bytes(build(spec, swap))
    print(f"Wrote {len(EMAILS)} reports to {out}")


if __name__ == "__main__":
    main()
