"""Parse saved emails safely: plain text, visible HTML text and links, headers.

Nothing is rendered, executed or fetched. HTML is reduced to its visible text
and the links it contains; scripts, styles and attachments are skipped.
"""
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser

from phishingguard.text import combine_email

SKIP_TAGS = {"script", "style", "head", "title", "noscript", "template"}
BLOCK_TAGS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "table", "section"}


@dataclass
class ParsedEmail:
    subject: str = ""
    text: str = ""
    links: list = field(default_factory=list)   # (visible text, href) from HTML parts
    headers: object = None                       # EmailMessage, or None for plain .txt input
    html_only: bool = False

    @property
    def combined(self):
        return combine_email(self.subject, self.text)


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.links, self._skip, self._href, self._anchor = [], [], 0, None, []

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS:
            self._skip += 1
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((" ".join("".join(self._anchor).split()), self._href.strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor.append(data)


def html_to_text(html):
    parser = _HTMLText()
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError, IndexError):
        # Malformed HTML: keep whatever was parsed before the error.
        parser.parts.append("\n")
    lines = (" ".join(line.split()) for line in "".join(parser.parts).splitlines())
    return "\n".join(line for line in lines if line), parser.links


def _content(part):
    try:
        return part.get_content()
    except (LookupError, UnicodeError, ValueError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_eml_bytes(data):
    message: EmailMessage = BytesParser(policy=policy.default).parsebytes(data)
    subject = str(message.get("Subject", "") or "")
    plain = html = None
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        kind = part.get_content_type()
        if kind == "text/plain" and plain is None:
            plain = _content(part)
        elif kind == "text/html" and html is None:
            html = _content(part)
    links = []
    if html is not None:
        html_text, links = html_to_text(html)
    if plain is not None and plain.strip():
        return ParsedEmail(subject, plain.strip(), links, message)
    if html is not None:
        return ParsedEmail(subject, html_text, links, message, html_only=True)
    return ParsedEmail(subject, "", links, message)


def parse_file_bytes(data, suffix):
    if suffix.lower() == ".eml":
        return parse_eml_bytes(data)
    return ParsedEmail(text=data.decode("utf-8", errors="replace").strip())
