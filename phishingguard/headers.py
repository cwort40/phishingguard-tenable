"""Rule-based checks on a saved email's headers, links and attachments.

These complement the text model, which never sees any of this. They are
reported as separate findings, not folded into the model's probability, so
each one stays explainable. Only domain names and file extensions from the
email are echoed back (reduced to a safe character set), never free text,
so a finding can't carry instructions to an agent reading the result.
"""
import ipaddress
import re
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

SEVERITY = {"none": 0, "low": 1, "medium": 2, "high": 3}
URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"')\]]+")
DOMAIN_LIKE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]|$)")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "t.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id"}
RISKY_EXTENSIONS = {".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk",
                    ".iso", ".img", ".vhd", ".msi", ".ps1", ".jar", ".html", ".htm", ".shtml", ".svg", ".one",
                    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".zip", ".rar", ".7z", ".gz"}
SAFE_CHARS = re.compile(r"[^a-z0-9.\-]")


def safe(text, limit=80):
    return SAFE_CHARS.sub("", str(text).lower())[:limit]


def domain_of_address(value):
    address = parseaddr(str(value or ""))[1]
    return address.rsplit("@", 1)[-1].lower().strip(".") if "@" in address else ""


def registrable(domain):
    """Rough organizational domain: last two labels, or three for short second-level
    country domains such as example.co.uk. Good enough to compare senders."""
    labels = [label for label in domain.lower().strip(".").split(".") if label]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "ac", "gov", "org", "net", "edu"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def url_host(url):
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        parts = urlsplit(url)
        return parts, (parts.hostname or "").lower()
    except ValueError:
        return None, ""


def finding(check, severity, detail):
    return {"check": check, "severity": severity, "detail": detail}


def check_authentication(headers):
    found = []
    # The topmost Authentication-Results header is the one the receiving server added;
    # lower ones can be forged by the sender.
    results = headers.get_all("Authentication-Results") or []
    if not results:
        return found
    top = str(results[0]).lower()
    for method in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{method}=(\w+)", top)
        if match and match.group(1) in {"fail", "softfail", "permerror"}:
            severity = "high" if method == "dmarc" or match.group(1) == "fail" else "medium"
            found.append(finding(f"{method}_{match.group(1)}", severity,
                                 f"{method.upper()} result is {match.group(1)} in the receiving server's check"))
    return found


def check_sender(headers):
    found = []
    from_value = str(headers.get("From", "") or "")
    if not parseaddr(from_value)[1]:
        return [finding("missing_sender", "low", "the email has no sender address")]
    name, address = parseaddr(from_value)
    from_domain = domain_of_address(from_value)
    embedded = re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
    if from_domain and any(registrable(d) != registrable(from_domain) for d in embedded):
        found.append(finding("display_name_spoof", "high",
                             f"display name shows an address at {safe(embedded[0])} but the sender is {safe(from_domain)}"))
    for header, severity in (("Reply-To", "medium"), ("Return-Path", "low")):
        other = [d for d in (domain_of_address(a) for _, a in getaddresses(headers.get_all(header) or [])) if d]
        if from_domain and other and registrable(other[0]) != registrable(from_domain):
            found.append(finding(f"{header.lower().replace('-', '_')}_mismatch", severity,
                                 f"{header} goes to {safe(other[0])}, not the sender's domain {safe(from_domain)}"))
    return found


def check_internal_lookalike(headers, internal_domains):
    """An outside sender whose address uses the organization's name: j.smith.acme@freemail.example or
    acme-payroll.example when acme.example is yours. Needs the organization's own domains, so it runs
    only when they are configured (PHISHINGGUARD_INTERNAL_DOMAINS)."""
    from_value = str(headers.get("From", "") or "")
    address = parseaddr(from_value)[1].lower()
    from_domain = domain_of_address(from_value)
    if not internal_domains or not from_domain:
        return []
    ours = {registrable(domain) for domain in internal_domains}
    if registrable(from_domain) in ours:
        return []
    names = {domain.split(".")[0] for domain in ours if len(domain.split(".")[0]) >= 4}
    if any(name in address for name in names):
        return [finding("internal_lookalike_sender", "medium",
                        f"the sender {safe(from_domain)} isn't one of your domains but its address uses your "
                        "organization's name")]
    return []


def check_url(url):
    found = []
    parts, host = url_host(url)
    if parts is None:
        # Unparseable is not the same as clean: report it rather than skip the link.
        return [finding("malformed_link", "medium", "a link could not be parsed")]
    if parts.scheme in {"javascript", "data", "vbscript", "file"}:
        return [finding("script_link", "high", f"a link uses the {safe(parts.scheme)}: scheme")]
    if "@" in (parts.netloc or ""):
        found.append(finding("credentials_in_link", "high", f"a link hides its destination with @; it goes to {safe(host)}"))
    try:
        ipaddress.ip_address(host.strip("[]"))
        found.append(finding("ip_address_link", "medium", f"a link points to a bare IP address {safe(host)}"))
    except ValueError:
        pass
    if any(label.startswith("xn--") for label in host.split(".")):
        found.append(finding("punycode_link", "medium", f"a link uses an internationalized look-alike domain {safe(host)}"))
    if registrable(host) in SHORTENERS:
        found.append(finding("shortened_link", "low", f"a link goes through the shortener {safe(host)}"))
    return found


def check_links(parsed):
    found, seen = [], set()
    for text, href in parsed.links:
        for item in check_url(href):
            if item["check"] not in seen:
                found.append(item)
                seen.add(item["check"])
        shown = DOMAIN_LIKE.match(text.strip())
        _, real = url_host(href)
        if shown and real and registrable(shown.group(1)) != registrable(real) and "link_text_mismatch" not in seen:
            found.append(finding("link_text_mismatch", "high",
                                 f"link text shows {safe(shown.group(1))} but it goes to {safe(real)}"))
            seen.add("link_text_mismatch")
    for url in URL.findall(parsed.text):
        for item in check_url(url):
            if item["check"] not in seen:
                found.append(item)
                seen.add(item["check"])
    return found


def check_attachments(headers):
    found = []
    for part in headers.walk():
        name = part.get_filename()
        if not name:
            continue
        lowered = name.lower()
        extensions = re.findall(r"\.[a-z0-9]{1,5}", lowered)
        if extensions and extensions[-1] in RISKY_EXTENSIONS:
            double = len(extensions) >= 2 and extensions[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
            found.append(finding("risky_attachment", "high" if double or extensions[-1] in {".exe", ".scr", ".js", ".vbs", ".hta", ".lnk", ".iso", ".html", ".htm"} else "medium",
                                 f"attachment type {safe(extensions[-1])}" + (" disguised with a double extension" if double else "")))
    return found


def analyze(parsed, internal_domains=()):
    """Return (findings, overall severity) for a ParsedEmail from phishingguard.eml. internal_domains are
    the organization's own domains, for the checks that need them."""
    found = []
    if parsed.headers is not None:
        found += check_authentication(parsed.headers) + check_sender(parsed.headers) + check_attachments(parsed.headers)
        found += check_internal_lookalike(parsed.headers, internal_domains)
    found += check_links(parsed)
    overall = max((item["severity"] for item in found), key=SEVERITY.get, default="none")
    return found, overall
