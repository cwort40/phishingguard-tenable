"""Shared email formatting and conservative content fingerprints."""
import hashlib
import unicodedata

MAX_EMAIL_CHARACTERS = 200_000


def combine_email(subject, body):
    subject, body = str(subject or "").strip(), str(body or "").strip()
    if subject:
        return f"Subject: {subject}\n\n{body}".strip()
    return body


def normalized_text(text):
    return "".join(c for c in unicodedata.normalize("NFKC", str(text)).casefold() if c.isalnum())


def fingerprint(text):
    return hashlib.sha256(normalized_text(text).encode("utf-8")).hexdigest()


def file_digest(path):
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read_email_file(path):
    """Return subject and body text of a .eml (plain text, or visible HTML text) or a text file."""
    from pathlib import Path
    from phishingguard.eml import parse_file_bytes
    path = Path(path)
    return parse_file_bytes(path.read_bytes(), path.suffix).combined


# Characters that render as nothing (zero-width spaces and joiners, bidi controls,
# soft hyphen, BOM, Hangul fillers). Attackers insert them to split words
# ("pass\u200bword") so a word-based model never sees the word.
INVISIBLE = dict.fromkeys(map(ord, (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068"
    "\u2069\u206a\u206b\u206c\u206d\u206e\u206f\u3164\ufeff\uffa0")), None)

# Cyrillic and Greek letters that look like Latin ones ("p\u0430ypal" with a
# Cyrillic a). The model is English-only, so mapping them costs nothing real.
CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04cf\u0442\u043d\u043c\u043a\u0432"
    "\u0410\u0415\u041e\u0420\u0421\u0423\u0425\u0406\u0408\u0405\u0422\u041d\u041c\u041a\u0412"
    "\u03bf\u03b1\u03bd\u03c1\u03b9\u03ba\u03c4\u03c5\u039f\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u03a1\u03a4\u03a5\u03a7\u0396",
    "aeopcyxijsdltHmkB"
    "AEOPCYXIJSTHMKB"
    "oavpiktuOABEHIKMNPTYXZ",
)


def normalize_for_model(text):
    """What the vectorizers see: invisible characters removed, look-alike letters
    mapped to Latin, compatibility forms folded (NFKC turns fullwidth and
    mathematical letters into plain ones), accents stripped, lowercased."""
    text = unicodedata.normalize("NFKC", str(text)).translate(INVISIBLE).translate(CONFUSABLES)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return text.lower()
