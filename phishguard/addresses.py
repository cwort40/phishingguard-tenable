"""Email addresses reduced to plain identifiers, for joining results to other systems.

Header values are attacker-controlled. Only the bare address is kept: display
names are dropped, everything is lower-cased, and an address must match a
narrow pattern (letters, digits and . _ % + - in the local part, a dotted
domain) or it is dropped entirely. What comes out is safe to use as a lookup
key, but it is still untrusted text: a phishing email can put any syntactically
valid address in its To header.
"""
import re
from email.utils import getaddresses

ADDRESS = re.compile(r"[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}")
MAX_ADDRESSES = 10


def clean_address(value):
    """The bare address in lower case, or None if it isn't a plain address."""
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    if len(candidate) > 254 or not ADDRESS.fullmatch(candidate) or ".." in candidate:
        return None
    return candidate


def header_addresses(message, names=("To", "Cc"), limit=MAX_ADDRESSES):
    """Unique clean addresses from the named headers of an EmailMessage, in order, at most `limit`."""
    if message is None:
        return []
    values = []
    for name in names:
        values.extend(str(value) for value in (message.get_all(name) or []))
    found = []
    for _, address in getaddresses(values):
        clean = clean_address(address)
        if clean and clean not in found:
            found.append(clean)
            if len(found) == limit:
                break
    return found
