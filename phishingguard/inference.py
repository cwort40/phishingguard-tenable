import numpy as np

from phishingguard.risk import classification_label, risk_label
from phishingguard.signals import text_indicators, top_phishing_terms


from phishingguard.text import MAX_EMAIL_CHARACTERS, combine_email  # noqa: F401 (re-exported for callers)


WINDOW_WORDS, WINDOW_STRIDE = 50, 25


def windows(text, size=WINDOW_WORDS, stride=WINDOW_STRIDE):
    """Overlapping word windows of a long email (none for short emails)."""
    words = text.split()
    if len(words) <= size:
        return []
    starts = list(range(0, len(words) - size + 1, stride))
    if starts[-1] != len(words) - size:
        starts.append(len(words) - size)
    return [" ".join(words[i:i + size]) for i in starts]


def window_scores(model, texts):
    """Highest phishing probability over each text's windows (0 when it has none).
    Defends against padding a short phishing request with benign text."""
    pieces, owners = [], []
    for index, text in enumerate(texts):
        for piece in windows(text):
            pieces.append(piece)
            owners.append(index)
    best = np.zeros(len(texts))
    if pieces:
        scores = model.predict_proba(pieces)[:, 1]
        np.maximum.at(best, np.asarray(owners), scores)
    return best


def assess_email(model, message, threshold=0.5, window_threshold=None):
    message = message.strip()
    if not message:
        raise ValueError("Enter an email subject or body.")

    if len(message) > MAX_EMAIL_CHARACTERS:
        raise ValueError(f"Email exceeds the {MAX_EMAIL_CHARACTERS:,}-character limit.")

    probability = float(model.predict_proba([message])[0, 1])
    return {
        "classification": classification_label(probability, threshold),
        "calibrated": hasattr(model, "calibrated_classifiers_"),
        "risk": risk_label(probability),
        "probability": round(probability, 4),
        "indicators": text_indicators(message),
        "top_phishing_terms": top_phishing_terms(model, message),
        **suspicious_section(model, message, window_threshold),
    }


def suspicious_section(model, message, window_threshold):
    """Flag a 50-word stretch that scores as phishing on its own, even when benign
    padding pulls the whole email's score down. Reported separately so it never
    changes the classification or the false-positive budget of a profile."""
    if window_threshold is None:
        return {}
    best = float(window_scores(model, [message])[0])
    return {"suspicious_section": {"flagged": best >= window_threshold, "probability": round(best, 4),
                                   "threshold": round(float(window_threshold), 4)}}
