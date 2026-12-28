import re

from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS


SIGNALS = (
    (r"\b(urgent|immediately|within 24 hours|final warning|act now)\b", "Urgency language"),
    (r"\b(verify (your )?(account|password)|confirm (your )?identity|reset (your )?password|enter your password)\b", "Credential request"),
    (r"\b(account.{0,35}(suspended|locked|disabled)|suspended account)\b", "Account warning"),
    (r"\b(gift cards?|wire transfers?|send (the )?payment|bank details|banking details)\b", "Payment request"),
    ((r"\b(direct deposit|routing number|account number|(new|updated|changed?) (bank|banking|payment|remittance) "
      r"(details|information|info|account)|switched banks)\b"), "Payment detail change"),
    (r"https?://\S+", "Contains a link"),
)


# A Latin letter right next to a Cyrillic or Greek one ("p\u0430ypal"). Linear time:
# no nested or overlapping repetition, so long inputs can't trigger backtracking.
MIXED_SCRIPT = re.compile(r"[A-Za-z][\u0370-\u03ff\u0400-\u04ff]|[\u0370-\u03ff\u0400-\u04ff][A-Za-z]")


def hidden_characters(message):
    """Invisible characters, or a word mixing Latin with Cyrillic/Greek letters.
    The model normalizes these away, so this indicator keeps the tell visible."""
    from phishingguard.text import INVISIBLE
    return any(ord(c) in INVISIBLE for c in message) or bool(MIXED_SCRIPT.search(message))


def text_indicators(message):
    found = []
    for pattern, label in SIGNALS:
        if re.search(pattern, message, flags=re.IGNORECASE):
            found.append(label)
    if hidden_characters(message):
        found.append("Hidden or look-alike characters")
    return found


def top_phishing_terms(model, message, limit=5):
    if hasattr(model, "calibrated_classifiers_"):
        model = model.calibrated_classifiers_[0].estimator
    if hasattr(model, "estimator") and not hasattr(model, "named_steps"):
        model = model.estimator
    if not hasattr(model, "named_steps"):
        return []
    vectorizer = model.named_steps.get("tfidf", model.named_steps.get("features"))
    if vectorizer is None:
        return []
    classifier = model.named_steps["classifier"]
    from scipy.sparse import csr_matrix
    features = csr_matrix(vectorizer.transform([message]))
    terms = vectorizer.get_feature_names_out()
    if not hasattr(classifier, "coef_"):
        return []
    weights = classifier.coef_[0]
    contributions = []

    for index, value in zip(features.indices, features.data, strict=True):
        term = str(terms[index])
        if all(part in ENGLISH_STOP_WORDS for part in term.split()):
            continue
        contribution = float(value * weights[index])
        if contribution > 0:
            contributions.append((contribution, term))

    contributions.sort(reverse=True)
    return [term for _, term in contributions[:limit]]
