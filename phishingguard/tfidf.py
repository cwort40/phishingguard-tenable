from sklearn.feature_extraction.text import TfidfVectorizer

from phishingguard.text import normalize_for_model


def make_vectorizer():
    # normalize_for_model replaces sklearn's own lowercase/strip_accents step and
    # also removes invisible characters and look-alike letters.
    return TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=50000,
        preprocessor=normalize_for_model,
        sublinear_tf=True,
    )
