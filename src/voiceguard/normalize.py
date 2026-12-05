"""Text canonicalisation that undoes common transcription noise and evasion."""

import re
import unicodedata

# Cyrillic and Greek letters that render like Latin ones.
_CONFUSABLES = str.maketrans(
    "аеорсухіѕјһοαειАВЕКМНОРСТХ",
    "aeopcyxisjhoaeiABEKMHOPCTX",
)
_SPACED_LETTERS = re.compile(r"(?<![a-z0-9])(?:[a-z][ .\-_*]){3,}[a-z](?![a-z0-9])")
_SEPARATORS = re.compile(r"[ .\-_*]")
_TOKEN = re.compile(r"[a-z0-9]+")
_LEET = str.maketrans("013457", "oieast")
_WHITESPACE = re.compile(r"\s+")


def canonical(text: str) -> str:
    """Unicode-level cleanup that preserves case and digits (used for PII checks)."""
    text = unicodedata.normalize("NFKC", text)
    out = []
    for ch in text:
        category = unicodedata.category(ch)
        if ch.isspace():
            out.append(" ")
        elif category in ("Cc", "Cf", "Cs"):  # zero-width and control characters
            continue
        elif category == "Nd":  # digits from any script become ASCII
            out.append(str(unicodedata.decimal(ch)))
        else:
            out.append(ch)
    cleaned = "".join(out).translate(_CONFUSABLES)
    return _WHITESPACE.sub(" ", cleaned).strip()


def _unleet(match: re.Match) -> str:
    token = match.group()
    letters = sum(c.isalpha() for c in token)
    digits = len(token) - letters
    if digits and letters >= digits:
        return token.translate(_LEET)
    return token


def for_classifier(text: str) -> str:
    """Aggressive folding used only to feed the intent model."""
    lowered = canonical(text).lower()
    joined = _SPACED_LETTERS.sub(lambda m: _SEPARATORS.sub("", m.group()), lowered)
    return _TOKEN.sub(_unleet, joined)
