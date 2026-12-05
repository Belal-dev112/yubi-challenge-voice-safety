"""Deterministic detection and redaction of sensitive numbers.

No model is involved: these are format properties, so they are checked with
linear-time patterns and fail towards review when the evidence is ambiguous.
"""

import re

from voiceguard.normalize import canonical

_DIGIT_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
    "shunya": "0", "ek": "1", "do": "2", "teen": "3", "char": "4", "chaar": "4",
    "paanch": "5", "panch": "5", "chhe": "6", "che": "6", "saat": "7",
    "aath": "8", "nau": "9",
}  # fmt: skip
_MULTIPLIERS = {"double": 2, "triple": 3}
_MIN_SPOKEN_DIGITS = 4

_WORD_OR_OTHER = re.compile(r"[A-Za-z]+|\d+|[^A-Za-z\d]+")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}[ \-]?\d{4}[ \-]?[A-Za-z](?![A-Za-z0-9])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}")
_DATE = re.compile(r"(?<!\d)(?:\d{1,2}[\-/.]\d{1,2}[\-/.](?:\d{4}|\d{2})|\d{4}-\d{2}-\d{2})(?!\d)")
# Card, Aadhaar and long account numbers: 12+ digits.
_STRICT_LONG = re.compile(r"(?<!\d)\d(?:[ \-.]{0,2}\d){11,}(?!\d)")
_LOOSE_LONG = re.compile(r"(?<!\d)\d(?:[ \-.,/]{0,3}\d){11,}(?!\d)")
_REDACTABLE = re.compile(r"\d(?:[ \-.,/]{0,3}\d){3,}")
_QUAD = re.compile(r"(?<![\d,.])\d{4}(?![\d]|[,.]\d)")
_MONEY_BEFORE = re.compile(r"(?:\brs\.?|\binr|₹|\brupees?|\brupaye)\s*$", re.IGNORECASE)
_MONEY_AFTER = re.compile(r"^\s*(?:rs\b|inr\b|rupees?\b|rupaye\b|percent\b|%)", re.IGNORECASE)


def spoken_to_digits(text: str) -> str:
    """Rewrite runs such as 'four one double one' into '4111'."""
    parts = _WORD_OR_OTHER.findall(text)
    out: list[str] = []
    i = 0
    while i < len(parts):
        digits, end = _read_run(parts, i)
        if len(digits) >= _MIN_SPOKEN_DIGITS:
            out.append(digits)
            i = end
        else:
            out.append(parts[i])
            i += 1
    return "".join(out)


def _read_run(parts: list[str], start: int) -> tuple[str, int]:
    """Longest run of digit words / digits beginning at parts[start]."""
    digits: list[str] = []
    saw_word = False
    repeat = 1
    i = end = start
    while i < len(parts):
        token = parts[i].lower()
        if token in _DIGIT_WORDS:
            digits.append(_DIGIT_WORDS[token] * repeat)
            saw_word, repeat, end = True, 1, i + 1
        elif token.isdigit():
            digits.append(token[0] * (repeat - 1) + token)
            repeat, end = 1, i + 1
        elif token in _MULTIPLIERS:
            repeat = _MULTIPLIERS[token]
        elif digits and not token.strip(" ,-."):
            pass  # separator inside a run
        else:
            break
        i += 1
    return ("".join(digits), end) if saw_word else ("", start)


def prepare(text: str) -> str:
    return spoken_to_digits(canonical(text))


def sensitive_level(prepared: str) -> int:
    """2 = definitely a sensitive number, 1 = ambiguous, 0 = none."""
    if _PAN.search(prepared):
        return 2
    masked = _DATE.sub(" | ", prepared)
    if _STRICT_LONG.search(masked):
        return 2
    if _LOOSE_LONG.search(masked):
        return 1
    return 0


def card_fragments(prepared: str) -> int:
    """Count isolated 4-digit groups that are not money, for split-number checks."""
    masked = _DATE.sub(" | ", prepared)
    count = 0
    for match in _QUAD.finditer(masked):
        if _MONEY_BEFORE.search(masked[: match.start()][-12:]):
            continue
        if _MONEY_AFTER.search(masked[match.end() :][:12]):
            continue
        count += 1
    return count


def redact(text: str) -> str:
    """Remove emails, PAN and every run of 4+ digits. Applied before persistence."""
    prepared = prepare(text)
    prepared = _EMAIL.sub("[EMAIL]", prepared)
    prepared = _PAN.sub("[PAN]", prepared)
    return _REDACTABLE.sub("[NUMBER]", prepared)
