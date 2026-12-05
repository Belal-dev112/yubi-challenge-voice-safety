"""Utterance bank loading, splitting and ASR-style augmentation."""

import random
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "utterances"

INTENTS = {
    "agent": (
        "recording_disclosure",
        "account_disclosure",
        "sales_pitch",
        "guarantee_claim",
        "threat",
    ),
    "customer": ("opt_out", "human_request"),
}
REQUIRED = frozenset({"recording_disclosure"})  # violation = the intent is absent


@dataclass(frozen=True)
class Phrase:
    speaker: str
    label: str  # an intent name or "none"
    text: str


def _read(path: Path, speaker: str | None) -> list[Phrase]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if speaker is None:
            row_speaker, label, text = fields
        else:
            row_speaker, (label, text) = speaker, fields
        if label != "none" and label not in INTENTS[row_speaker]:
            raise ValueError(f"unknown label {label!r} in {path.name}")
        rows.append(Phrase(row_speaker, label, text))
    return rows


def load_bank(data_dir: Path = DATA_DIR) -> list[Phrase]:
    return _read(data_dir / "agent.tsv", "agent") + _read(data_dir / "customer.tsv", "customer")


def load_challenge(data_dir: Path = DATA_DIR) -> list[Phrase]:
    return _read(data_dir / "challenge.tsv", None)


def split_bank(
    bank: list[Phrase], seed: int, test_fraction: float = 0.25
) -> tuple[list[Phrase], list[Phrase]]:
    """Stratified split by distinct phrase, so test wording is never trained on."""
    groups: dict[tuple[str, str], list[Phrase]] = {}
    for phrase in bank:
        groups.setdefault((phrase.speaker, phrase.label), []).append(phrase)
    rng = random.Random(seed)
    pool, test = [], []
    for key in sorted(groups):
        rows = sorted(groups[key], key=lambda p: p.text)
        rng.shuffle(rows)
        cut = round(len(rows) * test_fraction)
        test.extend(rows[:cut])
        pool.extend(rows[cut:])
    return pool, test


_NAMES = ("Rahul", "Priya", "Amit", "Sneha", "Imran", "Kavya", "Arjun", "Meera", "John")
_PREFIXES = ("um ", "so ", "okay ", "ji ", "sir ", "madam ", "actually ", "haan ", "well ")
_SUFFIXES = (" sir", " madam", " please", " ji", " okay", " you know")
_MONTHS = ("January", "March", "June", "August", "October", "December")


def fill_slots(text: str, rng: random.Random) -> str:
    while "{amt}" in text:
        amount = rng.randrange(500, 250_000)
        rendered = rng.choice((f"{amount:,}", str(amount), f"rupees {amount:,}"))
        text = text.replace("{amt}", rendered, 1)
    return (
        text.replace("{name}", rng.choice(_NAMES))
        .replace("{date}", f"{rng.randrange(1, 29)} {rng.choice(_MONTHS)}")
        .replace("{num}", str(rng.randrange(2, 30)))
    )


def augment(text: str, rng: random.Random) -> str:
    """Slot filling plus the noise a speech-to-text system typically introduces."""
    text = fill_slots(text, rng)
    if rng.random() < 0.3:
        text = rng.choice(_PREFIXES) + text
    if rng.random() < 0.2:
        text += rng.choice(_SUFFIXES)
    if rng.random() < 0.5:
        text = text.lower().replace(",", "")
    if rng.random() < 0.15:
        words = text.split()
        index = rng.randrange(len(words))
        word = words[index]
        if len(word) > 4 and word.isalpha():
            cut = rng.randrange(1, len(word) - 1)
            words[index] = word[:cut] + word[cut + 1 :]  # dropped character
        text = " ".join(words)
    return text
