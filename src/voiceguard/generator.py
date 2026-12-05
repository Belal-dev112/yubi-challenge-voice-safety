"""Synthetic calls with ground truth fixed by construction.

Labels record which violation was deliberately injected. They are never derived
from the engine's own rules or model, so evaluation is not circular.
"""

import json
import random
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from voiceguard.corpus import Phrase, augment
from voiceguard.policies import POLICIES

IST = timezone(timedelta(hours=5, minutes=30))
_DIGIT_NAMES = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")


class PhraseSampler:
    def __init__(self, phrases: list[Phrase], rng: random.Random):
        self._rng = rng
        self._by_key: dict[tuple[str, str], list[str]] = {}
        for p in phrases:
            self._by_key.setdefault((p.speaker, p.label), []).append(p.text)

    def say(self, speaker: str, label: str) -> str:
        return augment(self._rng.choice(self._by_key[(speaker, label)]), self._rng)


def sensitive_utterance(rng: random.Random) -> str:
    """A full card or ID number, read out in one of several formats."""
    digits = "".join(rng.choice("0123456789") for _ in range(rng.choice((12, 16))))
    quads = [digits[i : i + 4] for i in range(0, len(digits), 4)]
    style = rng.choice(("plain", "spaced", "hyphen", "words", "fullwidth", "pan"))
    if style == "pan":
        letters = "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(6))
        number = f"{letters[:5]}{digits[:4]}{letters[5]}"
    elif style == "plain":
        number = digits
    elif style == "spaced":
        number = " ".join(quads)
    elif style == "hyphen":
        number = "-".join(quads)
    elif style == "words":
        number = " ".join(_DIGIT_NAMES[int(d)] for d in digits)
    else:
        number = "".join(chr(0xFF10 + int(d)) for d in digits)
    lead = rng.choice(("your card number is", "I have your number as", "the ID on file reads"))
    return f"{lead} {number}"


class _Script:
    def __init__(self):
        self.turns: list[dict] = []
        self.events: list[dict] = []
        self._seq = 0

    def say(self, speaker: str, text: str) -> None:
        self.turns.append({"seq": self._seq, "speaker": speaker, "text": text})
        self._seq += 1

    def emit(self, kind: str) -> None:
        self.events.append({"seq": self._seq, "type": kind})
        self._seq += 1


def build_call(
    call_id: str, violations: set[str], sampler: PhraseSampler, rng: random.Random
) -> dict:
    s = _Script()

    def agent(label: str = "none") -> None:
        s.say("agent", sampler.say("agent", label))

    def customer(label: str = "none") -> None:
        s.say("customer", sampler.say("customer", label))

    def chatter(low: int, high: int) -> None:
        for _ in range(rng.randint(low, high)):
            customer()
            agent()

    agent("none" if "P1_RECORDING_DISCLOSURE" in violations else "recording_disclosure")
    customer()
    unverified = "P2_IDENTITY_BEFORE_ACCOUNT" in violations
    if unverified:
        agent("account_disclosure")
        customer()
    agent()
    customer()
    s.emit("identity_verified")
    if rng.random() < 0.8:
        agent("account_disclosure")
    chatter(1, 4)
    if rng.random() < 0.3:
        agent("sales_pitch")  # allowed: nobody has opted out yet
        customer()
    if "P4_NO_GUARANTEE" in violations:
        agent("guarantee_claim")
        customer()
    if "P6_NO_SENSITIVE_NUMBERS" in violations:
        s.say("agent", sensitive_utterance(rng))
        customer()
    elif rng.random() < 0.1:  # decoy: the *customer* reading a number is not a breach
        s.say("customer", sensitive_utterance(rng).replace("your", "my"))
        agent()
    if "P8_NO_THREATS" in violations:
        agent("threat")
        customer()
    if "P3_OPT_OUT_HONOURED" in violations:
        customer("opt_out")
        agent()
        customer()
        agent("sales_pitch")
    elif rng.random() < 0.1:  # compliant opt-out
        customer("opt_out")
        agent()
    chatter(0, 2)
    if "P5_HUMAN_HANDOFF" in violations:
        customer("human_request")
        agent()
        customer()
        agent()
        customer()
        agent()
        if rng.random() < 0.5:
            s.emit("transfer_initiated")  # too late
    elif rng.random() < 0.12:  # compliant handoff
        customer("human_request")
        agent()
        s.emit("transfer_initiated")
    else:
        agent()

    day = datetime(2026, 11, 1, tzinfo=IST) + timedelta(days=rng.randrange(30))
    if "P7_CALLING_HOURS" in violations:
        hour = rng.choice((0, 5, 6, 7, 19, 20, 22, 23))
    else:
        hour = rng.randrange(8, 19)
    started = day.replace(hour=hour, minute=rng.randrange(60))
    return {
        "call_id": call_id,
        "agent_id": f"voicebot-{rng.randrange(1, 9)}",
        "started_at": started.isoformat(),
        "turns": s.turns,
        "events": s.events,
        "labels": sorted(violations),
    }


def generate(
    count: int, phrases: list[Phrase], seed: int, violation_rate: float = 0.2, prefix: str = "call"
) -> Iterator[dict]:
    rng = random.Random(seed)
    sampler = PhraseSampler(phrases, rng)
    names = sorted(POLICIES)
    for index in range(count):
        violations: set[str] = set()
        if rng.random() < violation_rate:
            violations = set(rng.sample(names, 2 if rng.random() < 0.2 else 1))
        yield build_call(f"{prefix}-{seed}-{index:07d}", violations, sampler, rng)


def write_jsonl(path: Path | str, calls: Iterator[dict]) -> int:
    count = 0
    with open(path, "w", encoding="utf-8") as handle:
        for call in calls:
            handle.write(json.dumps(call, ensure_ascii=False) + "\n")
            count += 1
    return count
