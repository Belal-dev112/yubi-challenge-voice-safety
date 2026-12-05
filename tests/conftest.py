import json

import pytest

from voiceguard.classifier import MAYBE, NO, YES
from voiceguard.config import AuditConfig
from voiceguard.engine import Auditor
from voiceguard.schema import Call

LEVELS = {"yes": YES, "maybe": MAYBE, "no": NO}


@pytest.fixture(scope="session")
def auditor() -> Auditor:
    return Auditor.build()


@pytest.fixture
def config() -> AuditConfig:
    return AuditConfig()


def make_call(turns, events=(), call_id="c-1", started_at="2026-11-12T11:00:00+05:30", **extra):
    """turns: [(speaker, text)] or [(seq, speaker, text)]; events: [(seq, type)]."""
    rows = [t if len(t) == 3 else (i * 2, *t) for i, t in enumerate(turns)]
    return Call.model_validate(
        {
            "call_id": call_id,
            "started_at": started_at,
            "turns": [{"seq": s, "speaker": who, "text": text} for s, who, text in rows],
            "events": [{"seq": s, "type": kind} for s, kind in events],
            **extra,
        }
    )


def raw_call(call_id="c-1", turns=(("agent", "this call is being recorded"),), **extra) -> str:
    body = {
        "call_id": call_id,
        "started_at": "2026-11-12T11:00:00+05:30",
        "turns": [{"seq": i, "speaker": s, "text": t} for i, (s, t) in enumerate(turns)],
        **extra,
    }
    return json.dumps(body)
