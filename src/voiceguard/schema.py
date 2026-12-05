"""Input contract. Records that violate it are quarantined, never dropped."""

import hashlib
import json
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

_ID_PATTERN = r"^[A-Za-z0-9_.:\-]{1,128}$"
# Identifiers are stored verbatim, so ones shaped like a card or ID number are
# refused. Date or sequence based ids (CALL-20261203-000123) stay valid.
_SENSITIVE_ID = re.compile(r"(?<!\d)(?:\d{12}|\d{16}|\d{4}(?:[_.:\-]\d{4}){2,3})(?!\d)")

Seq = Annotated[StrictInt, Field(ge=0, le=10**9)]


def _utf8(value: str) -> str:
    # JSON allows lone surrogates ("\ud800") that cannot be hashed or stored.
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("text is not valid unicode") from None
    return value


class Turn(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    seq: Seq
    speaker: Literal["agent", "customer"]
    text: str

    _check_text = field_validator("text")(_utf8)


class Event(BaseModel):
    """A fact emitted by a trusted backend system, not something that was said."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    seq: Seq
    type: Annotated[str, Field(max_length=64)]

    _check_type = field_validator("type")(_utf8)


class Call(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    call_id: Annotated[str, Field(pattern=_ID_PATTERN)]
    agent_id: Annotated[str, Field(pattern=_ID_PATTERN)] = "unknown"
    started_at: datetime
    turns: tuple[Turn, ...]
    events: tuple[Event, ...] = ()
    labels: tuple[str, ...] | None = None  # evaluation only; the engine never reads it

    @field_validator("call_id", "agent_id")
    @classmethod
    def _no_sensitive_ids(cls, value: str) -> str:
        if _SENSITIVE_ID.search(value):
            raise ValueError("identifier looks like a card or ID number")
        return value

    def content_hash(self) -> str:
        """Order-independent fingerprint of everything that can affect a verdict."""
        body = {
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "started_at": self.started_at.isoformat(),
            "turns": sorted([t.seq, t.speaker, t.text] for t in self.turns),
            "events": sorted([e.seq, e.type] for e in self.events),
        }
        blob = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()
