"""SQLite audit log with idempotent, order-independent writes.

A revision is keyed by (call_id, content_hash, engine_version) and written with
INSERT OR IGNORE, so redelivery cannot audit anything twice. The effective
verdict of a call is the maximum over its revisions, raised to at least REVIEW
when the same call_id arrived with differing content. Maximum and set union are
commutative, associative and idempotent: any delivery order, with any amount of
duplication, converges to the same state.
"""

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import asdict
from pathlib import Path

from voiceguard.engine import REVIEW, CallResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS revisions (
    call_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    verdict INTEGER NOT NULL CHECK (verdict IN (0, 1, 2)),
    priority REAL NOT NULL,
    findings TEXT NOT NULL,
    turns TEXT NOT NULL,
    PRIMARY KEY (engine_version, call_id, content_hash)
);
CREATE TABLE IF NOT EXISTS quarantine (
    record_hash TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (engine_version, record_hash)
);
"""


class AuditStore:
    """Single-writer store; only the pipeline's parent process writes."""

    def __init__(self, path: Path | str):
        self._db = sqlite3.connect(str(path))
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "AuditStore":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def known_keys(self, version: str) -> set[tuple[str, str]]:
        rows = self._db.execute(
            "SELECT call_id, content_hash FROM revisions WHERE engine_version = ?", (version,)
        )
        return set(rows)

    def add_results(self, results: Iterable[CallResult], version: str) -> int:
        """Atomically store a batch; returns how many rows were actually new."""
        rows = [
            (
                r.call_id,
                r.content_hash,
                version,
                r.agent_id,
                r.started_at,
                r.verdict,
                r.priority,
                json.dumps([asdict(f) for f in r.findings]),
                json.dumps(r.turns),
            )  # fmt: skip
            for r in results
        ]
        before = self._db.total_changes
        with self._db:
            self._db.executemany("INSERT OR IGNORE INTO revisions VALUES (?,?,?,?,?,?,?,?,?)", rows)
        return self._db.total_changes - before

    def quarantine(self, record_hash: str, version: str, line_no: int, reason: str) -> bool:
        with self._db:
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO quarantine VALUES (?,?,?,?)",
                (record_hash, version, line_no, reason),
            )
        return cursor.rowcount == 1

    def calls(self, version: str) -> Iterator[dict]:
        """Effective verdict per call_id, sorted by call_id."""
        rows = self._db.execute(
            "SELECT call_id, content_hash, agent_id, started_at, verdict, findings, turns, "
            "priority "
            "FROM revisions WHERE engine_version = ? ORDER BY call_id, content_hash",
            (version,),
        )
        group: list[tuple] = []
        for row in rows:
            if group and row[0] != group[0][0]:
                yield _merge(group)
                group = []
            group.append(row)
        if group:
            yield _merge(group)

    def quarantined(self, version: str) -> list[tuple[str, int, str]]:
        return list(
            self._db.execute(
                "SELECT record_hash, line_no, reason FROM quarantine "
                "WHERE engine_version = ? ORDER BY line_no, record_hash",
                (version,),
            )
        )

    def state_digest(self, version: str) -> str:
        """Fingerprint of the audit outcome, independent of insertion order."""
        digest = hashlib.sha256()
        for call in self.calls(version):
            digest.update(json.dumps(call, sort_keys=True).encode())
        for record_hash, _, reason in sorted(self.quarantined(version), key=lambda r: r[0]):
            digest.update(f"{record_hash}|{reason}".encode())
        return digest.hexdigest()


def _merge(group: list[tuple]) -> dict:
    # The worst revision is displayed; ties are broken by content hash.
    worst = max(group, key=lambda r: (r[4], r[1]))
    conflicting = len(group) > 1
    return {
        "call_id": worst[0],
        "agent_id": worst[2],
        "started_at": worst[3],
        "verdict": max(worst[4], REVIEW) if conflicting else worst[4],
        "priority": 1.0 if conflicting else worst[7],
        "revisions": len(group),
        "findings": json.loads(worst[5]),
        "turns": json.loads(worst[6]),
    }
