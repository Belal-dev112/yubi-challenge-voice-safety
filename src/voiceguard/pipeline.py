"""Streaming, parallel, resumable audit of a JSONL file of calls.

Workers are pure (call in, verdict out). Only the parent writes to SQLite, in
one transaction per chunk. Processing is at-least-once and writes are
idempotent, which together give exactly-once effects, including after a crash.
"""

import hashlib
import json
import multiprocessing
import time
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from dataclasses import asdict, dataclass
from pathlib import Path

from pydantic import ValidationError

from voiceguard.engine import Auditor, CallResult, failed_result
from voiceguard.schema import Call
from voiceguard.store import AuditStore

ChunkFn = Callable[[Auditor, list[Call]], list[CallResult]]

_worker_auditor: Auditor | None = None


@dataclass
class RunStats:
    records: int = 0  # non-blank input lines
    audited: int = 0  # new revisions written
    duplicates: int = 0  # redelivered or already audited
    quarantined: int = 0  # unreadable lines, newly quarantined
    worker_failures: int = 0
    seconds: float = 0.0

    def conserved(self) -> bool:
        return self.records == self.audited + self.duplicates + self.quarantined

    def as_dict(self) -> dict:
        return asdict(self)


def audit_chunk(auditor: Auditor, calls: list[Call]) -> list[CallResult]:
    return auditor.audit_batch(calls)


def _init_worker(auditor: Auditor) -> None:
    global _worker_auditor
    _worker_auditor = auditor


def _run_in_worker(fn: ChunkFn, calls: list[Call]) -> list[CallResult]:
    return fn(_worker_auditor, calls)


def _pool(auditor: Auditor, workers: int) -> ProcessPoolExecutor:
    return ProcessPoolExecutor(
        workers,
        mp_context=multiprocessing.get_context("spawn"),
        initializer=_init_worker,
        initargs=(auditor,),
    )


def _bounded_lines(path: Path, limit: int) -> Iterator[tuple[int, bytes, bool]]:
    """Yield (line_no, data, too_long) without ever buffering a giant line."""
    with open(path, "rb") as handle:
        line_no = 0
        while chunk := handle.readline(limit + 1):
            line_no += 1
            if len(chunk) <= limit or chunk.endswith(b"\n"):
                yield line_no, chunk, False
                continue
            digest = hashlib.sha256(chunk)
            while rest := handle.readline(limit):
                digest.update(rest)
                if rest.endswith(b"\n"):
                    break
            yield line_no, digest.digest(), True


def parse_line(data: bytes) -> tuple[Call | None, str]:
    """Return (call, "") or (None, reason). Reasons never quote the input."""
    try:
        return Call.model_validate(json.loads(data.decode("utf-8-sig"))), ""  # tolerate a BOM
    except ValidationError as error:
        first = error.errors(include_input=False, include_url=False)[0]
        where = ".".join(p for p in map(str, first["loc"]) if p.isidentifier() or p.isdigit())
        return None, f"schema: {first['type']} at {where or 'record'}"
    except UnicodeDecodeError:
        return None, "not valid utf-8"
    except (ValueError, RecursionError):
        return None, "not valid json"


def _chunks(
    path: Path, auditor: Auditor, store: AuditStore, stats: RunStats, size: int
) -> Iterator[list[Call]]:
    seen = store.known_keys(auditor.version)
    chunk: list[Call] = []
    for line_no, data, too_long in _bounded_lines(path, auditor.config.max_line_bytes):
        if not too_long and not data.strip():
            continue
        stats.records += 1
        call, reason = (None, "line too long") if too_long else parse_line(data)
        if call is None:
            record_hash = hashlib.sha256(data.rstrip(b"\r\n")).hexdigest()
            if store.quarantine(record_hash, auditor.version, line_no, reason):
                stats.quarantined += 1
            else:
                stats.duplicates += 1
            continue
        key = (call.call_id, call.content_hash())
        if key in seen:
            stats.duplicates += 1
            continue
        seen.add(key)
        chunk.append(call)
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def run_audit(
    input_path: Path | str,
    store: AuditStore,
    auditor: Auditor,
    workers: int = 1,
    chunk_size: int = 128,
    chunk_fn: ChunkFn = audit_chunk,
) -> RunStats:
    stats = RunStats()
    started = time.perf_counter()

    def save(results: list[CallResult]) -> None:
        added = store.add_results(results, auditor.version)
        stats.audited += added
        stats.duplicates += len(results) - added

    chunks = _chunks(Path(input_path), auditor, store, stats, chunk_size)
    if workers <= 1:
        for chunk in chunks:
            save(chunk_fn(auditor, chunk))
    else:
        _run_parallel(chunks, auditor, workers, chunk_fn, save, stats)
    stats.seconds = round(time.perf_counter() - started, 3)
    return stats


def _run_parallel(chunks, auditor, workers, chunk_fn, save, stats) -> None:
    pool = _pool(auditor, workers)
    pending: dict[Future, list[Call]] = {}
    orphaned: list[list[Call]] = []

    def drain(block_until_below: int) -> None:
        while len(pending) > block_until_below:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                chunk = pending.pop(future)
                try:
                    results = future.result()
                except Exception:  # noqa: BLE001 - retried in isolation below
                    stats.worker_failures += 1
                    orphaned.append(chunk)
                else:
                    save(results)  # storage errors are fatal, not a worker's fault

    try:
        for chunk in chunks:
            drain(2 * workers - 1)  # backpressure: bounded work in flight
            try:
                pending[pool.submit(_run_in_worker, chunk_fn, chunk)] = chunk
            except BrokenProcessPool:
                drain(0)
                pool.shutdown()
                pool = _pool(auditor, workers)
                pending[pool.submit(_run_in_worker, chunk_fn, chunk)] = chunk
        drain(0)
    finally:
        pool.shutdown()
    if orphaned:
        _retry_isolated(orphaned, auditor, chunk_fn, save)


def _retry_isolated(orphaned, auditor, chunk_fn, save) -> None:
    """Bisect failed chunks until the poison call is alone, then send it to review."""
    stack = list(orphaned)
    pool = _pool(auditor, 1)
    try:
        while stack:
            chunk = stack.pop()
            try:
                results = pool.submit(_run_in_worker, chunk_fn, chunk).result()
            except Exception as error:  # noqa: BLE001
                pool.shutdown()
                pool = _pool(auditor, 1)
                if len(chunk) == 1:
                    save([failed_result(chunk[0], type(error).__name__)])
                else:
                    middle = len(chunk) // 2
                    stack += [chunk[:middle], chunk[middle:]]
            else:
                save(results)
    finally:
        pool.shutdown()
