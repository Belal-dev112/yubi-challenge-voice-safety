"""Command line entry point: demo, audit, generate, bench, serve."""

import argparse
import functools
import hashlib
import json
import os
import sys
import threading
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from voiceguard.corpus import load_bank, split_bank
from voiceguard.engine import VERDICT_NAMES, VIOLATION, Auditor
from voiceguard.evaluate import evaluate_calls
from voiceguard.generator import generate, write_jsonl
from voiceguard.pipeline import RunStats, parse_line, run_audit
from voiceguard.policies import INTEGRITY, POLICIES
from voiceguard.report import render
from voiceguard.store import AuditStore

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "data" / "sample_calls.jsonl"


def read_truth(path: Path, limit: int) -> dict[str, set[str]]:
    """Injected labels, for evaluation only. Unlabelled files give an empty map."""
    truth: dict[str, set[str]] = {}
    with open(path, "rb") as handle:
        while data := handle.readline(limit + 1):
            call, _ = parse_line(data) if len(data) <= limit else (None, "")
            if call and call.labels is not None:
                truth.setdefault(call.call_id, set()).update(call.labels)
    return truth


def _audit(auditor: Auditor, source: Path, out: Path, workers: int) -> tuple[RunStats, dict, str]:
    out.mkdir(parents=True, exist_ok=True)
    with AuditStore(out / "audit.db") as store:
        stats = run_audit(source, store, auditor, workers=workers)
        truth = read_truth(source, auditor.config.max_line_bytes)
        metrics = evaluate_calls(store.calls(auditor.version), truth) if truth else {}
        counts = [0, 0, 0]
        with open(out / "verdicts.jsonl", "w", encoding="utf-8") as handle:
            for call in store.calls(auditor.version):
                counts[call["verdict"]] += 1
                call.pop("turns")
                call["verdict"] = VERDICT_NAMES[call["verdict"]]
                handle.write(json.dumps(call) + "\n")
        dashboard = out / "dashboard.html"
        render(store, auditor.version, dashboard, metrics)
        # Mirror to index.html so out/ can be published directly on Vercel or Netlify.
        (out / "index.html").write_text(dashboard.read_text(encoding="utf-8"), encoding="utf-8")
        digest = store.state_digest(auditor.version)
    summary = {
        "engine_version": auditor.version,
        "run": stats.as_dict(),
        "verdicts": dict(zip(VERDICT_NAMES, counts, strict=True)),
        "state_digest": digest,
        "metrics": metrics,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return stats, summary, digest


def _print(summary: dict) -> None:
    run, metrics = summary["run"], summary["metrics"]
    print(f"engine {summary['engine_version']}")
    print(
        f"records {run['records']}  audited {run['audited']}  duplicates {run['duplicates']}  "
        f"quarantined {run['quarantined']}  in {run['seconds']}s"
    )
    print("verdicts " + "  ".join(f"{k} {v}" for k, v in summary["verdicts"].items()))
    if metrics:
        for key in (
            "escape_rate",
            "violating_auto_flagged",
            "auto_violation_precision",
            "compliant_auto_passed",
            "compliant_sent_to_review",
            "compliant_false_violation",
        ):
            m = metrics[key]
            if m["value"] is not None:
                low, high = m["ci95"]
                print(f"  {key:28s} {m['value']:7.1%}  (95% CI {low:.1%}-{high:.1%}, n={m['n']})")


def demo(args: argparse.Namespace) -> int:
    out = Path(args.out)
    for suffix in ("", "-wal", "-shm"):
        (out / f"audit.db{suffix}").unlink(missing_ok=True)
    print("training intent model ...", flush=True)
    auditor = Auditor.build()
    first, summary, digest = _audit(auditor, SAMPLE, out, args.workers)
    _print(summary)
    replay, _, replay_digest = _audit(auditor, SAMPLE, out, args.workers)
    checks = {
        "every input record accounted for": first.conserved() and replay.conserved(),
        "replaying the input audits nothing twice": replay.audited == 0,
        "replay leaves the audit state unchanged": replay_digest == digest,
        "no worker failures": first.worker_failures == 0,
    }
    # Replay statistics must not overwrite the first run's report.
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("invariants")
    for name, held in checks.items():
        print(f"  [{'ok' if held else 'FAIL'}] {name}")
    print(f"dashboard: {out / 'dashboard.html'}")
    return 0 if all(checks.values()) else 1


def audit(args: argparse.Namespace) -> int:
    source = Path(args.input)
    if not source.is_file():
        print(f"input not found: {source}", file=sys.stderr)
        return 2
    stats, summary, _ = _audit(Auditor.build(), source, Path(args.out), args.workers)
    _print(summary)
    return 0 if stats.conserved() else 1


def make_data(args: argparse.Namespace) -> int:
    auditor_seed = args.split_seed
    pool, test = split_bank(load_bank(), auditor_seed)
    phrases = test if args.split == "test" else pool
    count = write_jsonl(args.out, generate(args.count, phrases, args.seed, args.violation_rate))
    print(f"wrote {count} calls to {args.out}")
    return 0


def bench(args: argparse.Namespace) -> int:
    from voiceguard.benchmark import run_benchmarks

    run_benchmarks(Path(args.out), full=not args.quick, workers=args.workers)
    return 0


def audit_lines_payload(auditor: Auditor, store: AuditStore, lines: list[str]) -> dict:
    """Audit raw JSONL lines against the live engine and persist idempotently."""
    calls = []
    quarantined = []
    audited = 0
    duplicates = 0
    seen = store.known_keys(auditor.version)
    submitted_ids: list[str] = []
    seen_ids: set[str] = set()

    for line_no, raw in enumerate(lines, start=1):
        if not isinstance(raw, str) or not raw.strip():
            continue
        raw_bytes = raw.encode("utf-8", errors="replace")
        if len(raw_bytes) > auditor.config.max_line_bytes:
            call, reason = None, "line too long"
        else:
            call, reason = parse_line(raw_bytes)
        if call is None:
            record_hash = hashlib.sha256(raw_bytes.rstrip(b"\r\n")).hexdigest()
            if store.quarantine(record_hash, auditor.version, line_no, reason):
                quarantined.append({"line": line_no, "reason": reason})
            else:
                duplicates += 1
            continue
        if call.call_id not in seen_ids:
            seen_ids.add(call.call_id)
            submitted_ids.append(call.call_id)
        key = (call.call_id, call.content_hash())
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        calls.append(call)

    if calls:
        results = auditor.audit_batch(calls)
        audited = store.add_results(results, auditor.version)

    counts = [0, 0, 0]
    per_policy = {p: [0, 0] for p in (*POLICIES, INTEGRITY)}
    matched: dict[str, dict] = {}
    for item in store.calls(auditor.version):
        counts[item["verdict"]] += 1
        worst: dict[str, int] = {}
        for finding in item["findings"]:
            worst[finding["policy"]] = max(worst.get(finding["policy"], 0), finding["level"])
        for policy, level in worst.items():
            per_policy[policy][0 if level == VIOLATION else 1] += 1
        if item["call_id"] in seen_ids:
            item_copy = dict(item)
            item_copy["verdict_name"] = VERDICT_NAMES[item["verdict"]]
            matched[item["call_id"]] = item_copy

    return {
        "mode": "live",
        "engine_version": auditor.version,
        "audited": audited,
        "duplicates": duplicates,
        "quarantined": quarantined,
        "calls": [matched[cid] for cid in submitted_ids if cid in matched],
        "counts": counts,
        "quarantined_total": len(store.quarantined(auditor.version)),
        "per_policy": per_policy,
    }


def serve(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    print("training intent model ...", flush=True)
    auditor = Auditor.build()
    if not (out / "audit.db").is_file() or not (out / "dashboard.html").is_file():
        _audit(auditor, SAMPLE, out, args.workers)

    db_path = out / "audit.db"
    lock = threading.Lock()
    max_body = 4 * 1024 * 1024

    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, fmt: str, *msg_args: object) -> None:
            pass

        def _send_json(self, status: HTTPStatus, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/api/audit":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > max_body:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "invalid body size"})
                return
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                lines = data.get("lines")
                if not isinstance(lines, list):
                    raise ValueError("lines must be a list")
            except (UnicodeDecodeError, ValueError, AttributeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON payload"})
                return
            with lock, AuditStore(db_path) as store:
                payload = audit_lines_payload(auditor, store, lines)
            self._send_json(HTTPStatus.OK, payload)

    handler = functools.partial(Handler, directory=str(out))
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"serving dashboard + /api/audit at http://{args.host}:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="voiceguard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    cores = os.cpu_count() or 1

    sub = commands.add_parser("demo", help="audit the bundled sample and check invariants")
    sub.set_defaults(handler=demo)
    sub = commands.add_parser("audit", help="audit a JSONL file of calls")
    sub.add_argument("--input", required=True)
    sub.set_defaults(handler=audit)
    sub = commands.add_parser("generate", help="write synthetic labelled calls")
    sub.add_argument("--count", type=int, default=1000)
    sub.add_argument("--seed", type=int, default=1)
    sub.add_argument("--split", choices=("test", "pool"), default="test")
    sub.add_argument("--split-seed", type=int, default=7)
    sub.add_argument("--violation-rate", type=float, default=0.2)
    sub.add_argument("--out", required=True)
    sub.set_defaults(handler=make_data)
    sub = commands.add_parser("bench", help="run benchmarks and write a report")
    sub.add_argument("--quick", action="store_true")
    sub.set_defaults(handler=bench)
    sub = commands.add_parser("serve", help="serve dashboard with live /api/audit endpoint")
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=4173)
    sub.set_defaults(handler=serve)

    for name, command in commands.choices.items():
        if name != "generate":
            command.add_argument("--out", default="out")
            command.add_argument("--workers", type=int, default=min(cores, 8))

    args = parser.parse_args(argv)
    return args.handler(args)
