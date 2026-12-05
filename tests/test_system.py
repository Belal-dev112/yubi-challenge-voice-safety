"""Quality gates on unseen wording, a load test and the command line."""

import json

from voiceguard.cli import audit_lines_payload, main
from voiceguard.corpus import load_bank, split_bank
from voiceguard.evaluate import evaluate_calls, wilson
from voiceguard.generator import generate, write_jsonl
from voiceguard.pipeline import run_audit
from voiceguard.store import AuditStore


def unseen(auditor):
    return split_bank(load_bank(), auditor.config.seed)[1]


def test_quality_on_unseen_phrases_does_not_regress(tmp_path, auditor):
    source = tmp_path / "in.jsonl"
    calls = list(generate(1500, unseen(auditor), seed=31337))
    write_jsonl(source, calls)
    with AuditStore(tmp_path / "a.db") as store:
        run_audit(source, store, auditor)
        truth = {c["call_id"]: set(c["labels"]) for c in calls}
        metrics = evaluate_calls(store.calls(auditor.version), truth)
    assert metrics["escape_rate"]["value"] <= 0.03
    assert metrics["auto_violation_precision"]["value"] >= 0.85
    assert metrics["compliant_false_violation"]["value"] <= 0.05


def test_load_clears_a_day_of_traffic_with_headroom(tmp_path, auditor):
    source = tmp_path / "in.jsonl"
    write_jsonl(source, generate(4000, unseen(auditor), seed=8))
    with AuditStore(tmp_path / "a.db") as store:
        stats = run_audit(source, store, auditor, workers=2)
    assert stats.conserved() and stats.audited == 4000
    assert stats.records / stats.seconds > 50  # 100k/day needs 1.2/s on average


def test_wilson_interval():
    low, high = wilson(0, 100)
    assert low == 0.0 and 0.03 < high < 0.04
    assert wilson(0, 0) == (0.0, 1.0)


def test_demo_command_runs_end_to_end(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path), "--workers", "1"]) == 0
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["run"]["quarantined"] == 2
    assert (tmp_path / "dashboard.html").stat().st_size > 10_000
    assert (tmp_path / "index.html").read_text(encoding="utf-8") == (
        tmp_path / "dashboard.html"
    ).read_text(encoding="utf-8")
    assert "FAIL" not in capsys.readouterr().out


def test_missing_input_is_reported(tmp_path):
    assert main(["audit", "--input", str(tmp_path / "nope"), "--out", str(tmp_path)]) == 2


def test_audit_lines_payload_checks_and_quarantines(tmp_path, auditor):
    ok_line = json.dumps(
        {
            "call_id": "live-1",
            "agent_id": "voicebot-1",
            "started_at": "2026-12-05T11:30:00+05:30",
            "turns": [{"seq": 0, "speaker": "agent", "text": "Your PAN ABCDE9876F is ready."}],
            "events": [],
        }
    )
    with AuditStore(tmp_path / "a.db") as store:
        first = audit_lines_payload(auditor, store, [ok_line, "{not json"])
        assert first["audited"] == 1
        assert len(first["quarantined"]) == 1
        assert first["calls"][0]["verdict_name"] == "VIOLATION"
        assert "ABCDE9876F" not in json.dumps(first["calls"])
        replay = audit_lines_payload(auditor, store, [ok_line, "{not json"])
        assert replay["audited"] == 0 and replay["duplicates"] == 2
