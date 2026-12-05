"""System guarantees: conservation, exactly-once, convergence, fail-closed."""

import json
import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from conftest import make_call, raw_call
from voiceguard import policies
from voiceguard.config import AuditConfig
from voiceguard.corpus import load_bank, split_bank
from voiceguard.engine import PASS, REVIEW, VIOLATION, CallResult
from voiceguard.generator import generate, write_jsonl
from voiceguard.pipeline import audit_chunk, run_audit
from voiceguard.store import AuditStore

POISON = "poison-call"


def crash_on_poison(auditor, calls):
    if any(c.call_id == POISON for c in calls):
        os._exit(13)  # simulates a segfault or the OOM killer
    return audit_chunk(auditor, calls)


@pytest.fixture(scope="module")
def sample(tmp_path_factory, auditor):
    path = tmp_path_factory.mktemp("data") / "calls.jsonl"
    test = split_bank(load_bank(), auditor.config.seed)[1]
    write_jsonl(path, generate(300, test, seed=5, violation_rate=0.4))
    return path


def audit(path, db, auditor, **options):
    with AuditStore(db) as store:
        stats = run_audit(path, store, auditor, **options)
        return stats, store.state_digest(auditor.version), list(store.calls(auditor.version))


def result(call_id, content, verdict):
    return CallResult(call_id, content, "a", "2026-11-12T11:00:00+05:30", verdict, verdict / 2, ())


revisions = st.lists(
    st.tuples(st.sampled_from("abc"), st.sampled_from("xyz"), st.sampled_from([0, 1, 2])),
    min_size=1,
    max_size=12,
    unique_by=lambda r: r[:2],
)


@settings(
    max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(revisions, st.data())
def test_any_delivery_order_and_duplication_converges(revs, data):
    delivered = data.draw(st.permutations(revs + data.draw(st.lists(st.sampled_from(revs)))))
    with AuditStore(":memory:") as once, AuditStore(":memory:") as messy:
        added_once = once.add_results([result(*r) for r in revs], "v")
        added_messy = sum(messy.add_results([result(*r)], "v") for r in delivered)
        assert added_once == added_messy == len(revs)  # nothing audited twice
        assert once.state_digest("v") == messy.state_digest("v")


def test_conflicting_copies_of_a_call_are_never_passed():
    with AuditStore(":memory:") as store:
        store.add_results([result("a", "x", PASS), result("a", "y", PASS)], "v")
        (call,) = store.calls("v")
        assert call["verdict"] == REVIEW and call["revisions"] == 2


def test_a_violation_cannot_be_overwritten_by_a_clean_copy():
    with AuditStore(":memory:") as store:
        store.add_results([result("a", "x", VIOLATION)], "v")
        store.add_results([result("a", "y", PASS)], "v")
        assert next(store.calls("v"))["verdict"] == VIOLATION


lines = st.lists(
    st.one_of(
        st.text(st.characters(blacklist_characters="\n"), max_size=80),
        st.sampled_from([raw_call("a"), raw_call("b"), "{}", "[1]", "null", "   "]),
    ),
    max_size=25,
)


@settings(
    max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(lines)
def test_every_record_is_accounted_for(auditor, tmp_path_factory, rows):
    directory = tmp_path_factory.mktemp("fuzz")
    source = directory / "in.jsonl"
    source.write_bytes("\n".join(rows).encode("utf-8", "surrogatepass"))
    stats, _, _ = audit(source, directory / "a.db", auditor, chunk_size=3)
    expected = sum(bool(line.strip()) for line in source.read_bytes().split(b"\n"))
    assert stats.conserved()
    assert stats.records == expected


def test_replay_audits_nothing_twice(sample, tmp_path, auditor):
    first, digest, _ = audit(sample, tmp_path / "a.db", auditor)
    again, digest_again, _ = audit(sample, tmp_path / "a.db", auditor)
    assert first.audited == 300 and again.audited == 0 and again.duplicates == 300
    assert digest == digest_again


def test_resume_after_a_crash_matches_a_clean_run(sample, tmp_path, auditor):
    done = []

    def die_after_two_chunks(engine, calls):
        if len(done) == 2:
            raise KeyboardInterrupt
        done.append(1)
        return audit_chunk(engine, calls)

    with pytest.raises(KeyboardInterrupt):
        audit(sample, tmp_path / "a.db", auditor, chunk_size=50, chunk_fn=die_after_two_chunks)
    resumed, digest, _ = audit(sample, tmp_path / "a.db", auditor)
    _, clean, _ = audit(sample, tmp_path / "b.db", auditor)
    assert resumed.audited == 200 and digest == clean


def test_workers_and_chunk_size_do_not_change_the_outcome(sample, tmp_path, auditor):
    _, serial, _ = audit(sample, tmp_path / "a.db", auditor, chunk_size=300)
    _, parallel, _ = audit(sample, tmp_path / "b.db", auditor, workers=2, chunk_size=17)
    assert serial == parallel


def test_a_call_that_kills_workers_is_isolated_and_sent_to_review(tmp_path, auditor):
    source = tmp_path / "in.jsonl"
    ids = [f"ok-{i}" for i in range(20)] + [POISON] + [f"ok-{i}" for i in range(20, 30)]
    source.write_text("\n".join(raw_call(i) for i in ids), encoding="utf-8")
    stats, _, calls = audit(
        source, tmp_path / "a.db", auditor, workers=2, chunk_size=4, chunk_fn=crash_on_poison
    )
    assert stats.conserved() and stats.audited == 31 and stats.worker_failures > 0
    by_id = {c["call_id"]: c for c in calls}
    assert "audit failed" in by_id[POISON]["findings"][0]["reason"]
    assert not any("audit failed" in f["reason"] for i, c in by_id.items() if i != POISON
                   for f in c["findings"])  # fmt: skip


def test_model_failure_never_produces_a_pass(auditor, monkeypatch):
    def broken(*_):
        raise MemoryError

    monkeypatch.setattr(auditor.classifier, "classify", broken)
    results = auditor.audit_batch([make_call([("agent", "hi")]), make_call([], call_id="c-2")])
    assert [r.verdict for r in results] == [REVIEW, REVIEW]


def test_turn_list_order_and_labels_do_not_matter(auditor):
    turns = [(0, "agent", "hello there"), (1, "customer", "stop calling me")]
    a = auditor.audit(make_call(turns, [(2, "identity_verified")]))
    b = auditor.audit(make_call(turns[::-1], [(2, "identity_verified")], labels=["P8_NO_THREATS"]))
    assert a == b


mark = st.dictionaries(
    st.sampled_from(["recording_disclosure", "account_disclosure", "sales_pitch",
                     "guarantee_claim", "threat", "opt_out"]),
    st.tuples(st.integers(0, 2), st.just(0.5), st.just(0.5)),
)  # fmt: skip
turn = st.tuples(st.sampled_from(["agent", "customer"]), st.sampled_from(["hi", "1111", "x"]), mark)


@settings(max_examples=200, deadline=None)
@given(st.lists(turn, max_size=8), st.lists(turn, max_size=5))
def test_safety_findings_are_never_retracted_by_later_turns(prefix, suffix):
    """P1-P4, P6 and P8 are safety properties: a longer call cannot undo a breach."""

    def findings(script):
        call = make_call([(s, t) for s, t, _ in script])
        found = policies.evaluate(call, [m for _, _, m in script], AuditConfig())
        return {(f.policy, f.seq, f.level) for f in found if f.policy[:2] not in ("I0", "P5")}

    assert findings(prefix) <= findings(prefix + suffix)


def test_changing_policy_config_changes_the_engine_version(auditor):
    from voiceguard.corpus import DATA_DIR
    from voiceguard.engine import _fingerprint

    assert _fingerprint(AuditConfig(window_end_hour=20), DATA_DIR) != auditor.version
    assert json.dumps(AuditConfig().as_dict())
