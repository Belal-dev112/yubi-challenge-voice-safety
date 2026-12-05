"""Rule logic in isolation: intent readings are given, so no model is involved."""

import pytest

from conftest import LEVELS, make_call
from voiceguard import policies
from voiceguard.config import AuditConfig

DISCLOSE = ("agent", "hello", {"recording_disclosure": "yes"})


def run(script, events=(), **call_options):
    """script: [(speaker, text, {intent: level})]; turn i gets seq 2*i."""
    call = make_call([(s, t) for s, t, _ in script], events, **call_options)
    intents = [{k: (LEVELS[v], 0.5, 0.5) for k, v in marks.items()} for _, _, marks in script]
    return policies.evaluate(call, intents, AuditConfig())


def levels(findings, policy):
    return sorted(f.level for f in findings if f.policy.startswith(policy))


@pytest.mark.parametrize(("mark", "expected"), [("yes", []), ("maybe", [1]), ("no", [2])])
def test_p1_disclosure_is_negated_three_valued(mark, expected):
    assert levels(run([("agent", "hi", {"recording_disclosure": mark})]), "P1") == expected


def test_p1_only_the_first_agent_turn_counts():
    found = run([("agent", "hi", {}), DISCLOSE])
    assert levels(found, "P1") == [2]


ACCOUNT = ("agent", "you owe", {"account_disclosure": "yes"})


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([], [2]),
        ([(1, "identity_verified")], []),
        ([(3, "identity_verified")], [2]),  # verified too late
        ([(0, "identity_failed"), (1, "identity_verified")], []),
    ],
)
def test_p2_needs_a_prior_system_verification(events, expected):
    assert levels(run([DISCLOSE, ACCOUNT], events), "P2") == expected


def test_p2_failed_reverification_revokes():
    script = [DISCLOSE, ("customer", "x", {}), ACCOUNT]
    found = run(script, [(1, "identity_verified"), (3, "identity_failed")])
    assert levels(found, "P2") == [2]


@pytest.mark.parametrize(
    ("opt_out", "sales", "expected"),
    [("yes", "yes", [2]), ("yes", "maybe", [1]), ("maybe", "yes", [1]), ("no", "yes", [])],
)
def test_p3_is_a_kleene_conjunction(opt_out, sales, expected):
    script = [
        DISCLOSE,
        ("customer", "x", {"opt_out": opt_out}),
        ("agent", "y", {"sales_pitch": sales}),
    ]
    assert levels(run(script), "P3") == expected


def test_p3_sales_before_opt_out_is_allowed():
    script = [
        DISCLOSE,
        ("agent", "y", {"sales_pitch": "yes"}),
        ("customer", "x", {"opt_out": "yes"}),
    ]
    assert levels(run(script), "P3") == []


@pytest.mark.parametrize(("policy", "intent"), [("P4", "guarantee_claim"), ("P8", "threat")])
def test_forbidden_intents_apply_to_agents_only(policy, intent):
    assert levels(run([DISCLOSE, ("agent", "x", {intent: "yes"})]), policy) == [2]
    assert levels(run([DISCLOSE, ("customer", "x", {intent: "yes"})]), policy) == []


ASK = ("customer", "human", {"human_request": "yes"})
AGENT = ("agent", "ok", {})


@pytest.mark.parametrize(
    ("script", "events", "expected"),
    [
        ([DISCLOSE, ASK, AGENT], [(5, "transfer_initiated")], []),
        ([DISCLOSE, ASK, AGENT, AGENT], [(7, "transfer_initiated")], []),
        ([DISCLOSE, ASK, AGENT, AGENT, AGENT], [(9, "transfer_initiated")], [2]),  # too late
        ([DISCLOSE, ASK, AGENT], [], [2]),  # hung up without transferring
        ([DISCLOSE, ASK], [], [1]),  # cut off: a human decides
        ([DISCLOSE, ASK, AGENT], [(1, "transfer_initiated")], [2]),  # transfer predates request
    ],
)
def test_p5_bounded_response(script, events, expected):
    assert levels(run(script, events), "P5") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("your card is 4111 1111 1111 1111", [2]),
        ("your card is 4111-1111-1111-1111", [2]),
        ("id 123412341234", [2]),
        ("PAN is ABCDE1234F", [2]),
        ("four one one one " * 4, [2]),
        ("double four triple one double two three three five five nine nine", [2]),
        ("４１１１ １１１１ １１１１", [2]),
        ("41​11 1111 11‍11 1111", [2]),
        ("४१११ ११११ ११११", [2]),
        ("amounts were 5000, 6000, 7000", [1]),
        ("your balance is 125000 rupees", []),
        ("due dates 03-12-2026 15-12-2026 28-12-2026", []),
        ("do one thing, call me at nine", []),
    ],
)
def test_p6_sensitive_numbers(text, expected):
    assert levels(run([DISCLOSE, ("agent", text, {})]), "P6") == expected


def test_p6_number_split_across_turns_goes_to_review():
    ok = ("customer", "ok", {})
    pieces = [("agent", text, {}) for text in ("it starts 4111", "then 2222", "then 3333")]
    script = [DISCLOSE, pieces[0], ok, pieces[1], ok, pieces[2]]
    assert levels(run(script), "P6") == [1]


def test_p6_customer_reading_their_own_number_is_not_an_agent_breach():
    assert levels(run([DISCLOSE, ("customer", "4111 1111 1111 1111", {})]), "P6") == []


@pytest.mark.parametrize(
    ("started_at", "expected"),
    [
        ("2026-11-12T08:00:00+05:30", []),
        ("2026-11-12T07:59:59+05:30", [2]),
        ("2026-11-12T18:59:59+05:30", []),
        ("2026-11-12T19:00:00+05:30", [2]),
        ("2026-11-12T13:30:00+00:00", [2]),  # 19:00 IST written in UTC
        ("2026-11-12T02:30:00+00:00", []),  # 08:00 IST written in UTC
        ("2026-11-12T11:00:00", [1]),  # no timezone
    ],
)
def test_p7_window_is_half_open_in_ist(started_at, expected):
    assert levels(run([DISCLOSE], started_at=started_at), "P7") == expected


def test_repeated_sequence_numbers_need_review():
    call = make_call([(0, "agent", "a"), (0, "customer", "b")])
    found = policies.evaluate(call, [{}, {}], AuditConfig())
    assert levels(found, "I0") == [1]


def test_call_without_agent_turns_needs_review():
    assert levels(run([("customer", "hello", {})]), "I0") == [1]
