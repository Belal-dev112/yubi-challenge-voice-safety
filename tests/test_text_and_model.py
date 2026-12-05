import math

import numpy as np
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from voiceguard import pii
from voiceguard.classifier import MAYBE, conformal_thresholds
from voiceguard.corpus import load_bank, load_challenge, split_bank
from voiceguard.normalize import for_classifier

scores = st.lists(st.floats(0, 1, allow_nan=False), min_size=1, max_size=200)


@given(scores, scores, st.floats(0.01, 0.5), st.floats(0.001, 0.2))
def test_thresholds_respect_their_error_budgets(positive, negative, alpha, beta):
    positive, negative = np.array(positive), np.array(negative)
    lo, hi = conformal_thresholds(positive, negative, alpha, beta)
    assert lo <= hi
    assert (positive < lo).sum() <= math.floor(alpha * (len(positive) + 1))
    assert (negative > hi).sum() <= math.floor(beta * (len(negative) + 1))


def test_miss_rate_bound_holds_on_fresh_exchangeable_data():
    rng = np.random.default_rng(0)
    missed = []
    for _ in range(2000):
        calibration, fresh = rng.beta(5, 2, 40), rng.beta(5, 2, 40)
        lo, _ = conformal_thresholds(calibration, rng.beta(2, 5, 80), 0.1, 0.01)
        missed.append((fresh < lo).mean())
    assert np.mean(missed) <= 0.1


def test_too_little_calibration_data_rules_nothing_out():
    lo, _ = conformal_thresholds(np.array([0.9, 0.8]), np.array([0.1]), 0.05, 0.01)
    assert lo == 0.0


@pytest.mark.parametrize(
    ("raw", "folded"),
    [
        ("G U A R A N T E E D returns", "guaranteed returns"),
        ("s.t.o.p calling", "stop calling"),
        ("gu​arantee", "guarantee"),
        ("guаrаntee", "guarantee"),  # Cyrillic a
        ("p4y n0w", "pay now"),
        ("ＰＡＹ now", "pay now"),
    ],
)
def test_evasion_is_folded(raw, folded):
    assert for_classifier(raw) == folded


@settings(max_examples=300)
@given(st.text(max_size=300))
def test_redaction_leaves_no_long_digit_run_for_any_text(text):
    cleaned = pii.redact(text)
    assert pii.sensitive_level(pii.prepare(cleaned)) == 0


def test_test_phrases_are_never_trained_on():
    pool, test = split_bank(load_bank(), seed=7)
    assert not {p.text for p in pool} & {p.text for p in test}
    assert not {p.text for p in load_bank()} & {p.text for p in load_challenge()}


@pytest.mark.parametrize(
    "text",
    [
        "हम आपको नहीं छोड़ेंगे",
        "zxqv blorp wibble frandle quux snarf",
        "nosotros vamos manana hacia tu vivienda",
    ],
)
def test_text_outside_the_training_domain_is_never_cleared(auditor, text):
    (reading,) = auditor.classifier.classify("agent", [text])
    assert all(level == MAYBE for level, _, _ in reading.values())


def test_batching_does_not_change_scores(auditor):
    texts = ["please stop calling me", "yes go ahead", "I want a manager"]
    together = auditor.classifier.classify("customer", texts)
    alone = [auditor.classifier.classify("customer", [t])[0] for t in texts]
    assert together == alone
