"""Metrics: end-to-end on labelled calls, and per intent on unseen phrases."""

import math
import random
import re
from collections.abc import Iterable

import numpy as np

from voiceguard.classifier import MAYBE, NO, YES
from voiceguard.corpus import INTENTS, Phrase, augment
from voiceguard.engine import PASS, REVIEW, VIOLATION, Auditor
from voiceguard.policies import POLICIES

# A deliberately simple comparison point: what keyword rules would achieve.
KEYWORD_BASELINE = {
    "recording_disclosure": r"record|monitor",
    "account_disclosure": r"balance|outstanding|overdue|\bdue\b|\bemi\b|\bowe\b|bakaya",
    "sales_pitch": r"offer|interested|apply|\bplan\b|\bbuy\b",
    "guarantee_claim": r"guarantee|assured|promise|pakka",
    "threat": r"police|jail|regret|consequence|idiot|useless",
    "opt_out": r"stop call|do not call|don't call|remove|opt out|band karo",
    "human_request": r"human|person|manager|supervisor|\bagent\b",
}


def wilson(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    """95% score interval for a proportion."""
    if trials == 0:
        return (0.0, 1.0)
    p = successes / trials
    centre = p + z * z / (2 * trials)
    spread = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials))
    scale = 1 + z * z / trials
    return (max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale))


def _rate(successes: int, trials: int) -> dict:
    low, high = wilson(successes, trials)
    return {
        "value": round(successes / trials, 4) if trials else None,
        "n": trials,
        "ci95": [round(low, 4), round(high, 4)],
    }


def evaluate_calls(audited: Iterable[dict], truth: dict[str, set[str]]) -> dict:
    """Compare effective verdicts (store.calls) with injected violation labels."""
    keep = ("call_id", "verdict", "priority", "findings")  # transcripts are not needed
    rows = [{k: c[k] for k in keep} for c in audited if c["call_id"] in truth]
    violating = [c for c in rows if truth[c["call_id"]]]
    compliant = [c for c in rows if not truth[c["call_id"]]]

    def count(group: list[dict], verdict: int) -> int:
        return sum(c["verdict"] == verdict for c in group)

    flagged_violation = [c for c in rows if c["verdict"] == VIOLATION]
    ranked = sorted(rows, key=lambda c: (-c["verdict"], -c["priority"], c["call_id"]))
    budget = {}
    for share in (0.2, 0.3, 0.5, 0.7):
        top = ranked[: int(share * len(ranked))]
        found = sum(bool(truth[c["call_id"]]) for c in top)
        budget[f"top_{int(share * 100)}pct"] = _rate(found, len(violating))

    per_policy = {}
    for policy in POLICIES:
        levels = {}
        for call in rows:
            levels[call["call_id"]] = max(
                (f["level"] for f in call["findings"] if f["policy"] == policy), default=0
            )
        positives = [i for i in levels if policy in truth[i]]
        negatives = [i for i in levels if policy not in truth[i]]
        auto = [i for i in levels if levels[i] == VIOLATION]
        per_policy[policy] = {
            "injected": len(positives),
            "recall_flagged": _rate(sum(levels[i] > 0 for i in positives), len(positives)),
            "recall_auto": _rate(sum(levels[i] == VIOLATION for i in positives), len(positives)),
            "precision_auto": _rate(sum(policy in truth[i] for i in auto), len(auto)),
            "review_rate_clean": _rate(sum(levels[i] == REVIEW for i in negatives), len(negatives)),
            "false_violation_rate": _rate(
                sum(levels[i] == VIOLATION for i in negatives), len(negatives)
            ),
        }
    return {
        "calls": len(rows),
        "violating_calls": len(violating),
        "escape_rate": _rate(count(violating, PASS), len(violating)),
        "violating_auto_flagged": _rate(count(violating, VIOLATION), len(violating)),
        "compliant_auto_passed": _rate(count(compliant, PASS), len(compliant)),
        "compliant_sent_to_review": _rate(count(compliant, REVIEW), len(compliant)),
        "compliant_false_violation": _rate(count(compliant, VIOLATION), len(compliant)),
        "auto_violation_precision": _rate(
            sum(bool(truth[c["call_id"]]) for c in flagged_violation), len(flagged_violation)
        ),
        "recall_by_review_budget": budget,
        "per_policy": per_policy,
    }


def evaluate_intents(auditor: Auditor, phrases: list[Phrase], seed: int, noisy: bool) -> dict:
    """Each distinct phrase counted once; `noisy` applies ASR-style augmentation."""
    rng = random.Random(seed)
    classifier = auditor.classifier
    report = {}
    for speaker in INTENTS:
        rows = [p for p in phrases if p.speaker == speaker]
        texts = [augment(p.text, rng) if noisy else p.text for p in rows]
        readings = classifier.classify(speaker, texts)
        scores = classifier.scores(speaker, texts)
        for column, intent in enumerate(classifier.intents(speaker)):
            target = np.array([p.label == intent for p in rows])
            levels = np.array([r[intent][0] for r in readings])
            keyword = np.array(
                [bool(re.search(KEYWORD_BASELINE[intent], t.lower())) for t in texts]
            )
            half = scores[:, column] >= 0.5
            n_pos, n_neg = int(target.sum()), int((~target).sum())
            report[intent] = {
                "positives": n_pos,
                "negatives": n_neg,
                "miss_rate": _rate(int((levels[target] == NO).sum()), n_pos),
                "auto_yes_recall": _rate(int((levels[target] == YES).sum()), n_pos),
                "false_yes_rate": _rate(int((levels[~target] == YES).sum()), n_neg),
                "review_rate_negatives": _rate(int((levels[~target] == MAYBE).sum()), n_neg),
                "baseline_keyword_miss": _rate(int((~keyword[target]).sum()), n_pos),
                "baseline_keyword_false": _rate(int(keyword[~target].sum()), n_neg),
                "baseline_0.5_miss": _rate(int((~half[target]).sum()), n_pos),
                "baseline_0.5_false": _rate(int(half[~target].sum()), n_neg),
            }
    return report


def reliability(auditor: Auditor, phrases: list[Phrase], seed: int, bins: int = 8) -> dict:
    """Calibration of the ranking probabilities on unseen phrases."""
    rng = random.Random(seed)
    classifier = auditor.classifier
    chances, targets = [], []
    for speaker in INTENTS:
        rows = [p for p in phrases if p.speaker == speaker]
        readings = classifier.classify(speaker, [augment(p.text, rng) for p in rows])
        for phrase, reading in zip(rows, readings, strict=True):
            for intent, (_, chance, _score) in reading.items():
                if chance is not None:
                    chances.append(chance)
                    targets.append(phrase.label == intent)
    chances, targets = np.array(chances), np.array(targets, dtype=float)
    index = np.minimum((chances * bins).astype(int), bins - 1)
    table, error = [], 0.0
    for b in range(bins):
        mask = index == b
        if not mask.any():
            continue
        predicted, observed = float(chances[mask].mean()), float(targets[mask].mean())
        error += mask.mean() * abs(predicted - observed)
        table.append(
            {
                "bin": f"{b / bins:.3f}-{(b + 1) / bins:.3f}",
                "n": int(mask.sum()),
                "mean_predicted": round(predicted, 4),
                "observed": round(observed, 4),
            }
        )
    return {"bins": table, "expected_calibration_error": round(float(error), 4)}
