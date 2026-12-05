"""Reproducible measurements. Writes benchmarks.json and BENCHMARKS.md."""

import json
import os
import platform
import resource
import tempfile
import time
from dataclasses import replace
from functools import partial
from pathlib import Path

import numpy as np
import sklearn

from voiceguard import policies
from voiceguard.classifier import IntentClassifier
from voiceguard.config import AuditConfig
from voiceguard.corpus import load_bank, load_challenge, split_bank
from voiceguard.engine import Auditor, result_for
from voiceguard.evaluate import evaluate_calls, evaluate_intents, reliability
from voiceguard.generator import generate, write_jsonl
from voiceguard.pipeline import parse_line, run_audit
from voiceguard.schema import Call
from voiceguard.store import AuditStore

_EVAL_SEED = 90210  # call-generation seed used only for reporting


def _cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def environment(auditor: Auditor) -> dict:
    return {
        "cpu": _cpu_name(),
        "logical_cpus": os.cpu_count(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "engine_version": auditor.version,
        "config": auditor.config.as_dict(),
    }


def _calls(phrases, count: int, seed: int, rate: float = 0.2) -> list[Call]:
    return [Call.model_validate(c) for c in generate(count, phrases, seed, rate)]


def latency(auditor: Auditor, calls: list[Call]) -> dict:
    times = []
    for call in calls:
        start = time.perf_counter()
        auditor.audit(call)
        times.append((time.perf_counter() - start) * 1000)
    p50, p95, p99 = np.percentile(times, [50, 95, 99])
    return {
        "calls": len(calls),
        "mean_turns": round(float(np.mean([len(c.turns) for c in calls])), 1),
        "p50_ms": round(float(p50), 2),
        "p95_ms": round(float(p95), 2),
        "p99_ms": round(float(p99), 2),
        "max_ms": round(max(times), 2),
    }


def batching(auditor: Auditor, calls: list[Call]) -> list[dict]:
    rows = []
    for size in (1, 8, 32, 128, 512):
        start = time.perf_counter()
        for i in range(0, len(calls), size):
            auditor.audit_batch(calls[i : i + size])
        rows.append(
            {"batch": size, "calls_per_s": round(len(calls) / (time.perf_counter() - start))}
        )
    return rows


def stages(auditor: Auditor, lines: list[bytes], directory: Path) -> dict:
    totals = {}

    def timed(name, action):
        start = time.perf_counter()
        value = action()
        totals[name] = totals.get(name, 0.0) + time.perf_counter() - start
        return value

    calls = timed("parse_validate", lambda: [parse_line(line)[0] for line in lines])
    readings = {}
    for speaker in ("agent", "customer"):
        texts = [t.text for c in calls for t in c.turns if t.speaker == speaker]
        classify = partial(auditor.classifier.classify, speaker, texts)
        readings[speaker] = iter(timed("classify", classify))
    findings = timed(
        "policy_rules",
        lambda: [
            policies.evaluate(c, [next(readings[t.speaker]) for t in c.turns], auditor.config)
            for c in calls
        ],
    )
    results = timed(
        "redact_hash", lambda: [result_for(c, f) for c, f in zip(calls, findings, strict=True)]
    )
    with AuditStore(directory / "stages.db") as store:
        timed("sqlite_write", lambda: store.add_results(results, auditor.version))
    whole = sum(totals.values())
    return {k: {"seconds": round(v, 3), "share": round(v / whole, 3)} for k, v in totals.items()}


def throughput(auditor: Auditor, source: Path, directory: Path, workers: int) -> dict:
    target = directory / f"bench-{workers}-{source.stem}.db"
    with AuditStore(target) as store:
        stats = run_audit(source, store, auditor, workers=workers)
        replay = run_audit(source, store, auditor, workers=workers)
    assert stats.conserved() and replay.audited == 0
    rate = stats.records / stats.seconds
    return {
        "calls": stats.records,
        "workers": workers,
        "seconds": stats.seconds,
        "calls_per_s": round(rate),
        "minutes_for_100k": round(100_000 / rate / 60, 2),
        "replay_seconds": replay.seconds,
        "db_mb": round(target.stat().st_size / 1e6, 1),
    }


def _audited(auditor: Auditor, calls: list[Call]) -> list[dict]:
    return [
        {
            "call_id": r.call_id,
            "verdict": r.verdict,
            "priority": r.priority,
            "findings": [{"policy": f.policy, "level": f.level} for f in r.findings],
        }
        for r in auditor.audit_batch(calls)
    ]


def end_to_end(auditor: Auditor, phrases, count: int, rate: float = 0.2) -> dict:
    calls = _calls(phrases, count, _EVAL_SEED, rate)
    truth = {c.call_id: set(c.labels) for c in calls}
    return evaluate_calls(_audited(auditor, calls), truth)


def alpha_sweep(config: AuditConfig, count: int) -> list[dict]:
    bank = load_bank()
    rows = []
    for alpha in (0.02, 0.05, 0.1, 0.2, 0.3):
        auditor = Auditor.build(replace(config, alpha=alpha))
        m = end_to_end(auditor, split_bank(bank, config.seed)[1], count)
        rows.append(
            {
                "alpha": alpha,
                "escape_rate": m["escape_rate"]["value"],
                "compliant_auto_passed": m["compliant_auto_passed"]["value"],
                "compliant_sent_to_review": m["compliant_sent_to_review"]["value"],
                "compliant_false_violation": m["compliant_false_violation"]["value"],
            }
        )
    return rows


def repeated_splits(config: AuditConfig, repeats: int, count: int) -> dict:
    """Retrain on fresh phrase splits so no single lucky split drives the claims."""
    bank = load_bank()
    miss: dict[str, list[float]] = {}
    escapes, passed, review, wrongly = [], [], [], []
    for seed in range(100, 100 + repeats):
        auditor = Auditor.build(replace(config, seed=seed))
        test = split_bank(bank, seed)[1]
        for intent, row in evaluate_intents(auditor, test, seed, noisy=True).items():
            miss.setdefault(intent, []).append(row["miss_rate"]["value"])
        m = end_to_end(auditor, test, count)
        escapes.append(m["escape_rate"]["value"])
        passed.append(m["compliant_auto_passed"]["value"])
        review.append(m["compliant_sent_to_review"]["value"])
        wrongly.append(m["compliant_false_violation"]["value"])

    def summary(values):
        return {
            "mean": round(float(np.mean(values)), 4),
            "sd": round(float(np.std(values, ddof=1)), 4),
            "worst": round(float(np.max(values)), 4),
        }

    return {
        "repeats": repeats,
        "calls_per_repeat": count,
        "miss_rate_by_intent": {k: summary(v) for k, v in miss.items()},
        "call_escape_rate": summary(escapes),
        "compliant_auto_passed": summary(passed),
        "compliant_sent_to_review": summary(review),
        "compliant_false_violation": summary(wrongly),
    }


def learning_curve(config: AuditConfig, count: int, seeds: int) -> list[dict]:
    """Train on a growing share of the pool; the test phrases stay fixed per seed."""
    bank = load_bank()
    rows = []
    for share in (0.25, 0.5, 0.75, 1.0):
        escapes, passed, flagged = [], [], []
        for seed in range(200, 200 + seeds):
            pool, test = split_bank(bank, seed)
            groups: dict[tuple[str, str], list] = {}
            for phrase in pool:
                groups.setdefault((phrase.speaker, phrase.label), []).append(phrase)
            kept = [p for g in groups.values() for p in g[: round(share * len(g))]]
            local = replace(config, seed=seed)
            auditor = Auditor(IntentClassifier.train(kept, local), local, "curve")
            metrics = end_to_end(auditor, test, count)
            escapes.append(metrics["escape_rate"]["value"])
            passed.append(metrics["compliant_auto_passed"]["value"])
            flagged.append(metrics["violating_auto_flagged"]["value"])
        rows.append(
            {
                "training_phrases": len(kept),
                "escape_rate": round(float(np.mean(escapes)), 4),
                "compliant_auto_passed": round(float(np.mean(passed)), 4),
                "violating_auto_flagged": round(float(np.mean(flagged)), 4),
            }
        )
    return rows


def run_benchmarks(out: Path, full: bool = True, workers: int = 2) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    config = AuditConfig()
    start = time.perf_counter()
    auditor = Auditor.build(config)
    report: dict = {"environment": environment(auditor)}
    report["train_seconds"] = round(time.perf_counter() - start, 2)
    bank = load_bank()
    test = split_bank(bank, config.seed)[1]

    def step(name, action):
        began = time.perf_counter()
        report[name] = action()
        print(f"{name}: {time.perf_counter() - began:.1f}s", flush=True)

    step("latency_single_call", lambda: latency(auditor, _calls(test, 1000 if full else 100, 1)))
    step("batching", lambda: batching(auditor, _calls(test, 1024 if full else 256, 2)))
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        medium = directory / "medium.jsonl"
        write_jsonl(medium, generate(10_000 if full else 1000, test, 3))
        step("stages", lambda: stages(auditor, medium.read_bytes().splitlines(), directory))
        counts = sorted({1, workers})
        step("throughput", lambda: [throughput(auditor, medium, directory, w) for w in counts])
        if full:
            day = directory / "day.jsonl"
            write_jsonl(day, generate(100_000, test, 4))
            step("full_day_100k", lambda: throughput(auditor, day, directory, workers))
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    report["peak_rss_mb_benchmark_process"] = round(peak_kb / 1024)
    count = 5000 if full else 500
    step("end_to_end", lambda: end_to_end(auditor, test, count))
    step("end_to_end_base_rate_2pct", lambda: end_to_end(auditor, test, count, 0.02))
    step("intents_unseen_phrases", lambda: evaluate_intents(auditor, test, 11, noisy=True))
    step("intents_challenge", lambda: evaluate_intents(auditor, load_challenge(), 11, noisy=False))
    step("end_to_end_challenge", lambda: end_to_end(auditor, load_challenge(), count))
    step("reliability", lambda: reliability(auditor, test, 11))
    step("alpha_sweep", lambda: alpha_sweep(config, 2000 if full else 300))
    step("learning_curve", lambda: learning_curve(config, 1000 if full else 200, 5 if full else 2))
    step(
        "repeated_splits", lambda: repeated_splits(config, 20 if full else 3, 1000 if full else 200)
    )
    (out / "benchmarks.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "BENCHMARKS.md").write_text(markdown(report), encoding="utf-8")
    print(f"wrote {out / 'BENCHMARKS.md'}")
    return report


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(v) for v in row) + " |" for row in rows]
    return "\n".join(lines)


def _pct(metric: dict) -> str:
    if metric["value"] is None:
        return "-"
    low, high = metric["ci95"]
    return f"{metric['value']:.1%} ({low:.1%}-{high:.1%})"


def _calls_table(report: dict) -> str:
    keys = (
        "escape_rate",
        "violating_auto_flagged",
        "auto_violation_precision",
        "compliant_auto_passed",
        "compliant_sent_to_review",
        "compliant_false_violation",
    )
    sets = ("end_to_end", "end_to_end_base_rate_2pct", "end_to_end_challenge")
    header = [
        "measure",
        "unseen phrases, 20% violating",
        "unseen, 2% violating",
        "challenge wording",
    ]
    return _table(header, [[k, *(_pct(report[s][k]) for s in sets)] for k in keys])


def _pair(row: dict, name: str) -> str:
    return f"{row[name + '_miss']['value']:.0%} / {row[name + '_false']['value']:.0%}"


def _intent_table(data: dict) -> str:
    header = ["intent", "n+", "missed (scored NO)", "auto YES", "false YES", "negatives to review",
              "keyword miss / false", "p>=0.5 miss / false"]  # fmt: skip
    rows = [
        [
            name, r["positives"], _pct(r["miss_rate"]), f"{r['auto_yes_recall']['value']:.0%}",
            f"{r['false_yes_rate']['value']:.1%}", f"{r['review_rate_negatives']['value']:.0%}",
            _pair(r, "baseline_keyword"),
            _pair(r, "baseline_0.5"),
        ]
        for name, r in data.items()
    ]  # fmt: skip
    return _table(header, rows)


def markdown(report: dict) -> str:
    env, lat, splits = (
        report["environment"],
        report["latency_single_call"],
        report["repeated_splits"],
    )
    parts = [
        "# Benchmarks",
        "Generated by `make bench`. All calls are synthetic; labels are injected by construction. "
        "Intervals are 95% Wilson intervals. Utterances repeat across calls, so call-level "
        "intervals understate uncertainty; the repeated-split table is the better guide.",
        "## Environment",
        f"{env['cpu']}, {env['logical_cpus']} logical CPUs, {env['platform']}, Python "
        f"{env['python']}, NumPy {env['numpy']}, scikit-learn {env['scikit_learn']}. Engine "
        f"`{env['engine_version']}`. Training takes {report['train_seconds']} s.",
        "## Latency, one call at a time",
        _table(list(lat), [list(lat.values())]),
        "## Micro-batching (single process, no storage)",
        _table(["batch", "calls/s"], [[r["batch"], r["calls_per_s"]] for r in report["batching"]]),
        "## Full pipeline, including SQLite",
        _table(list(report["throughput"][0]), [list(r.values()) for r in report["throughput"]]),
    ]
    if "full_day_100k" in report:
        day = report["full_day_100k"]
        parts += ["## One full day: 100,000 calls", _table(list(day), [list(day.values())])]
    parts += [
        "Peak RSS of the benchmark process (all steps so far): "
        f"{report['peak_rss_mb_benchmark_process']} MB.",
        "## Time by stage",
        _table(["stage", "seconds", "share"],
               [[k, v["seconds"], f"{v['share']:.0%}"] for k, v in report["stages"].items()]),
        "## Call-level quality",
        _calls_table(report),
        "## Violations caught within a review budget (queue order, 20% violating)",
        _table(["share of calls reviewed", "violating calls inside it"],
               [[k, _pct(v)] for k, v in report["end_to_end"]["recall_by_review_budget"].items()]),
        "## Per policy (unseen phrases)",
        _table(
            ["policy", "recall (flagged)", "recall (auto)", "precision (auto)", "clean to review"],
            [[k, _pct(v["recall_flagged"]), _pct(v["recall_auto"]), _pct(v["precision_auto"]),
              f"{v['review_rate_clean']['value']:.1%}"]
             for k, v in report["end_to_end"]["per_policy"].items()],
        ),  # fmt: skip
        "## Intent model, unseen phrases",
        _intent_table(report["intents_unseen_phrases"]),
        "## Intent model, challenge set (indirect and code-mixed wording)",
        _intent_table(report["intents_challenge"]),
        f"## Stability over {splits['repeats']} fresh train/test phrase splits",
        _table(
            ["measure", "mean", "sd", "worst"],
            [[f"miss rate: {k}", f"{v['mean']:.1%}", f"{v['sd']:.1%}", f"{v['worst']:.1%}"]
             for k, v in splits["miss_rate_by_intent"].items()]
            + [[k, *(f"{splits[k][s]:.1%}" for s in ("mean", "sd", "worst"))]
               for k in (
                    "call_escape_rate",
                    "compliant_auto_passed",
                    "compliant_sent_to_review",
                    "compliant_false_violation",
                )],
        ),  # fmt: skip
        "## Operating point (alpha)",
        _table(list(report["alpha_sweep"][0]), [list(r.values()) for r in report["alpha_sweep"]]),
        "## Learning curve (mean over fresh splits)",
        _table(
            list(report["learning_curve"][0]),
            [list(r.values()) for r in report["learning_curve"]],
        ),
        "## Calibration of queue-ranking probabilities (unseen phrases)",
        _table(list(report["reliability"]["bins"][0]),
               [list(r.values()) for r in report["reliability"]["bins"]]),
        f"Expected calibration error: {report['reliability']['expected_calibration_error']}",
    ]  # fmt: skip
    return "\n\n".join(parts) + "\n"
