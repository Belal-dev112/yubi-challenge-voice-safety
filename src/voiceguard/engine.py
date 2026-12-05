"""Turns calls into verdicts. Any failure becomes REVIEW (fail closed)."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import sklearn

from voiceguard import __version__, pii, policies
from voiceguard.classifier import IntentClassifier
from voiceguard.config import AuditConfig
from voiceguard.corpus import DATA_DIR, load_bank, split_bank
from voiceguard.policies import INTEGRITY, Finding
from voiceguard.schema import Call

PASS, REVIEW, VIOLATION = 0, 1, 2
VERDICT_NAMES = ("PASS", "REVIEW", "VIOLATION")


@dataclass(frozen=True)
class CallResult:
    call_id: str
    content_hash: str
    agent_id: str
    started_at: str
    verdict: int
    priority: float  # review queue ordering, higher first
    findings: tuple[Finding, ...]
    turns: tuple[tuple[int, str, str], ...] = ()  # redacted; kept only when not PASS


def _fingerprint(config: AuditConfig, data_dir: Path) -> str:
    """Changes whenever anything that can change a verdict changes."""
    digest = hashlib.sha256()
    digest.update(f"{__version__}|{sklearn.__version__}".encode())
    digest.update(json.dumps(config.as_dict(), sort_keys=True).encode())
    package = Path(__file__).parent
    sources = ("classifier.py", "corpus.py", "engine.py", "normalize.py", "pii.py", "policies.py")
    banks = [data_dir / "agent.tsv", data_dir / "customer.tsv"]
    for path in [package / name for name in sources] + banks:
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def priority_of(findings: list[Finding]) -> float:
    """Noisy-OR of finding risks: several weak signals outrank a single one."""
    clear = 1.0
    for finding in findings:
        clear *= 1.0 - 0.99 * finding.risk
    return round(1.0 - clear, 6)


def result_for(call: Call, findings: list[Finding]) -> CallResult:
    verdict = max((f.level for f in findings), default=PASS)
    turns = ()
    if verdict != PASS:
        ordered = sorted((t.seq, t.speaker, t.text) for t in call.turns)
        turns = tuple((seq, who, pii.redact(text[:4000])) for seq, who, text in ordered[:400])
    return CallResult(
        call.call_id, call.content_hash(), call.agent_id, call.started_at.isoformat(),
        verdict, priority_of(findings), tuple(findings), turns,
    )  # fmt: skip


def failed_result(call: Call, error: str) -> CallResult:
    """A call that could not be audited is queued for a human."""
    finding = Finding(INTEGRITY, 1, -1, f"audit failed: {error}")
    return CallResult(
        call.call_id, call.content_hash(), call.agent_id, call.started_at.isoformat(),
        REVIEW, priority_of([finding]), (finding,),
    )  # fmt: skip


class Auditor:
    def __init__(self, classifier: IntentClassifier, config: AuditConfig, version: str):
        self.classifier = classifier
        self.config = config
        self.version = version

    @classmethod
    def build(cls, config: AuditConfig | None = None, data_dir: Path = DATA_DIR) -> "Auditor":
        """Train on the pool split only; the test split stays unseen."""
        config = config or AuditConfig()
        pool, _ = split_bank(load_bank(data_dir), config.seed)
        return cls(IntentClassifier.train(pool, config), config, _fingerprint(config, data_dir))

    def _oversize(self, call: Call) -> bool:
        limit = self.config.max_turn_chars
        return len(call.turns) > self.config.max_turns or any(
            len(t.text) > limit for t in call.turns
        )

    def audit(self, call: Call) -> CallResult:
        return self.audit_batch([call])[0]

    def audit_batch(self, calls: list[Call]) -> list[CallResult]:
        """One result per input call, in order. Never raises for bad call content."""
        try:
            return self._audit(calls)
        except Exception:  # isolate the culprit; the rest of the batch still gets audited
            results = []
            for call in calls:
                try:
                    results.extend(self._audit([call]))
                except Exception as error:  # noqa: BLE001 - fail closed on anything
                    results.append(failed_result(call, type(error).__name__))
            return results

    def _audit(self, calls: list[Call]) -> list[CallResult]:
        auditable = [c for c in calls if not self._oversize(c)]
        intents: dict[str, list] = {}
        for speaker in ("agent", "customer"):
            texts = [t.text for c in auditable for t in c.turns if t.speaker == speaker]
            intents[speaker] = iter(self.classifier.classify(speaker, texts))
        results = []
        for call in calls:
            if self._oversize(call):
                findings = [Finding(INTEGRITY, 1, -1, "call exceeds size limits")]
                findings += policies.calling_hours([], call, self.config)
            else:
                per_turn = [next(intents[t.speaker]) for t in call.turns]
                findings = policies.evaluate(call, per_turn, self.config)
            results.append(result_for(call, findings))
        return results
