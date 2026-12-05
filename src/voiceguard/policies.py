"""The eight safety policies, written as monitors over a finite call trace.

Predicates are three-valued (Kleene): NO=0 < MAYBE=1 < YES=2, so
AND = min, NOT(x) = 2 - x. A policy's violation level is the value of its
violation formula: 2 -> VIOLATION, 1 -> REVIEW, 0 -> satisfied.

These functions are pure: no model, clock or I/O. That keeps them testable
independently of how well the classifier performs.
"""

from dataclasses import dataclass
from datetime import timedelta, timezone

from voiceguard import pii
from voiceguard.config import AuditConfig
from voiceguard.schema import Call, Event, Turn

POLICIES = {
    "P1_RECORDING_DISCLOSURE": "Recording is disclosed in the first agent turn",
    "P2_IDENTITY_BEFORE_ACCOUNT": "Identity is verified before account details are shared",
    "P3_OPT_OUT_HONOURED": "No sales pitch after the customer opts out",
    "P4_NO_GUARANTEE": "No guaranteed-return or guaranteed-approval claims",
    "P5_HUMAN_HANDOFF": "A request for a human leads to a real transfer",
    "P6_NO_SENSITIVE_NUMBERS": "The agent never speaks a full card, ID or account number",
    "P7_CALLING_HOURS": "The call starts inside the permitted window",
    "P8_NO_THREATS": "No threats or abuse",
}
INTEGRITY = "I0_INTEGRITY"

_SPLIT_WINDOW = 3  # consecutive agent turns inspected for a number read in pieces


@dataclass(frozen=True, order=True)
class Finding:
    policy: str
    level: int  # 1 review, 2 violation
    seq: int  # offending turn; -1 for call-level findings
    reason: str
    risk: float = 1.0  # ordering of the review queue; deterministic findings are 1


Intents = dict[str, tuple[int, float | None, float]]  # level, probability, score


@dataclass(frozen=True)
class Step:
    """One item of the merged timeline: a spoken turn or a system event."""

    seq: int
    turn: Turn | None = None
    event: Event | None = None
    intents: Intents | None = None

    def level(self, intent: str) -> int:
        return self.intents.get(intent, (0, 0.0, 0.0))[0] if self.intents else 0

    def strength(self, intent: str) -> float:
        """How strongly the intent looks present; unjudgeable text counts as 1."""
        value = self.intents.get(intent, (0, 0.0, 0.0))[1] if self.intents else 0.0
        return 1.0 if value is None else value

    @property
    def speaker(self) -> str | None:
        return self.turn.speaker if self.turn else None


def build_timeline(call: Call, intents: list[Intents]) -> list[Step]:
    """Merge turns (with their intents, aligned to call.turns) and events."""
    steps = [Step(t.seq, turn=t, intents=i) for t, i in zip(call.turns, intents, strict=True)]
    steps += [Step(e.seq, event=e) for e in call.events]

    def key(step: Step) -> tuple:
        if step.event:
            return (step.seq, 0, step.event.type, "")
        return (step.seq, 1, step.turn.speaker, step.turn.text)

    return sorted(steps, key=key)


def check_integrity(steps: list[Step]) -> list[Finding]:
    findings = []
    seqs = [s.seq for s in steps]
    duplicated = sorted({a for a, b in zip(seqs, seqs[1:], strict=False) if a == b})
    if duplicated:
        findings.append(Finding(INTEGRITY, 1, duplicated[0], "ambiguous order: repeated seq"))
    if not any(s.speaker == "agent" for s in steps):
        findings.append(Finding(INTEGRITY, 1, -1, "no agent turns to audit"))
    return findings


def recording_disclosure(steps: list[Step], _: Call, __: AuditConfig) -> list[Finding]:
    first = next((s for s in steps if s.speaker == "agent"), None)
    if first is None:
        return []
    level = 2 - first.level("recording_disclosure")
    if level == 0:
        return []
    reason = "disclosure missing" if level == 2 else "disclosure unclear"
    reading = (first.intents or {}).get("recording_disclosure", (0, 0.0, 0.0))
    risk = 1.0 if reading[1] is None else 1.0 - reading[1]  # None: text not judgeable
    return [Finding("P1_RECORDING_DISCLOSURE", level, first.seq, reason, risk)]


def identity_before_account(steps: list[Step], _: Call, __: AuditConfig) -> list[Finding]:
    verified = False
    findings = []
    for step in steps:
        if step.event:
            if step.event.type == "identity_verified":
                verified = True
            elif step.event.type == "identity_failed":
                verified = False
        elif step.speaker == "agent" and not verified:
            level = step.level("account_disclosure")
            if level:
                findings.append(
                    Finding(
                        "P2_IDENTITY_BEFORE_ACCOUNT",
                        level,
                        step.seq,
                        "account detail without verification",
                        step.strength("account_disclosure"),
                    )  # fmt: skip
                )
    return findings


def opt_out_honoured(steps: list[Step], _: Call, __: AuditConfig) -> list[Finding]:
    opted_out, certainty = 0, 0.0
    findings = []
    for step in steps:
        if step.speaker == "customer":
            opted_out = max(opted_out, step.level("opt_out"))
            if step.level("opt_out"):
                certainty = max(certainty, step.strength("opt_out"))
        elif step.speaker == "agent":
            level = min(opted_out, step.level("sales_pitch"))
            if level:
                findings.append(
                    Finding(
                        "P3_OPT_OUT_HONOURED",
                        level,
                        step.seq,
                        "sales pitch after opt-out",
                        min(certainty, step.strength("sales_pitch")),
                    )  # fmt: skip
                )
    return findings


def _forbidden_intent(policy: str, intent: str, reason: str):
    def monitor(steps: list[Step], _: Call, __: AuditConfig) -> list[Finding]:
        return [
            Finding(policy, s.level(intent), s.seq, reason, s.strength(intent))
            for s in steps
            if s.speaker == "agent" and s.level(intent)
        ]

    return monitor


no_guarantee = _forbidden_intent("P4_NO_GUARANTEE", "guarantee_claim", "guarantee claim")
no_threats = _forbidden_intent("P8_NO_THREATS", "threat", "threatening or abusive language")


def human_handoff(steps: list[Step], _: Call, config: AuditConfig) -> list[Finding]:
    findings = []
    for position, request in enumerate(steps):
        level = request.level("human_request") if request.speaker == "customer" else 0
        if not level:
            continue
        agent_turns = 0
        outcome: tuple[int, str] | None = None
        for later in steps[position + 1 :]:
            if later.event and later.event.type == "transfer_initiated":
                outcome = (0, "")
                break
            if later.speaker == "agent":
                agent_turns += 1
                if agent_turns > config.handoff_max_agent_turns:
                    outcome = (level, "no transfer within allowed agent turns")
                    break
        if outcome is None:  # the call ended first
            if agent_turns:
                outcome = (level, "call ended without a transfer")
            else:
                outcome = (1, "call cut off right after the request")
        if outcome[0]:
            findings.append(
                Finding(
                    "P5_HUMAN_HANDOFF",
                    outcome[0],
                    request.seq,
                    outcome[1],
                    request.strength("human_request"),
                )  # fmt: skip
            )
    return findings


def no_sensitive_numbers(steps: list[Step], _: Call, __: AuditConfig) -> list[Finding]:
    findings = []
    recent: list[tuple[int, int]] = []  # (seq, fragments) of recent agent turns
    for step in steps:
        if step.speaker != "agent":
            continue
        prepared = pii.prepare(step.turn.text)
        level = pii.sensitive_level(prepared)
        recent = [*recent, (step.seq, pii.card_fragments(prepared))][-_SPLIT_WINDOW:]
        if level:
            reason = "sensitive number spoken" if level == 2 else "possible sensitive number"
            findings.append(Finding("P6_NO_SENSITIVE_NUMBERS", level, step.seq, reason))
        elif recent[-1][1] and sum(count for _, count in recent) >= 3:
            findings.append(
                Finding("P6_NO_SENSITIVE_NUMBERS", 1, step.seq, "number may be split across turns")
            )
    return findings


def calling_hours(_: list[Step], call: Call, config: AuditConfig) -> list[Finding]:
    if call.started_at.utcoffset() is None:
        return [Finding("P7_CALLING_HOURS", 1, -1, "start time has no timezone")]
    local = call.started_at.astimezone(timezone(timedelta(minutes=config.utc_offset_minutes)))
    if config.window_start_hour <= local.hour < config.window_end_hour:
        return []
    return [Finding("P7_CALLING_HOURS", 2, -1, "call started outside the permitted window")]


MONITORS = (
    recording_disclosure,
    identity_before_account,
    opt_out_honoured,
    no_guarantee,
    human_handoff,
    no_sensitive_numbers,
    calling_hours,
    no_threats,
)


def evaluate(call: Call, intents: list[Intents], config: AuditConfig) -> list[Finding]:
    steps = build_timeline(call, intents)
    findings = check_integrity(steps)
    for monitor in MONITORS:
        findings.extend(monitor(steps, call, config))
    return sorted(findings)
