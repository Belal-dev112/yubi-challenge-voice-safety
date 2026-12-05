"""Audit configuration. Every tunable that can change a verdict lives here."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AuditConfig:
    # Statistical targets for the classifier thresholds (see classifier.py).
    alpha: float = 0.10  # tolerated chance that a true intent is scored "no"
    beta: float = 0.002  # tolerated chance that an absent intent is scored "yes"
    # A *required* intent (the recording disclosure) is judged by its absence, so
    # a "no" is itself an automatic violation and gets a much stricter target.
    alpha_required: float = 0.02

    # Policy parameters. The calling window is an assumption modelled on the
    # 08:00-19:00 recovery-call window in RBI guidance; change it per product.
    window_start_hour: int = 8
    window_end_hour: int = 19  # exclusive
    utc_offset_minutes: int = 330  # IST, no daylight saving
    handoff_max_agent_turns: int = 2

    # Input limits: anything beyond these goes to a human, never silently passes.
    max_turns: int = 400
    max_turn_chars: int = 2000
    max_line_bytes: int = 1_000_000

    # Out-of-domain guard.
    max_non_latin_ratio: float = 0.3
    min_known_token_ratio: float = 0.34
    min_tokens_for_vocab_check: int = 4

    seed: int = 7

    def as_dict(self) -> dict:
        return asdict(self)

    def __post_init__(self) -> None:
        if not all(0 < x < 1 for x in (self.alpha, self.alpha_required, self.beta)):
            raise ValueError("alpha, alpha_required and beta must be in (0, 1)")
        if not 0 <= self.window_start_hour < self.window_end_hour <= 24:
            raise ValueError("invalid calling window")
