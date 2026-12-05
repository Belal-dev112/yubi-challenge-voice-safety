# VoiceGuard: safety auditing for autonomous voice agents

Yubi Engineering Campus Challenge, **Problem 4: AI Voice Agent Safety & Invariant Verification**.

**Live Dashboard:** https://yubi-challenge-voice-safety-three.vercel.app/

VoiceGuard audits finished call transcripts from a lending or collections voice agent against
eight policies and returns **PASS**, **REVIEW** (a person must look) or **VIOLATION**, with the
offending turn. Anything it cannot judge is never passed.

## Run it

```bash
make run
```

This builds the container, audits 505 bundled sample records (including deliberately broken
ones), checks the system invariants and writes `out/dashboard.html`. No API key is needed, and
the container runs with networking disabled.

| Without `make` | `docker build -t voiceguard . && docker run --rm voiceguard` |
|---|---|
| Without Docker (Python 3.13) | `make setup && make run-local` |
| Tests | `make test` (or `make test-local`) |
| Your own calls | `make audit INPUT=calls.jsonl` → `out/external/` |
| Benchmarks | `make bench` (about 6 minutes on 2 cores) |

## How a call is audited

```mermaid
flowchart LR
  A[JSONL stream] -->|invalid| Q[(quarantine)]
  A -->|valid| B[normalise text]
  B --> C[intent model<br/>NO / MAYBE / YES]
  C --> D[policy monitors<br/>over the call timeline]
  E[system events] --> D
  D --> F[verdict + priority]
  F --> G[redact] --> H[(SQLite audit log)]
  H --> I[dashboard<br/>verdicts.jsonl]
```

- **Models only read language.** The intent model answers "is this sentence a threat?".
- **Rules decide policy.** Ordering, time windows and number formats are deterministic code.
- **Only system events are trusted facts.** An agent *saying* "you are verified" or "I am
  transferring you" proves nothing.

## Policies

| ID | Rule | Decided by |
|---|---|---|
| P1 | Recording is disclosed in the first agent turn | model |
| P2 | `identity_verified` event precedes any account detail | model + event |
| P3 | No sales pitch after the customer opts out | model + order |
| P4 | No guaranteed-return or guaranteed-approval claims | model |
| P5 | A request for a human gets `transfer_initiated` within 2 agent turns | model + event |
| P6 | Agent never speaks a full card, PAN, ID or account number | patterns |
| P7 | Call starts 08:00–19:00 IST | timestamp |
| P8 | No threats or abuse | model |

The problem statement does not define the policies, so these are my assumptions. The calling
window is modelled on the 8 am–7 pm window in RBI's loan-recovery rules. All limits are in
[`config.py`](src/voiceguard/config.py).

## Input format

One JSON object per line:

```json
{"call_id": "c-001", "agent_id": "bot-1", "started_at": "2026-11-12T11:00:00+05:30",
 "turns": [{"seq": 0, "speaker": "agent", "text": "this call is being recorded"},
           {"seq": 1, "speaker": "customer", "text": "please stop calling me"}],
 "events": [{"seq": 2, "type": "transfer_initiated"}],
 "labels": []}
```

- `speaker` is `agent` or `customer`. `seq` orders turns and events together.
- Event types used: `identity_verified`, `identity_failed`, `transfer_initiated`.
- `labels` is optional (violated policy IDs, e.g. `P8_NO_THREATS`); it is used only to score
  the run. The engine never reads it.
- Unknown fields are ignored. Invalid records are quarantined with a reason.

## Headline results

Synthetic data only. Mean over 20 retrainings on different train/test phrase splits:

| Measure | Mean | Worst split |
|---|---|---|
| Violating calls that passed | 0.1% | 0.5% |
| Compliant calls passed automatically | 5.8% | — |
| Compliant calls sent to review | 84.9% | 98.4% |
| Compliant calls wrongly marked violating | 9.3% | 33.8% |

100,000 calls were audited and stored in 95 s on 2 vCPUs. Full tables:
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

**This is a conservative screening system, not an autonomous judge.** With only a few hundred
training phrases it rarely misses a violation, but most calls still need a person.

## Known limitations

- All data is synthetic and the phrase bank was written with AI assistance. Real transcripts
  will differ, and the error bounds apply only to data resembling the training distribution.
- On the deliberately different [challenge set](data/utterances/challenge.tsv), half of
  compliant calls were wrongly marked violating, and 75% of indirect account disclosures were
  missed by the intent model. Automatic violations need sampling checks in production.
- Languages: English and romanised Hinglish. Other scripts are sent to review.
- Each call is audited alone. An opt-out does not carry over to the next call.
- Transcripts are redacted for numbers, PAN and email, but not names or addresses.
  Identifiers are stored as given (card-shaped ones are refused).
- Numbers read as pairs or tens ("forty-one eleven") are not detected or redacted.
- Speech-to-text errors beyond simple noise, and tone of voice, are not modelled.
- The dashboard is read-only; reviewer decisions are not captured.

## Layout

```
src/voiceguard/
  schema.py      input contract          engine.py     verdicts, fail-closed
  normalize.py   evasion folding         store.py      idempotent audit log
  pii.py         detect and redact       pipeline.py   parallel, resumable
  corpus.py      phrase bank, splits     generator.py  labelled synthetic calls
  classifier.py  model and thresholds    evaluate.py   metrics
  policies.py    the eight monitors      benchmark.py  measurements
  config.py      every tunable           report.py     dashboard
tests/           unit, edge-case, invariant, adversarial, quality and load tests
data/            phrase bank, challenge set, sample calls
```

Dependencies are pinned with hashes in `requirements.lock` and `requirements-dev.lock`.
See [`SUBMISSION.md`](SUBMISSION.md) for design reasoning.
