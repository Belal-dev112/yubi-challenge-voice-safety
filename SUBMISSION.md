**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Mohd Belal  
**Institution & Roll Identifier:** VIT Bhopal University | `<ROLL NUMBER>`  
**GitHub Repository Link:** https://github.com/Belal-dev112/yubi-challenge-voice-safety  
**Target Commit Hash:** `<SHA>`

## 1. Problem Definition
At 100,000 calls a day, manual checking is impossible. The auditor must catch breaches, never lose a call, and name the failing turn. I defined eight lending-call policies (README).

## 2. Solution Approach with Use Case
A compliance analyst:
1. Audits a day's JSONL export.
2. Gets PASS, REVIEW or VIOLATION per call.
3. Works the queue: violations first, then by risk.
4. Opens a call to see the highlighted turn and reason.
5. Checks quarantined records.

**Decisions:** a model reads language; deterministic rules judge order, time and numbers; only system events prove verification or transfer. TF-IDF with logistic regression needs no API key and is reproducible. Static embeddings (WordLlama) barely raised early cross-validated AUC (0.958 to 0.961), so I dropped them.

## 3. User Interface Design
A self-contained, serverless black & cherry-red HTML dashboard: verdict ring, policy matrix, Wilson CI bounds, quarantine drawer and a split-pane inspector of redacted, escaped transcripts.

## 4. System Architecture & Technical Approach
A call is a finite trace of turns and events. Each policy is a monitor over it with Kleene predicates (NO < MAYBE < YES; AND = min, NOT reverses). Verdict = maximum level.

Per-intent thresholds use out-of-fold scores: lo is the ⌊α(n+1)⌋-th smallest positive score and hi the ⌊β(n+1)⌋-th largest negative (maximum if zero). Below lo is NO, above hi is YES, otherwise MAYBE. α=0.10, β=0.002; the required disclosure uses α=0.02 because its absence is itself a breach. This cross-conformal bound is approximate and assumes exchangeable data.

Runtime: one sparse × dense product scores a batch; spawned workers are pure; a single writer commits chunks to SQLite; in-flight work is bounded.

## 5. Invariants, Concurrency & Edge Conditions
- **Conservation:** records = audited + duplicates + quarantined.
- **Zero double audits:** primary key (engine version, call ID, content hash).
- **Convergence:** verdicts merge by maximum, so reordering and redelivery give identical state. Conflicting copies are at least REVIEW.
- **Fail closed:** errors, worker crashes, unfamiliar language, oversize or ambiguous calls never PASS.
- **Privacy:** card numbers (digits or single digit-words), PAN and emails in transcripts are redacted before storage. Names are not.
- **Monotonicity:** later turns cannot retract P1–P4, P6 or P8 findings.

102 tests cover fuzzing, resume, poison-call isolation, prompt injection, zero-width and homoglyph evasion, split card numbers, malformed JSON and script injection.

## 6. Empirical Benchmarks
2 vCPU Xeon 2.3 GHz, Python 3.13, outside Docker. Data: synthetic calls (~14.5 turns, 20% violating) from 756 AI-written phrases, 25% held out from training.

| Performance | Result |
|---|---|
| Single call p50 / p95 / p99 | 4.1 / 5.3 / 6.4 ms |
| Batching, 1 → 32 | 234 → 628 calls/s |
| 100k calls, 2 workers | 95 s |

| 20 phrase splits (mean, worst) | Result |
|---|---|
| Violating calls passed | 0.1%, 0.5% |
| Mean missed intent, by type | 0–8% (target ≤10%) |
| Compliant sent to review | 85%, 98% |
| Compliant falsely VIOLATION | 9%, 34% |

On the reporting split, automatic-violation precision was 100%, 4% of compliant calls passed, and the top half of the queue held 91% of violating calls. That split flatters false violations. Unseen-phrase intent misses were 0–14%, versus 7–93% for keyword rules. Calibration error of ranking probabilities was 0.01. On the challenge wording, 51% of compliant calls were falsely marked VIOLATION and account-disclosure misses reached 75%: the guarantee does not survive distribution shift.

## 7. Trade-Offs & Scalability Limits
- Safety over automation: α=0.3 passes 26% of compliant calls but misses 3.3% of violating ones.
- Per-sentence error budgets compound across a call.
- Training at startup (2 s) avoids shipping pickles.

**At 10× (1M/day):** compute takes about 16 minutes. The bottleneck is people: 85% review is unworkable. Remedies: labelled production data (auto-pass rose only 0%→5% as training phrases grew 139→568), a stronger second-stage model for MAYBE turns, and sampled review. Classification (71% of time) scales by partitioning on call ID; SQLite becomes Postgres with the same key.

## 8. AI Assistance Audit Log
**Tools:** Claude (`claude-sonnet-5-5`) wrote core code, data, tests, benchmarks and initial draft; Gemini 4 Hydrogen redesigned the dashboard UI and added static deploy configs.

Flaws found and fixed:

1. Initial thresholds passed **zero** compliant calls and auto-flagged 65% due to sparse data and compounding turn errors; fixed via more phrases, stricter β and separate disclosure α.
2. ID privacy check rejected `call-31337-0000000`; quality tests caught zero audited calls. Narrowed to card-shaped patterns.
3. `intents and intents.get(...)[1]` returned a dict on empty readings (`TypeError`); policy tests caught it.
