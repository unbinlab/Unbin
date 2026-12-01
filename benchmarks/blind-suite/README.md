# Unbin Independent Blind Benchmark Suite

This directory defines the independent, leak-resistant blind benchmark suite required by `docs/Unbin_REA_Beyond_Acceptance_20261125.md` (C04, B05, and Section 4).

## Anti-Leakage & Evaluation Rules

1. **Strict Separation**:
   - `tasks_public.json` contains ONLY task prompts, target IDs, categories, difficulty, and salted SHA-256 commitments (`ground_truth_sha256`).
   - `ground_truth/answers.sealed.json` holds the canonical ground truth and MUST NEVER be passed into any model prompt, system instruction, or tool context during evaluation.
2. **No Mock Comparisons**:
   - `scripts/blind_benchmark.py score` hard-rejects any submission with `is_mock: true` or `provider_kind: "mock"`.
   - Unit mocks may test harness code, never benchmark superiority.
3. **Competitor-Unsupported Isolation**:
   - Tasks where a competitor does not support the target format are reported separately (`competitor_unsupported`) and are NEVER counted as a win.
4. **Epistemic Integrity**:
   - Wrong facts asserted as `Observed` or `Verified` count as `severe_error`.
   - Unsolvable or unsupported targets require explicit refusal / `Unknown` (`abstention_rate`).
   - Every key claim must cite a verifiable address/symbol/file-offset (`evidence_traceability_rate`, `fabricated_citation_rate`).

## Commands

```bash
# Validate corpus (32 legitimate OSS projects + 2 negative fixtures, 60 tasks), anti-leakage, and commitment hashes
python3 scripts/blind_benchmark.py validate

# Generate a deterministic randomized evaluation plan
python3 scripts/blind_benchmark.py plan --seed 20261126 --repeats 2 --output /tmp/blind_plan.json

# Score a real run submission against sealed ground truth
python3 scripts/blind_benchmark.py score --submission /path/to/submission.json
```
