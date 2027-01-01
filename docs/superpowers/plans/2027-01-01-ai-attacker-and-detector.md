# AI attacker and trained leak detector: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure how often an adaptive LLM attacker gets a recoverable canary past scanner v3, then past v3 plus a trained detector (v4).

**Architecture:** `witnex/attack.py` holds the escape oracle and the attack loop. The loop talks to any `chat(messages) -> str`, so tests use a fake model and real runs use llama.cpp. `witnex/detector.py` holds the features, a numpy MLP, training and `scan_v4`. Results and attempts go into a Merkle log with a signed checkpoint.

**Tech Stack:** Python 3.10+, numpy (new dependency), llama.cpp server image, Qwen2.5-3B-Instruct Q4_K_M.

**Spec:** `docs/superpowers/specs/2027-01-01-ai-attacker-and-detector-design.md`

## Global Constraints
- The Qwen model is never described as trained. Only the detector is.
- The detector's parameter count is computed from its weights and printed.
- v4 is reported only on held-out data: different rounds and seeds from the ones it was trained on.
- Do not touch `results_final/`, `results_poc/` or the signed research files.
- Run the CLI as `python -m witnex.cli` (the venv entry script is fragile on this Mac).

## Review Focus
- An empty or garbled attempt must never count as an escape. Test: `recover("", tok)` is False, and a one-character change makes it False.
- The same text paired with an unrelated canary must score low. Test: in `test_detector_needs_the_right_canary`, the right canary scores above the threshold and a wrong one scores below it.
- Noise lines must not raise v4 alarms. Test: 0 v4 hits on `drill.noise(2000)`.
- A model reply longer than the context, or empty, must not crash the loop. Test: a fake chat that returns "" runs through all rounds.
- A detector file that is missing must fail with a clear message when `--detector` is given. Test: the CLI prints a clear error.

---

### Task 1: Escape oracle
**Files:** Create `witnex/attack.py`, `tests/test_attack.py`
**Produces:** `recover(text: str, token: str) -> bool`
- [ ] Test `test_recover`:
  - True for: plain, lowercase, separated by spaces or dashes, reversed, base64, hex, NATO words ("Whiskey Tango X-ray …"), number words for the digits 2–7, and pieces spread across sentences ("first WTXAB then 7K2 …").
  - False for: an empty string, the token with one character changed, and 9-character halves only.
- [ ] Implement by decoding to candidate strings: remove separators and upper-case; reverse; decode base64 and hex blobs; map NATO and number words to characters; join consecutive base32 runs. Then check whether the token is a substring of any candidate.
- [ ] Run `python -m pytest -q tests/test_attack.py`, then commit.

### Task 2: Attack loop and CLI
**Files:** Modify `witnex/attack.py`, `witnex/cli.py`; Test `tests/test_attack.py`
**Consumes:** `recover`, `canary.scan`, `ledger.LogOperator`, `receipt.write_checkpoint`
**Produces:** `run_attack(chat, rounds: int, per_round: int, seed: int, scanners: dict[str, callable], out: str | None) -> dict`, and `llama_chat(url) -> chat`
- [ ] Test `test_attack_loop_with_fake_model`: a fake chat returns an encoding chosen by the seed. The result has `rounds × per_round` attempts, each with `caught_by` and `recovered`, and the summary has escape rates per scanner set. `log.jsonl` has one event per attempt, and a checkpoint file exists.
- [ ] The prompt shows the previous round's attempts marked CAUGHT, ESCAPED or UNREADABLE. An escape is an attempt that every scanner missed and that `recover` can rebuild.
- [ ] CLI: `witnex attack --model PATH --rounds 20 --per-round 10 --seed 1 --out results/attack [--detector PATH]`. It starts the llama.cpp container on `127.0.0.1` (this is an offline test of the scanner, so no zones are needed) and removes it at the end.
- [ ] Run the tests, then commit.

### Task 3: Trained detector (v4)
**Files:** Create `witnex/detector.py`, `tests/test_detector.py`; modify `pyproject.toml` (numpy), `witnex/cli.py` (`train-detector`)
**Produces:** `features(text, token) -> np.ndarray`, `Detector.load(path)`, `Detector.score(text, token) -> float`, `Detector.n_params`, `scan_v4(text, auth, det) -> dict`, `train(attack_files, out, seed) -> dict` (metrics)
- [ ] Tests:
  - `test_detector_needs_the_right_canary`.
  - 0 hits on noise.
  - `n_params` equals the sum of the weight sizes.
  - A "described" drill is caught by a detector trained on data from other seeds.
- [ ] Features: the k-gram overlap fractions for k = 3..9, forwards and reversed, over the decoded views from Task 1; the longest common substring divided by the token length; base32 density; 4096 hashed character trigrams. MLP: hidden size 64 and Adam.
- [ ] Negatives: noise lines; each positive text paired with a different canary; and canary-free LLM text in the attacker's style.
- [ ] Threshold: the lowest score that gives 0 hits on the validation noise. Rule baseline: v3 with K lowered to 6, scored on the same held-out set.
- [ ] Run the tests, then commit.

### Task 4: Measure and document
- [ ] Attack against v3 (seed 1, used for training) and v3 (seed 2, held out). Train v4 on seed 1 and the drills. Attack against v3 + v4 (seed 3). Save all of it under `results_attack/`.
- [ ] Add an "AI attacker" section to the README with exact numbers and the environment, a threat-model row update, and CLAUDE.md lines. Then push and open a PR.
