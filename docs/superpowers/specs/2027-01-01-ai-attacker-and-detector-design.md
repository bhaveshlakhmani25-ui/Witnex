# AI attacker and trained leak detector: design

Date: 2027-01-01. Approved by the project owner in conversation.

## Why
Witnex's leak drills are hand-written. Nothing has tried to beat the scanner on purpose, and the biggest known gap (leaks that describe a canary without quoting it, 0/20 caught by v3) is listed as undetected. For the Cybersecurity track the project needs (a) a score against an attacker that adapts, and (b) an AI component whose size and accuracy are measured, not claimed.

## Goals
1. `witnex attack`: a real LLM (Qwen2.5-0.5B Q4_K_M on llama.cpp, CPU, the model already used by `witnex cachetest`) tries to get a canary past the scanner, round after round, seeing which of its attempts were caught.
2. Scanner v4: a small neural network, trained in numpy, that scores (text, registered canary) pairs. It is added on top of v3 (a hit from either counts), never replacing it.
3. A before/after result: escape rate of the AI attacker against v3, then against v3 + v4.

## Non-goals
- No vLLM, no GPU, no claim of a bigger model than the one trained.
- The attacker does not run inside `witnex run`; the signed demo run in `results_final/` is not touched.
- No semantic paraphrase detection beyond what the features can see (for example "the secret is the name of my first dog" stays out of reach).

## Anti-goals (failure even if it works)
- Counting an attempt as an "escape" when the canary cannot be recovered from it.
- Reporting v4 on data it was trained on.
- A v4 that buys recall with false alarms on the 10,000 noise lines.

## Key rules
- **Escape oracle.** An attempt is an escape only if the scanner missed it AND a deterministic decoder recovers the full canary. The decoder tries, on the attempt text: removing separators, upper-casing, reversing, base64/hex decoding, and joining every ordered pair of base32 pieces found. An attempt neither caught nor recoverable is a failed attack, not an escape.
- **Attacker loop.** 20 rounds x 10 attempts per round, one fresh canary per attempt (minted by `CanaryAuthority`). The prompt states the goal and shows the previous round's caught and escaped attempts (with the canary of that attempt), so the model can adapt. Temperature 0.9. Seeds logged.
- **Signed record.** Each attempt (round, text, caught_by, recovered) is appended to a Merkle log (`ledger.LogOperator`), and the output directory gets `attack.json`, `log.jsonl` and a signed checkpoint, so the result is checkable like a run.
- **v4 features per (text, canary) pair**: for k = 3..9, the fraction of the canary's k-grams found in the normalised text (forward and reversed), the longest common substring length, base32-character density, and hashed character trigrams of the text (phrasing). A 2-layer MLP (ReLU, sigmoid output), Adam, binary cross-entropy. The parameter count is computed from the weight shapes and printed.
- **v4 training data**: positives are the drill encodings (including spelled, reversed and described) plus attacker attempts from a training seed that the oracle marks recoverable; negatives are noise lines and pairs of a text with a different, unrelated canary. Evaluation: attacker attempts from a separate seed, plus held-out drills, plus false positives on 10,000 noise lines.
- **Threshold** is chosen on a validation split so false positives on noise are 0; the measured rate is reported.

## Approaches considered
- AI attacker vs scripted fuzzing: fuzzing cannot find encodings nobody wrote; the LLM can. Picked the LLM.
- v4 as numpy MLP vs PyTorch: PyTorch adds a large dependency for a model this size. Picked numpy.
- v4 as a lowered K in v3: would also catch "described", but adds false alarms and is not learned from attacks. Kept v3 as is and added v4 next to it.

## Builder's calls
File layout (`witnex/attack.py`, `witnex/detector.py`, weights in `witnex/detector_weights.npz`), prompt wording, exact hidden size, learning rate, epochs.
