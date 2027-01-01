# Witnex: project context for Claude Code

## What Witnex is

Witnex runs a blind, leak-audited red-vs-blue evaluation:

- It enforces boundaries between the red team, the blue team and the model.
- It detects planted canary exposure in monitored channels.
- It issues a receipt that anyone can verify.
- It never claims "zero leakage". A clean scan is not proof, and unmonitored paths are reported as residual risk.

## What already exists (PoC, all tested)

| Path | Contents |
|---|---|
| `witnex/ledger.py` | RFC 9162 Merkle log with inclusion and consistency proofs, Ed25519-signed checkpoints, and a `Witness` that cosigns and refuses split views. |
| `witnex/canary.py` | HMAC-derived canaries `WTX` + base32(HMAC(key, run\|tenant\|slot))[:24] with attribution. Scanner v1 does exact matching; v2 normalises case and whitespace and decodes base64/hex; v3 adds K=10 fragment matching, including reversed text. |
| `witnex/commit.py` | Commit-reveal for blind tests. |
| `containers/agent.py` | Mock roles: `model`, `broker`, `red`, `blue`. |
| `witnex/run.py` (`witnex run`) | End-to-end run on Docker `--internal` networks, hardened with cap-drop ALL, read-only, non-root and no-new-privileges. It runs isolation probes, a load test, 180 leak drills (4 channels × 9 encodings × 5), tamper tests and benchmarks, and writes `results/results.json`, `receipt.json` and `log.jsonl`. |
| `witnex/drill.py` (`witnex drill`) | Leak-drill matrix and scoring, shared by `run`; `drill` runs it in-process without Docker. |
| `witnex/witness.py` (`witnex witness serve`) | Witness HTTP service with a persistent key and per-origin last-seen state. `witnex run` starts two as separate processes; keys live in `~/.witnex`. |
| `witnex/receipt.py` | in-toto Statement v1 in a DSSE envelope, plus signed-note-style checkpoints in `<out>/checkpoints/`. It is not byte-compatible with C2SP tlog-cosignature. |
| `witnex/verify.py` (`witnex verify`) | Never contacts the operator. Checks the DSSE signature, the root against `log.jsonl`, a witness quorum against `--trust` keys, and `--checkpoints` against the log. Also accepts the old PoC receipt format. |
| `witnex/default.yaml`, `witnex/config.py` | Run config: image, zone networks, channels, encodings, sizes. |
| `witnex/isolation/` | `connect.bpf.c` and `enforcer.py` run as root where dockerd lives (Colima VM via `colima ssh`, or sudo on Linux). Each zone is placed in its own cgroup via `--cgroup-parent`. |
| `witnex/cachetest.py` (`witnex cachetest`) | Tenant B times prompts to infer tenant A's secret from K=8 candidates, shared versus salted. The probe is the `cacheprobe` role in `containers/agent.py`. |
| `witnex/dashboard/` (`witnex dashboard`) | `server.py` serves one `index.html` with the run inlined (no layout shift), bundled OFL fonts, `/api/verify` (incl. a non-destructive tamper demo) and `/api/events`. The page has a landing site with a pinned six-scene story replaying the run, and a console with Overview, Isolation, Detection, Side channel, Ledger, Verify and Limits. |
| `Dockerfile` | Zone image `witnex/py:poc` (`python:3.12-slim`). |
| `tests/` | 36 tests. Run with `pip install -e ".[dev]" && python -m pytest -q tests`. CI: `.github/workflows/ci.yml`. |

Full-build results are in `results_final/`, `docs/test-plan.md` and `docs/deck-numbers.md` (Colima vz, Apple M5, 3 runs). The PoC results below are archived in `results_poc/`.

PoC results (2-vCPU sandbox), which deck v4.1 cites:

- 3/3 cross-zone paths blocked.
- Leak drills: 100/120 caught by scanner v2, 20/120 by v1.
- 0 false positives in 10k noise lines.
- Fragment leaks: 0/20 caught. This is a known gap.
- 3/3 tamper tests rejected.
- About +0.3 ms p50 added per request through the containers.
- Ledger: about 200k appends/s, and inclusion-proof verification takes about 0.05 ms.

## AI attacker and scanner v4 (2027-01-01, `results_attack/`)

- `witnex attack --tools`: Qwen2.5-3B-Instruct Q4_K_M (llama.cpp, Homebrew Metal build, Apple M5) plans leaks as JSON; a tool applies them. Escape = every scanner missed AND `attack.recover` rebuilds the exact canary.
- v3 alone: 108/200 and 91/200 escaped. v3 + v4: 48/200. v4 held-out: 83/91 escapes caught, 0/10,000 noise alarms. A k=8 piece rule over the same decoding gets 88/91 with 0 alarms (`results_attack/rule_sweep.json`), so never claim v4 beats a rule: the gain is mostly the decoding.
- v4 = `witnex/detector.py`, 263,233-parameter MLP trained in numpy. Only v4 was trained, never the attacker LLM. v4 is not in `witnex run` or the demo receipt.

## Honest-claims rules (keep these)

- Claim only what was measured. Label the environment for every number.
- Isolation: Docker internal networks plus a per-zone eBPF default-deny egress policy (`witnex/isolation/`), measured on Colima (vz, Ubuntu 24.04, kernel 6.8, Apple M5) with dockerd `userns-remap`. It is not full rootless dockerd. `enforcer: docker` turns eBPF off for comparison.
- Evaluation traffic in `witnex run` still goes to the mock model. The cache-timing test (`witnex cachetest`, or `cache_audit: true` as a run preflight) uses a real model: llama.cpp server on CPU with Qwen2.5-0.5B Q4_K_M. Salting is emulated as a per-tenant salt prefix plus a per-tenant slot, because llama.cpp has no vLLM `cache_salt`. Never call it vLLM.
- Witnesses are separate processes on the operator's host, not independent parties. A remote witness was tested once on a Vercel Sandbox VM (`results_remote_witness/`, 2027-01-01), run by the same person, so it is a separate machine, not an independent party. Don't call witnesses independent until one is run by someone else.
- The "network" channel is captured at the broker (application layer), not with packet capture.

## Build plan for the next round (in order)

1. **Repo and packaging.**
   - Turn the code into a `pyproject` package with a CLI: `witnex run`, `witnex drill`, `witnex verify <receipt> <log>`.
   - Add a config file (YAML) for zones and channels.
   - Add GitHub Actions CI to run the tests.
2. **Isolation upgrade.**
   - Run rootless Docker, or `dockerd --userns-remap=default` as a step towards it.
   - Add an eBPF default-deny policy: cgroup v2 `connect4`/`connect6` programs per zone, using libbpf or bcc. Without bcc and root on the docker host it falls back to Docker internal networks only, and `results.json` records which enforcer ran (no nftables fallback was built).
   - Log every blocked connect attempt into the ledger as an event.
3. **Real model and cache test (Phase 4).**
   - Use a small LLM. The preferred stack is vLLM with `cache_salt`, on a GPU if one is available. On CPU, use llama.cpp or llama-cpp-python with prompt caching.
   - Attack: tenant B probes time-to-first-token for guessed prefixes of tenant A's seeded prompt.
   - Measure how accurately B can infer A's prefix with the cache shared versus salted per tenant.
4. **Leak detection v3.** Add fragment and paraphrase detection, for example n-gram or MinHash over registered secrets or embedding similarity. Re-run the drills; the target is to improve on the 0/20 fragment result.
5. **Witnesses and receipts.**
   - Run the witnesses as separate processes or services.
   - Publish checkpoints.
   - Produce an in-toto-style receipt.
   - Build a standalone verifier that has no access to the log operator.
6. **Demo dashboard.** A web UI showing:
   - the zones
   - live alerts
   - the leak-drill coverage matrix
   - checkpoints and witness cosignatures
   - a "verify receipt" button
7. **Evaluation report.** Re-run everything, update `results/` and the deck numbers, and write `docs/` covering the threat model and the test plan.

## Environment notes from the cloud sandbox (may differ on your machine)

- Docker Hub was blocked there, so the image was built with `docker import` from host Python. On a normal machine, use `FROM python:3.12-slim`.
- huggingface.co and download.pytorch.org were blocked there. A real model needs those domains or a local download.
- The kernel had BPF_SYSCALL, CGROUP_BPF and BTF, and cgroup2 was mounted at `/sys/fs/cgroup/unified`. libbpf headers and bpftool were missing.
